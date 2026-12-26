#![no_std]
#![no_main]

//! Cairn OS standalone text editor (`edit.elf`, protocol `cairn.proc.v1`).
//!
//! Runs with zero raw disk, PCI, or IOMMU authority — all object/file reads and writes
//! flow through capability-scoped [`ProcClient`] RPCs (`store_get`/`store_put` for
//! `cairn-store` objects, `fs_read`/`fs_write` for `/ext4/...` paths).
//!
//! Supports both scripted batch mode (`--set <text>`, `--append <text>`) and a full-screen
//! 24-row ANSI/VT100 interactive TUI editor (`^S` Save, `^Q`/`^C` Quit).

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::panic::PanicInfo;

use cairn_rt::{Sqe, SystemRing, UserBootstrap, enter_flags, opcode, ring_enter};
use cairn_std::DemandZeroHeap;
use cairn_svc::ProcClient;

/// Demand-zero virtual heap base (2 MiB, faulted lazily by Ring-0).
const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 2 * 1024 * 1024;

/// `OP_SYS_INFO` query selector returning `(boot_mode, iommu_kind, monotonic_ns)`.
const SYS_INFO_CLOCK_QUERY: u64 = 3;

/// Idle input poll sleep slice (25 ms).
const INPUT_POLL_SLICE_NS: u64 = 25_000_000;

/// Standard 24x80 VT100 layout geometry.
const TERM_COLS: usize = 80;
const TEXT_FIRST_ROW: usize = 2;
const TEXT_LAST_ROW: usize = 22;
const TEXT_ROWS: usize = TEXT_LAST_ROW - TEXT_FIRST_ROW + 1;
const GUTTER_WIDTH: usize = 5; // "1234 "
const TEXT_COLS: usize = TERM_COLS - GUTTER_WIDTH;
const STATUS_ROW: usize = 24;

const USAGE: &str = "usage: edit <object|/ext4/path> [--set <text> | --append <text>]\r\n";

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

#[inline]
fn alloc_ud(next_ud: &mut u64) -> u64 {
    let ud = *next_ud;
    *next_ud = ud.wrapping_add(1);
    if *next_ud == 0 {
        *next_ud = 1;
    }
    ud
}

fn park_forever() -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

fn exit_and_park(proc: &mut ProcClient, sys: &mut SystemRing, code: i64) -> ! {
    let _ = proc.exit(sys, code);
    park_forever();
}

fn monotonic_ns(sys: &mut SystemRing, next_ud: &mut u64) -> u64 {
    let ud = alloc_ud(next_ud);
    match sys.submit_sync(Sqe {
        opcode: opcode::OP_SYS_INFO,
        user_data: ud,
        args: [SYS_INFO_CLOCK_QUERY, 0, 0, 0],
        ..Sqe::default()
    }) {
        Ok(cqe) if cqe.result >= 0 => cqe.aux64,
        _ => 0,
    }
}

fn sleep_poll_slice(sys: &mut SystemRing, next_ud: &mut u64) {
    let now = monotonic_ns(sys, next_ud);
    let deadline = now.saturating_add(INPUT_POLL_SLICE_NS).max(1);
    let _ = ring_enter(enter_flags::WAIT, 1, deadline);
    let _ = sys.drain_cq(|_| {});
}

#[inline]
fn is_fs_target(target: &str) -> bool {
    target.starts_with('/')
}

#[inline]
fn backend_name(target: &str) -> &'static str {
    if is_fs_target(target) {
        "ext4"
    } else {
        "cairn-store"
    }
}

/// Loads `target` via `ProcClient::fs_read` (paths starting with `/`) or `store_get`.
/// Returns `(bytes, existed)` — missing targets yield an empty buffer so `edit newfile` works.
fn load_target(proc: &mut ProcClient, sys: &mut SystemRing, target: &str) -> (Vec<u8>, bool) {
    let max_len = proc.slab().slot_size() as usize;
    if max_len == 0 {
        return (Vec::new(), false);
    }
    let mut buf = vec![0u8; max_len];
    let res = if is_fs_target(target) {
        proc.fs_read(sys, target, &mut buf)
    } else {
        proc.store_get(sys, target, &mut buf)
    };
    match res {
        Ok(n) => {
            buf.truncate(n.min(max_len));
            (buf, true)
        }
        Err(_) => (Vec::new(), false),
    }
}

/// Saves `data` to `target`, capping cleanly to `slab.slot_size()` bytes so the RPC
/// never exceeds a single shared `BufferSlab` slot. Returns `(saved_bytes, was_capped)`.
fn save_target(
    proc: &mut ProcClient,
    sys: &mut SystemRing,
    target: &str,
    data: &[u8],
) -> Result<(usize, bool), i64> {
    let max_len = proc.slab().slot_size() as usize;
    let capped = data.len() > max_len;
    let mut len = data.len().min(max_len);
    // Avoid splitting a multi-byte UTF-8 sequence when capping.
    while len > 0 && core::str::from_utf8(&data[..len]).is_err() {
        len -= 1;
    }
    let slice = &data[..len];
    if is_fs_target(target) {
        proc.fs_write(sys, target, slice)?;
    } else {
        proc.store_put(sys, target, slice)?;
    }
    Ok((slice.len(), capped))
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EscState {
    Normal,
    GotEsc,
    GotCsi(Vec<u8>),
    GotSs3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EditorAction {
    None,
    Save,
    Quit,
}

struct Editor {
    target: String,
    lines: Vec<String>,
    row: usize,
    col: usize,
    scroll_row: usize,
    dirty: bool,
    status: String,
    esc: EscState,
    last_was_cr: bool,
}

impl Editor {
    fn from_bytes(target: &str, bytes: &[u8], existed: bool) -> Self {
        let mut lines = Vec::new();
        let text = String::from_utf8_lossy(bytes);
        let trimmed = text.strip_suffix('\n').unwrap_or(&text);
        if trimmed.is_empty() && bytes.is_empty() {
            lines.push(String::new());
        } else {
            for raw_line in trimmed.split('\n') {
                let clean = raw_line.strip_suffix('\r').unwrap_or(raw_line);
                let mut line = String::with_capacity(clean.len());
                for ch in clean.chars() {
                    if ch == '\t' {
                        line.push_str("    ");
                    } else if ch.is_ascii() && (0x20..=0x7E).contains(&(ch as u8)) {
                        line.push(ch);
                    }
                }
                lines.push(line);
            }
        }
        if lines.is_empty() {
            lines.push(String::new());
        }

        let status = if existed {
            format!("Loaded {} bytes", bytes.len())
        } else {
            String::from("New buffer")
        };

        Self {
            target: String::from(target),
            lines,
            row: 0,
            col: 0,
            scroll_row: 0,
            dirty: false,
            status,
            esc: EscState::Normal,
            last_was_cr: false,
        }
    }

    fn serialize(&self) -> Vec<u8> {
        if self.lines.len() == 1 && self.lines[0].is_empty() {
            return Vec::new();
        }
        let total: usize = self.lines.iter().map(|l| l.len() + 1).sum();
        let mut out = Vec::with_capacity(total);
        for line in &self.lines {
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
        out
    }

    fn adjust_scroll(&mut self) {
        if self.row < self.scroll_row {
            self.scroll_row = self.row;
        } else if self.row >= self.scroll_row + TEXT_ROWS {
            self.scroll_row = self.row + 1 - TEXT_ROWS;
        }
    }

    fn move_up(&mut self) {
        if self.row > 0 {
            self.row -= 1;
            self.col = self.col.min(self.lines[self.row].len());
        }
    }

    fn move_down(&mut self) {
        if self.row + 1 < self.lines.len() {
            self.row += 1;
            self.col = self.col.min(self.lines[self.row].len());
        }
    }

    fn move_left(&mut self) {
        if self.col > 0 {
            self.col -= 1;
        } else if self.row > 0 {
            self.row -= 1;
            self.col = self.lines[self.row].len();
        }
    }

    fn move_right(&mut self) {
        if self.col < self.lines[self.row].len() {
            self.col += 1;
        } else if self.row + 1 < self.lines.len() {
            self.row += 1;
            self.col = 0;
        }
    }

    fn page_up(&mut self) {
        self.row = self.row.saturating_sub(TEXT_ROWS);
        self.col = self.col.min(self.lines[self.row].len());
    }

    fn page_down(&mut self) {
        self.row = (self.row + TEXT_ROWS).min(self.lines.len() - 1);
        self.col = self.col.min(self.lines[self.row].len());
    }

    fn insert_char(&mut self, ch: char) {
        self.lines[self.row].insert(self.col, ch);
        self.col += 1;
        self.dirty = true;
    }

    fn insert_newline(&mut self) {
        let tail = self.lines[self.row].split_off(self.col);
        self.row += 1;
        self.lines.insert(self.row, tail);
        self.col = 0;
        self.dirty = true;
    }

    fn backspace(&mut self) {
        if self.col > 0 {
            self.col -= 1;
            self.lines[self.row].remove(self.col);
            self.dirty = true;
        } else if self.row > 0 {
            let tail = self.lines.remove(self.row);
            self.row -= 1;
            self.col = self.lines[self.row].len();
            self.lines[self.row].push_str(&tail);
            self.dirty = true;
        }
    }

    fn delete_char(&mut self) {
        if self.col < self.lines[self.row].len() {
            self.lines[self.row].remove(self.col);
            self.dirty = true;
        } else if self.row + 1 < self.lines.len() {
            let next = self.lines.remove(self.row + 1);
            self.lines[self.row].push_str(&next);
            self.dirty = true;
        }
    }

    fn handle_byte(&mut self, byte: u8) -> EditorAction {
        // Normalize CRLF sequences so `\r\n` inserts only one newline.
        if byte == b'\n' && self.last_was_cr {
            self.last_was_cr = false;
            return EditorAction::None;
        }
        self.last_was_cr = byte == b'\r';

        match core::mem::replace(&mut self.esc, EscState::Normal) {
            EscState::Normal => {}
            EscState::GotEsc => match byte {
                b'[' => {
                    self.esc = EscState::GotCsi(Vec::new());
                    return EditorAction::None;
                }
                b'O' => {
                    self.esc = EscState::GotSs3;
                    return EditorAction::None;
                }
                _ => return EditorAction::None,
            },
            EscState::GotSs3 => {
                match byte {
                    b'A' => self.move_up(),
                    b'B' => self.move_down(),
                    b'C' => self.move_right(),
                    b'D' => self.move_left(),
                    b'H' => self.col = 0,
                    b'F' => self.col = self.lines[self.row].len(),
                    _ => {}
                }
                self.adjust_scroll();
                return EditorAction::None;
            }
            EscState::GotCsi(mut params) => {
                if (0x40..=0x7E).contains(&byte) {
                    self.dispatch_csi(&params, byte);
                    self.adjust_scroll();
                } else if params.len() < 8 {
                    params.push(byte);
                    self.esc = EscState::GotCsi(params);
                }
                return EditorAction::None;
            }
        }

        let action = match byte {
            0x1B => {
                self.esc = EscState::GotEsc;
                EditorAction::None
            }
            0x13 => EditorAction::Save,           // Ctrl+S
            0x11 | 0x03 => EditorAction::Quit,    // Ctrl+Q or Ctrl+C
            0x01 => {
                // Ctrl+A: Home
                self.col = 0;
                EditorAction::None
            }
            0x05 => {
                // Ctrl+E: End
                self.col = self.lines[self.row].len();
                EditorAction::None
            }
            b'\r' | b'\n' => {
                self.insert_newline();
                EditorAction::None
            }
            0x7F | 0x08 => {
                self.backspace();
                EditorAction::None
            }
            b'\t' => {
                for _ in 0..4 {
                    self.insert_char(' ');
                }
                EditorAction::None
            }
            0x20..=0x7E => {
                self.insert_char(byte as char);
                EditorAction::None
            }
            _ => EditorAction::None,
        };

        self.adjust_scroll();
        action
    }

    fn dispatch_csi(&mut self, params: &[u8], final_byte: u8) {
        match (params, final_byte) {
            (_, b'A') => self.move_up(),
            (_, b'B') => self.move_down(),
            (_, b'C') => self.move_right(),
            (_, b'D') => self.move_left(),
            (_, b'H') | (b"1", b'~') | (b"7", b'~') => self.col = 0,
            (_, b'F') | (b"4", b'~') | (b"8", b'~') => self.col = self.lines[self.row].len(),
            (b"3", b'~') => self.delete_char(),
            (b"5", b'~') => self.page_up(),
            (b"6", b'~') => self.page_down(),
            _ => {}
        }
    }

    fn render(&self, out: &mut String) {
        out.clear();
        // Hide cursor while painting to keep redraws flicker-free.
        out.push_str("\x1b[?25l");

        // Row 1: inverse header bar.
        let modified_tag = if self.dirty { " [MODIFIED]" } else { "" };
        let header = format!(
            " CAIRN EDIT — {} [{}]{} ",
            self.target,
            backend_name(&self.target),
            modified_tag
        );
        out.push_str("\x1b[1;1H\x1b[7m");
        write_padded_bar(out, &header, TERM_COLS);
        out.push_str("\x1b[0m\x1b[K");

        // Horizontal scroll offset for active line if cursor exceeds viewport width.
        let active_hscroll = self.col.saturating_sub(TEXT_COLS.saturating_sub(1));

        // Rows 2..=22: 4-digit line numbers + line content.
        for view_idx in 0..TEXT_ROWS {
            let screen_row = TEXT_FIRST_ROW + view_idx;
            let line_idx = self.scroll_row + view_idx;
            let _ = write!(out, "\x1b[{screen_row};1H");
            if let Some(line) = self.lines.get(line_idx) {
                let _ = write!(out, "\x1b[90m{:>4} \x1b[0m", line_idx + 1);
                let hscroll = if line_idx == self.row {
                    active_hscroll
                } else {
                    0
                };
                if hscroll < line.len() {
                    let visible_end = (hscroll + TEXT_COLS).min(line.len());
                    out.push_str(&line[hscroll..visible_end]);
                }
            } else {
                out.push_str("\x1b[90m   ~ \x1b[0m");
            }
            out.push_str("\x1b[K");
        }

        // Row 23: clear spacer line cleanly above status bar.
        out.push_str("\x1b[23;1H\x1b[K");

        // Row 24: inverse status bar.
        let status_bar = format!(
            " ^S Save  |  ^Q Quit  |  Ln {}/{}, Col {}  |  {} ",
            self.row + 1,
            self.lines.len(),
            self.col + 1,
            self.status
        );
        let _ = write!(out, "\x1b[{STATUS_ROW};1H\x1b[7m");
        write_padded_bar(out, &status_bar, TERM_COLS);
        out.push_str("\x1b[0m\x1b[K");

        // Position terminal cursor inside the text viewport and show it.
        let cursor_screen_row = TEXT_FIRST_ROW + self.row.saturating_sub(self.scroll_row);
        let cursor_screen_col = GUTTER_WIDTH + 1 + self.col.saturating_sub(active_hscroll);
        let _ = write!(
            out,
            "\x1b[{cursor_screen_row};{cursor_screen_col}H\x1b[?25h"
        );
    }
}

fn write_padded_bar(out: &mut String, text: &str, width: usize) {
    let mut written = 0usize;
    for ch in text.chars() {
        if written >= width {
            break;
        }
        out.push(ch);
        written += 1;
    }
    while written < width {
        out.push(' ');
        written += 1;
    }
}

fn collect_args(proc: &ProcClient) -> Vec<String> {
    let mut args = Vec::with_capacity(proc.argc());
    for i in 0..proc.argc() {
        if let Some(arg) = proc.arg(i) {
            args.push(String::from(arg));
        }
    }
    // Tolerate supervisors that include argv[0] ("edit" or "edit.elf").
    if matches!(
        args.first().map(String::as_str),
        Some("edit" | "edit.elf")
    ) {
        args.remove(0);
    }
    args
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };

    let Some(mut proc) = (unsafe { ProcClient::from_bootstrap(&boot) }) else {
        park_forever();
    };

    if HEAP
        .init_via_system_ring(&mut sys, HEAP_BASE_VA, HEAP_SIZE_BYTES, 1)
        .is_err()
    {
        let _ = proc.write_str(&mut sys, "edit: demand-zero heap init failed\r\n");
        exit_and_park(&mut proc, &mut sys, 1);
    }

    let mut next_ud: u64 = 2;
    let args = collect_args(&proc);

    if args.is_empty() {
        let _ = proc.write_str(&mut sys, USAGE);
        exit_and_park(&mut proc, &mut sys, 1);
    }

    if args[0] == "--help" || args[0] == "-h" {
        let _ = proc.write_str(&mut sys, USAGE);
        exit_and_park(&mut proc, &mut sys, 0);
    }

    let target = args[0].as_str();

    // Batch / scripted mode (`--set <text>` or `--append <text>`).
    if args.len() >= 2 {
        match args[1].as_str() {
            "--help" | "-h" => {
                let _ = proc.write_str(&mut sys, USAGE);
                exit_and_park(&mut proc, &mut sys, 0);
            }
            "--set" => {
                if args.len() < 3 {
                    let _ = proc.write_str(&mut sys, USAGE);
                    exit_and_park(&mut proc, &mut sys, 1);
                }
                let mut payload = args[2..].join(" ");
                payload.push('\n');
                match save_target(&mut proc, &mut sys, target, payload.as_bytes()) {
                    Ok((n, _)) => {
                        let msg = format!("edit: saved {n} bytes to {target}\r\n");
                        let _ = proc.write_str(&mut sys, &msg);
                        exit_and_park(&mut proc, &mut sys, 0);
                    }
                    Err(e) => {
                        let msg = format!("edit: failed to save {target} (errno={e})\r\n");
                        let _ = proc.write_str(&mut sys, &msg);
                        exit_and_park(&mut proc, &mut sys, 1);
                    }
                }
            }
            "--append" => {
                if args.len() < 3 {
                    let _ = proc.write_str(&mut sys, USAGE);
                    exit_and_park(&mut proc, &mut sys, 1);
                }
                let (mut combined, _) = load_target(&mut proc, &mut sys, target);
                let prev_len = combined.len();
                let mut suffix = args[2..].join(" ");
                suffix.push('\n');
                combined.extend_from_slice(suffix.as_bytes());
                match save_target(&mut proc, &mut sys, target, &combined) {
                    Ok((saved_len, _)) => {
                        let appended = saved_len.saturating_sub(prev_len);
                        let msg = format!("edit: appended {appended} bytes to {target}\r\n");
                        let _ = proc.write_str(&mut sys, &msg);
                        exit_and_park(&mut proc, &mut sys, 0);
                    }
                    Err(e) => {
                        let msg = format!("edit: failed to append to {target} (errno={e})\r\n");
                        let _ = proc.write_str(&mut sys, &msg);
                        exit_and_park(&mut proc, &mut sys, 1);
                    }
                }
            }
            _ => {
                let _ = proc.write_str(&mut sys, USAGE);
                exit_and_park(&mut proc, &mut sys, 1);
            }
        }
    }

    // Interactive full-screen ANSI TUI mode.
    let (initial_bytes, existed) = load_target(&mut proc, &mut sys, target);
    let mut editor = Editor::from_bytes(target, &initial_bytes, existed);
    let mut frame = String::with_capacity(2560);
    let mut in_buf = [0u8; 64];

    // Clear screen once before first paint.
    let _ = proc.write_str(&mut sys, "\x1b[2J\x1b[H");
    editor.render(&mut frame);
    if proc.write_stdout(&mut sys, frame.as_bytes()).is_err() {
        exit_and_park(&mut proc, &mut sys, 1);
    }

    loop {
        match proc.read_stdin(&mut sys, &mut in_buf) {
            Ok(n) if n > 0 => {
                let mut should_quit = false;
                for &b in &in_buf[..n] {
                    match editor.handle_byte(b) {
                        EditorAction::None => {}
                        EditorAction::Save => {
                            let bytes = editor.serialize();
                            match save_target(&mut proc, &mut sys, target, &bytes) {
                                Ok((saved, capped)) => {
                                    editor.dirty = false;
                                    editor.status = if capped {
                                        format!("Saved {saved} bytes (capped)")
                                    } else {
                                        format!("Saved {saved} bytes")
                                    };
                                }
                                Err(e) => {
                                    editor.status = format!("Save failed ({e})");
                                }
                            }
                        }
                        EditorAction::Quit => {
                            should_quit = true;
                            break;
                        }
                    }
                }
                if should_quit {
                    break;
                }
                editor.render(&mut frame);
                if proc.write_stdout(&mut sys, frame.as_bytes()).is_err() {
                    break;
                }
            }
            Ok(_) => {
                sleep_poll_slice(&mut sys, &mut next_ud);
            }
            Err(_) => {
                break;
            }
        }
    }

    // Restore screen and print concise summary on clean exit.
    let state_label = if editor.dirty { "modified" } else { "clean" };
    let summary = format!(
        "\x1b[2J\x1b[H\x1b[?25hedit: closed {} ({} lines, {})\r\n",
        editor.target,
        editor.lines.len(),
        state_label
    );
    let _ = proc.write_str(&mut sys, &summary);
    exit_and_park(&mut proc, &mut sys, 0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    park_forever();
}
