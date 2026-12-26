//! `htop`-style live system telemetry header renderer and `btop`-style interactive
//! dashboard engine for Cairn OS `top`.
//!
//! Renders 2-column per-CPU utilization bars (user/kernel/`SQPOLL` + role tags)
//! and Cairn-native `Mem`, `Slb`, and `Qsb` bars alongside live domain/ring/IOMMU
//! telemetry summaries — `#![no_std]` + `alloc`, zero external dependencies.

mod header;
mod render;
mod state;
#[cfg(test)]
mod tests;

use alloc::format;
use alloc::string::String;

use crate::ShellHost;

pub use header::{render_htop_header, render_htop_header_sized};
pub use state::{TopAction, TopSort, TopState};

/// Default terminal width when VT100 `DSR 6` probing is unavailable (headless / tests).
pub const DEFAULT_TERM_COLS: usize = 80;
/// Default terminal height when VT100 `DSR 6` probing is unavailable.
pub const DEFAULT_TERM_ROWS: usize = 24;

/// Result of probing the terminal dimensions over serial (`ESC[6n`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalProbe {
    pub cols: usize,
    pub rows: usize,
    /// True if the user pressed an exit key (`q`, `Q`, or `Ctrl+C`) while probing.
    pub exit_requested: bool,
}

/// Probe the live terminal dimensions `(cols, rows)` over a raw serial console using the
/// standard VT100 cursor-position query (`ESC[s ESC[999;999H ESC[6n ESC[u`).
///
/// Falls back cleanly to `(80, 24)` if the peer does not respond within 60 ms.
/// If an exit key (`q`, `Q`, or `Ctrl+C`) arrives outside a CSI reply, probing stops
/// immediately and sets `exit_requested = true` so callers never swallow a user quit.
pub fn probe_terminal_size_checked<H: ShellHost>(host: &mut H) -> TerminalProbe {
    // Save cursor, jump to bottom-right corner, request DSR 6 cursor position, restore cursor.
    host.write_str("\x1b[s\x1b[999;999H\x1b[6n\x1b[u");

    let start = host.monotonic_ns();
    let deadline = start.saturating_add(60_000_000); // 60 ms
    let mut seq = [0u8; 32];
    let mut len = 0usize;
    let mut in_csi = false;
    let mut exit_requested = false;

    const MAX_PROBE_POLLS: usize = 16;
    let mut polls = 0usize;

    loop {
        while let Some(b) = host.read_byte() {
            if !in_csi {
                if b == 0x1B {
                    in_csi = true;
                    len = 0;
                } else if matches!(b, b'q' | b'Q' | 0x03) {
                    return TerminalProbe {
                        cols: DEFAULT_TERM_COLS,
                        rows: DEFAULT_TERM_ROWS,
                        exit_requested: true,
                    };
                }
                continue;
            }
            if len == 0 {
                if b == b'[' {
                    seq[0] = b;
                    len = 1;
                } else {
                    in_csi = false;
                    if matches!(b, b'q' | b'Q' | 0x03) {
                        exit_requested = true;
                        break;
                    }
                }
                continue;
            }
            if len < seq.len() {
                seq[len] = b;
                len += 1;
            }
            if b == b'R' {
                if let Some((rows, cols)) = parse_cpr_response(&seq[1..len - 1]) {
                    return TerminalProbe {
                        cols: cols.clamp(80, 240),
                        rows: rows.clamp(24, 120),
                        exit_requested,
                    };
                }
                in_csi = false;
                len = 0;
            } else if !b.is_ascii_digit() && b != b';' {
                in_csi = false;
                len = 0;
                if matches!(b, b'q' | b'Q' | 0x03) {
                    exit_requested = true;
                    break;
                }
            }
        }
        if exit_requested {
            break;
        }
        let now = host.monotonic_ns();
        polls += 1;
        if now >= deadline || polls >= MAX_PROBE_POLLS {
            break;
        }
        host.wait_for_input_or_timeout(10);
    }

    TerminalProbe {
        cols: DEFAULT_TERM_COLS,
        rows: DEFAULT_TERM_ROWS,
        exit_requested,
    }
}

/// Probe the live terminal dimensions `(cols, rows)` over a raw serial console using the
/// standard VT100 cursor-position query (`ESC[s ESC[999;999H ESC[6n ESC[u`).
///
/// Falls back cleanly to `(80, 24)` if the peer does not respond within 60 ms.
pub fn probe_terminal_size<H: ShellHost>(host: &mut H) -> (usize, usize) {
    let probe = probe_terminal_size_checked(host);
    (probe.cols, probe.rows)
}

/// Parses `<rows>;<cols>` from a VT100 Cursor Position Report (`ESC[<rows>;<cols>R`).
pub fn parse_cpr_response(body: &[u8]) -> Option<(usize, usize)> {
    let s = core::str::from_utf8(body).ok()?;
    let (r_str, c_str) = s.split_once(';')?;
    let rows = r_str.parse::<usize>().ok()?;
    let cols = c_str.parse::<usize>().ok()?;
    if rows == 0 || cols == 0 {
        return None;
    }
    Some((rows, cols))
}

/// Format monotonic nanoseconds as `HH:MM:SS` for the `htop` header uptime field.
pub fn format_hms(uptime_ns: u64) -> String {
    let total_secs = uptime_ns / 1_000_000_000;
    let hours = total_secs / 3600;
    let mins = (total_secs / 60) % 60;
    let secs = total_secs % 60;
    format!("{hours:02}:{mins:02}:{secs:02}")
}
