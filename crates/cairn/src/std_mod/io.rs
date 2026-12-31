use alloc::string::String;
use core::fmt;

use crate::error::Result;
use crate::rt::{try_with_runtime, with_runtime};

/// Zero-sized `fmt::Write` handle writing into Cairn's buffered stdout.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stdout;

/// Returns a handle to Cairn's buffered standard output.
#[inline]
pub const fn stdout() -> Stdout {
    Stdout
}

impl fmt::Write for Stdout {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_str(s);
        Ok(())
    }
}

/// Append a UTF-8 string to the buffered stdout stream.
#[inline]
pub fn write_str(s: &str) {
    write_bytes(s.as_bytes());
}

/// Append raw bytes to the buffered stdout stream.
#[inline]
pub fn write_bytes(bytes: &[u8]) {
    #[cfg(not(target_os = "none"))]
    if crate::mock::with_active_mock(|m| m.write_stdout(bytes)).is_some() {
        return;
    }
    let _ = with_runtime(|rt| rt.write_buffered(bytes));
}

/// Write formatted arguments to buffered stdout (used by `print!` / `println!`).
#[inline]
pub fn write_fmt(args: fmt::Arguments<'_>) {
    let mut out = Stdout;
    let _ = fmt::Write::write_fmt(&mut out, args);
}

/// Flush all buffered stdout bytes immediately to the supervisor or serial console.
#[inline]
pub fn flush() {
    #[cfg(not(target_os = "none"))]
    if crate::mock::with_active_mock(|_| ()).is_some() {
        return;
    }
    let _ = with_runtime(|rt| rt.flush_stdout());
}

/// Flush any buffered output and transmit `bytes` directly without extra buffering
/// (ideal for full-screen ANSI/VT100 TUI frames).
#[inline]
pub fn write_raw(bytes: &[u8]) -> Result<()> {
    #[cfg(not(target_os = "none"))]
    if crate::mock::with_active_mock(|m| m.write_stdout(bytes)).is_some() {
        return Ok(());
    }
    try_with_runtime(|rt| {
        rt.flush_stdout();
        rt.write_direct(bytes)
    })
}

/// Non-blocking read of up to `buf.len()` bytes from stdin.
/// Returns `Ok(0)` when no input is currently available.
#[inline]
pub fn read_stdin(buf: &mut [u8]) -> Result<usize> {
    #[cfg(not(target_os = "none"))]
    if let Some(n) = crate::mock::with_active_mock(|m| m.read_stdin(buf)) {
        return Ok(n);
    }
    try_with_runtime(|rt| rt.read_stdin(buf))
}

/// Non-blocking read of a single byte from stdin.
#[inline]
pub fn read_byte() -> Option<u8> {
    let mut b = [0u8; 1];
    match read_stdin(&mut b) {
        Ok(1) => Some(b[0]),
        _ => None,
    }
}

/// Default terminal dimensions when VT100 `DSR 6` probing is unavailable or non-interactive.
pub const DEFAULT_TERM_COLS: usize = 80;
pub const DEFAULT_TERM_ROWS: usize = 24;

/// Result of probing live terminal dimensions over a serial VT100 console (`ESC[6n`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalProbe {
    pub cols: usize,
    pub rows: usize,
    /// True if an exit key (`q`, `Q`, or `Ctrl+C`) arrived during the probe window.
    pub exit_requested: bool,
}

/// Parse `<rows>;<cols>` from a VT100 Cursor Position Report (`ESC[<rows>;<cols>R`).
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

/// Probe live terminal dimensions `(cols, rows)` using VT100 `ESC[s ESC[999;999H ESC[6n ESC[u`.
///
/// Immediately returns `(80, 24)` without writing escape codes when not launched in an
/// interactive session (`!env::is_interactive()`), caps poll iterations (`<= 12`), and
/// preserves quit keypresses (`q`, `Q`, `Ctrl+C`) via `exit_requested`.
pub fn probe_terminal_size() -> TerminalProbe {
    if !crate::std::env::is_interactive() {
        return TerminalProbe {
            cols: DEFAULT_TERM_COLS,
            rows: DEFAULT_TERM_ROWS,
            exit_requested: false,
        };
    }

    let _ = write_raw(b"\x1b[s\x1b[999;999H\x1b[6n\x1b[u");

    let start = crate::std::time::now_ns();
    let deadline = start.saturating_add(120_000_000); // 120 ms (covers idle GUI term wakeup)
    const MAX_POLLS: usize = 24;
    let mut seq = [0u8; 32];
    let mut len = 0usize;
    let mut in_csi = false;
    let mut exit_requested = false;
    let mut in_buf = [0u8; 32];

    for _ in 0..MAX_POLLS {
        if let Ok(n) = read_stdin(&mut in_buf) {
            for &b in &in_buf[..n] {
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
                            cols: cols.clamp(40, 240),
                            rows: rows.clamp(12, 120),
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
        }
        if exit_requested {
            break;
        }
        let now = crate::std::time::now_ns();
        if start > 0 && now >= deadline {
            break;
        }
        crate::std::time::sleep_ms(5);
    }

    TerminalProbe {
        cols: DEFAULT_TERM_COLS,
        rows: DEFAULT_TERM_ROWS,
        exit_requested,
    }
}

/// Convert bare `\n` line endings to `\r\n` for clean VT100/serial rendering.
pub fn to_crlf(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 32);
    let mut prev_cr = false;
    for ch in input.chars() {
        if ch == '\n' && !prev_cr {
            out.push('\r');
        }
        out.push(ch);
        prev_cr = ch == '\r';
    }
    out
}
