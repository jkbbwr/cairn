//! Idiomatic high-level Cairn OS standard library (`cairn::std::*`).
//!
//! Layers cleanly over `cairn-abi`, `cairn-rt`, `cairn-std`, and `cairn-svc` so userspace
//! applications can write safe, concise Rust without touching raw `Sqe`s, `UserBootstrap`,
//! or `unsafe` pointers.

/// Re-exported `alloc` collections and smart pointers.
pub mod alloc {
    pub use ::alloc::boxed::Box;
    pub use ::alloc::collections::VecDeque;
    pub use ::alloc::format;
    pub use ::alloc::string::{String, ToString};
    pub use ::alloc::vec;
    pub use ::alloc::vec::Vec;
}

/// Re-exported `core::fmt`.
pub mod fmt {
    pub use core::fmt::*;
}

/// Re-exported atomics.
pub mod sync {
    pub use core::sync::atomic;
}

/// Phantom-typed capabilities, rights, and escrow grant types.
pub mod cap {
    pub use cairn_abi::{CapId, TrustTier, cap_rights};
    pub use cairn_std::cap::{
        BufferSlab, Cap, CapEndpoint, Domain, Doorbell, IommuDomain, MemoryQuota, PciDevice,
        RingEndpoint,
    };
    pub use cairn_svc::LaunchGrant;
}

/// Buffered and raw console / `cairn.proc.v1` stdout and stdin I/O.
pub mod io {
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
        let _ = with_runtime(|rt| rt.flush_stdout());
    }

    /// Flush any buffered output and transmit `bytes` directly without extra buffering
    /// (ideal for full-screen ANSI/VT100 TUI frames).
    #[inline]
    pub fn write_raw(bytes: &[u8]) -> Result<()> {
        try_with_runtime(|rt| {
            rt.flush_stdout();
            rt.write_direct(bytes)
        })
    }

    /// Non-blocking read of up to `buf.len()` bytes from stdin.
    /// Returns `Ok(0)` when no input is currently available.
    #[inline]
    pub fn read_stdin(buf: &mut [u8]) -> Result<usize> {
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
        let deadline = start.saturating_add(60_000_000); // 60 ms
        const MAX_POLLS: usize = 12;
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
}

/// Command-line arguments, launch flags, and pre-staged capability grants (`LaunchBlock`).
pub mod env {
    use alloc::string::String;
    use alloc::vec::Vec;

    use cairn_abi::CapId;
    use cairn_svc::{LAUNCH_FLAG_INTERACTIVE, LaunchGrant};

    use crate::error::{Error, Result};
    use crate::rt::{try_with_runtime, with_runtime};

    /// Number of command-line arguments passed by the supervisor.
    #[inline]
    pub fn argc() -> usize {
        with_runtime(|rt| rt.proc.as_ref().map(|p| p.argc()).unwrap_or(0)).unwrap_or(0)
    }

    /// Returns the `idx`-th command-line argument as an owned [`String`].
    pub fn arg(idx: usize) -> Option<String> {
        with_runtime(|rt| {
            rt.proc
                .as_ref()
                .and_then(|p| p.arg(idx))
                .map(String::from)
        })
        .flatten()
    }

    /// Zero-allocation access to the `idx`-th command-line argument string slice.
    pub fn with_arg<R>(idx: usize, f: impl FnOnce(&str) -> R) -> Option<R> {
        with_runtime(|rt| rt.proc.as_ref().and_then(|p| p.arg(idx)).map(f)).flatten()
    }

    /// Collect all command-line arguments into a `Vec<String>`.
    pub fn args() -> Vec<String> {
        with_runtime(|rt| {
            let Some(p) = rt.proc.as_ref() else {
                return Vec::new();
            };
            let n = p.argc();
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                if let Some(s) = p.arg(i) {
                    out.push(String::from(s));
                }
            }
            out
        })
        .unwrap_or_default()
    }

    /// Raw launch flags bitmask from the supervisor's `LaunchHeader`.
    #[inline]
    pub fn launch_flags() -> u32 {
        with_runtime(|rt| rt.proc.as_ref().map(|p| p.launch_flags()).unwrap_or(0)).unwrap_or(0)
    }

    /// True if the program was launched in an interactive terminal session.
    #[inline]
    pub fn is_interactive() -> bool {
        (launch_flags() & LAUNCH_FLAG_INTERACTIVE) != 0
    }

    /// Number of capability escrow grants pre-staged in the launch block.
    #[inline]
    pub fn grant_count() -> usize {
        with_runtime(|rt| rt.proc.as_ref().map(|p| p.grant_count()).unwrap_or(0)).unwrap_or(0)
    }

    /// Inspect the `idx`-th pre-staged [`LaunchGrant`] descriptor.
    #[inline]
    pub fn grant(idx: usize) -> Option<LaunchGrant> {
        with_runtime(|rt| rt.proc.as_ref().and_then(|p| p.grant(idx))).flatten()
    }

    /// Claim the `idx`-th pre-staged capability grant into `dst_slot` via `OP_CAP_RECV`.
    pub fn claim_grant(idx: usize, dst_slot: CapId) -> Result<()> {
        try_with_runtime(|rt| {
            let ud = rt.alloc_ud();
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let g = proc.grant(idx).ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
            proc.claim_grant(&mut rt.sys, g, dst_slot, ud)?;
            Ok(())
        })
    }

    /// Typed value stored in a domain's explicit launch/runtime environment.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum EnvValue {
        Str(String),
        Int(i64),
        Bool(bool),
        Cap(CapId),
    }

    impl EnvValue {
        #[inline]
        pub fn as_str(&self) -> Option<&str> {
            match self {
                Self::Str(s) => Some(s.as_str()),
                _ => None,
            }
        }

        #[inline]
        pub fn as_int(&self) -> Option<i64> {
            match self {
                Self::Int(v) => Some(*v),
                Self::Str(s) => s.parse::<i64>().ok(),
                _ => None,
            }
        }

        #[inline]
        pub fn as_bool(&self) -> Option<bool> {
            match self {
                Self::Bool(v) => Some(*v),
                Self::Str(s) if s == "true" || s == "1" => Some(true),
                Self::Str(s) if s == "false" || s == "0" => Some(false),
                _ => None,
            }
        }

        #[inline]
        pub const fn as_cap(&self) -> Option<CapId> {
            match self {
                Self::Cap(c) => Some(*c),
                _ => None,
            }
        }

        pub fn to_string_value(&self) -> String {
            match self {
                Self::Str(s) => s.clone(),
                Self::Int(v) => alloc::format!("{v}"),
                Self::Bool(b) => alloc::format!("{b}"),
                Self::Cap(c) => alloc::format!("@{}", c.raw()),
            }
        }
    }

    impl From<cairn_svc::proc::LaunchPropValue<'_>> for EnvValue {
        fn from(value: cairn_svc::proc::LaunchPropValue<'_>) -> Self {
            match value {
                cairn_svc::proc::LaunchPropValue::Str(s) => Self::Str(String::from(s)),
                cairn_svc::proc::LaunchPropValue::Int(v) => Self::Int(v),
                cairn_svc::proc::LaunchPropValue::Bool(b) => Self::Bool(b),
                cairn_svc::proc::LaunchPropValue::Cap(c) => Self::Cap(c),
            }
        }
    }

    impl From<&str> for EnvValue {
        #[inline]
        fn from(value: &str) -> Self {
            Self::Str(String::from(value))
        }
    }

    impl From<String> for EnvValue {
        #[inline]
        fn from(value: String) -> Self {
            Self::Str(value)
        }
    }

    impl From<i64> for EnvValue {
        #[inline]
        fn from(value: i64) -> Self {
            Self::Int(value)
        }
    }

    impl From<i32> for EnvValue {
        #[inline]
        fn from(value: i32) -> Self {
            Self::Int(i64::from(value))
        }
    }

    impl From<isize> for EnvValue {
        #[inline]
        fn from(value: isize) -> Self {
            Self::Int(value as i64)
        }
    }

    impl From<u32> for EnvValue {
        #[inline]
        fn from(value: u32) -> Self {
            Self::Int(i64::from(value))
        }
    }

    impl From<u64> for EnvValue {
        #[inline]
        fn from(value: u64) -> Self {
            match i64::try_from(value) {
                Ok(n) => Self::Int(n),
                Err(_) => Self::Str(alloc::format!("{value}")),
            }
        }
    }

    impl From<usize> for EnvValue {
        #[inline]
        fn from(value: usize) -> Self {
            Self::from(value as u64)
        }
    }

    impl From<bool> for EnvValue {
        #[inline]
        fn from(value: bool) -> Self {
            Self::Bool(value)
        }
    }

    impl From<CapId> for EnvValue {
        #[inline]
        fn from(value: CapId) -> Self {
            Self::Cap(value)
        }
    }

    impl core::fmt::Display for EnvValue {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                Self::Str(s) => f.write_str(s),
                Self::Int(v) => write!(f, "{v}"),
                Self::Bool(b) => write!(f, "{b}"),
                Self::Cap(c) => write!(f, "@{}", c.raw()),
            }
        }
    }

    /// Conversion trait powering generic [`var`] and [`var_or`] lookups.
    ///
    /// Built-in implementations cover [`String`], [`EnvValue`], [`bool`], [`i64`], [`i32`],
    /// [`isize`], [`u64`], [`u32`], [`usize`], and [`CapId`]. Applications can implement
    /// `FromEnv` for their own config enums or newtypes as well.
    pub trait FromEnv: Sized {
        fn from_env(value: &EnvValue) -> Option<Self>;
    }

    impl FromEnv for EnvValue {
        #[inline]
        fn from_env(value: &EnvValue) -> Option<Self> {
            Some(value.clone())
        }
    }

    impl FromEnv for String {
        #[inline]
        fn from_env(value: &EnvValue) -> Option<Self> {
            Some(value.to_string_value())
        }
    }

    impl FromEnv for bool {
        #[inline]
        fn from_env(value: &EnvValue) -> Option<Self> {
            value.as_bool()
        }
    }

    impl FromEnv for i64 {
        #[inline]
        fn from_env(value: &EnvValue) -> Option<Self> {
            value.as_int()
        }
    }

    impl FromEnv for i32 {
        #[inline]
        fn from_env(value: &EnvValue) -> Option<Self> {
            value.as_int().and_then(|v| i32::try_from(v).ok())
        }
    }

    impl FromEnv for isize {
        #[inline]
        fn from_env(value: &EnvValue) -> Option<Self> {
            value.as_int().and_then(|v| isize::try_from(v).ok())
        }
    }

    impl FromEnv for u64 {
        #[inline]
        fn from_env(value: &EnvValue) -> Option<Self> {
            match value {
                EnvValue::Int(v) => u64::try_from(*v).ok(),
                EnvValue::Str(s) => s.parse::<u64>().ok(),
                _ => None,
            }
        }
    }

    impl FromEnv for u32 {
        #[inline]
        fn from_env(value: &EnvValue) -> Option<Self> {
            u64::from_env(value).and_then(|v| u32::try_from(v).ok())
        }
    }

    impl FromEnv for usize {
        #[inline]
        fn from_env(value: &EnvValue) -> Option<Self> {
            u64::from_env(value).and_then(|v| usize::try_from(v).ok())
        }
    }

    impl FromEnv for CapId {
        #[inline]
        fn from_env(value: &EnvValue) -> Option<Self> {
            value.as_cap()
        }
    }

    /// Look up an environment variable by key and decode it as `T` (`None` if unset or incompatible).
    ///
    /// Type inference handles most call sites without a turbofish:
    /// ```ignore
    /// let theme: Option<String> = env::var("THEME");
    /// let tab = env::var::<usize>("TABSTOP").unwrap_or(4);
    /// let broker = env::var::<CapId>("BROKER");
    /// ```
    pub fn var<T: FromEnv>(key: &str) -> Option<T> {
        with_runtime(|rt| {
            rt.ensure_env_loaded();
            rt.env_entries
                .iter()
                .find(|(k, _)| k == key)
                .and_then(|(_, v)| T::from_env(v))
        })
        .flatten()
    }

    /// Look up an environment variable by key, falling back to `default` when unset or unparseable.
    ///
    /// `T` is inferred directly from `default` (e.g. `env::var_or("TABSTOP", 4usize)`).
    #[inline]
    pub fn var_or<T: FromEnv>(key: &str, default: T) -> T {
        var(key).unwrap_or(default)
    }

    /// Return all `(key, value)` pairs currently set in this domain's environment.
    pub fn vars() -> Vec<(String, EnvValue)> {
        with_runtime(|rt| {
            rt.ensure_env_loaded();
            rt.env_entries.clone()
        })
        .unwrap_or_default()
    }

    /// Set or update an environment variable inside this domain (never inherited by children by default).
    pub fn set_var(key: &str, value: impl Into<EnvValue>) {
        let val = value.into();
        let _ = with_runtime(|rt| {
            rt.ensure_env_loaded();
            if let Some((_, existing)) = rt.env_entries.iter_mut().find(|(k, _)| k == key) {
                *existing = val;
            } else {
                rt.env_entries.push((String::from(key), val));
            }
        });
    }

    /// Unset an environment variable inside this domain. Returns `true` if it existed.
    pub fn remove_var(key: &str) -> bool {
        with_runtime(|rt| {
            rt.ensure_env_loaded();
            let before = rt.env_entries.len();
            rt.env_entries.retain(|(k, _)| k != key);
            rt.env_entries.len() != before
        })
        .unwrap_or(false)
    }
}

/// Capability-scoped filesystem access (`/ext4/...` and `/boot/...`) over `cairn.proc.v1`.
pub mod fs {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use crate::error::{Error, Result};
    use crate::rt::{try_with_runtime, with_runtime};

    /// Maximum single-RPC payload size (shared `BufferSlab` slot capacity).
    pub fn max_transfer_size() -> usize {
        with_runtime(|rt| {
            rt.proc
                .as_ref()
                .map(|p| p.slab().slot_size() as usize)
                .unwrap_or(0)
        })
        .unwrap_or(0)
    }

    /// Maximum streaming read size (`4 MiB`) to protect bounded child domain memory quotas.
    const MAX_STREAM_READ_BYTES: usize = 4 * 1024 * 1024;

    /// Read a file at `path` (e.g. `"/ext4/notes.txt"` or `"/boot/README.TXT"`), streaming
    /// seamlessly across multiple slab chunks for files larger than 4 KiB.
    pub fn read(path: &str) -> Result<Vec<u8>> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let chunk_size = proc.slab().slot_size() as usize;
            if chunk_size == 0 {
                return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
            }
            let mut out = Vec::new();
            let mut chunk = vec![0u8; chunk_size];
            let mut offset = 0u64;
            loop {
                let n = proc.fs_read_at(&mut rt.sys, path, offset, &mut chunk)?;
                let n = n.min(chunk_size);
                out.extend_from_slice(&chunk[..n]);
                offset += n as u64;
                if n < chunk_size || out.len() >= MAX_STREAM_READ_BYTES {
                    break;
                }
            }
            Ok(out)
        })
    }

    /// Read a UTF-8 file at `path` into a [`String`].
    pub fn read_to_string(path: &str) -> Result<String> {
        let bytes = read(path)?;
        Ok(String::from_utf8(bytes)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
    }

    /// Write `data` to `path` (e.g. `"/ext4/notes.txt"`), streaming across multiple slab chunks
    /// cleanly for files larger than 4 KiB.
    pub fn write(path: &str, data: &[u8]) -> Result<()> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let chunk_size = proc.slab().slot_size() as usize;
            if chunk_size == 0 {
                return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
            }
            if data.is_empty() {
                proc.fs_write_chunk(&mut rt.sys, path, &[], false)?;
                return Ok(());
            }
            for (idx, chunk) in data.chunks(chunk_size).enumerate() {
                proc.fs_write_chunk(&mut rt.sys, path, chunk, idx > 0)?;
            }
            Ok(())
        })
    }

    /// Write `data` to `path` across as many chunks as needed. Returns `(bytes_written, false)`.
    pub fn write_capped(path: &str, data: &[u8]) -> Result<(usize, bool)> {
        write(path, data)?;
        Ok((data.len(), false))
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn cap_utf8_slice(data: &[u8], max_len: usize) -> (&[u8], bool) {
        let capped = data.len() > max_len;
        let mut len = data.len().min(max_len);
        while len > 0 && core::str::from_utf8(&data[..len]).is_err() {
            len -= 1;
        }
        (&data[..len], capped)
    }
}

/// Capability-scoped native `cairn-store` object access over `cairn.proc.v1`.
pub mod store {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use crate::error::{Error, Result};
    use crate::rt::try_with_runtime;

    const MAX_STREAM_READ_BYTES: usize = 4 * 1024 * 1024;

    /// Read the bytes of a named `cairn-store` object, streaming across multiple slab chunks.
    pub fn get(name: &str) -> Result<Vec<u8>> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let chunk_size = proc.slab().slot_size() as usize;
            if chunk_size == 0 {
                return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
            }
            let mut out = Vec::new();
            let mut chunk = vec![0u8; chunk_size];
            let mut offset = 0u64;
            loop {
                let n = proc.store_get_at(&mut rt.sys, name, offset, &mut chunk)?;
                let n = n.min(chunk_size);
                out.extend_from_slice(&chunk[..n]);
                offset += n as u64;
                if n < chunk_size || out.len() >= MAX_STREAM_READ_BYTES {
                    break;
                }
            }
            Ok(out)
        })
    }

    /// Read a named `cairn-store` object as UTF-8 text.
    pub fn get_string(name: &str) -> Result<String> {
        let bytes = get(name)?;
        Ok(String::from_utf8(bytes)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
    }

    /// Create or update a named `cairn-store` object, streaming across multiple slab chunks.
    pub fn put(name: &str, data: &[u8]) -> Result<()> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let chunk_size = proc.slab().slot_size() as usize;
            if chunk_size == 0 {
                return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
            }
            if data.is_empty() {
                proc.store_put_chunk(&mut rt.sys, name, &[], false)?;
                return Ok(());
            }
            for (idx, chunk) in data.chunks(chunk_size).enumerate() {
                proc.store_put_chunk(&mut rt.sys, name, chunk, idx > 0)?;
            }
            Ok(())
        })
    }

    /// Create or update a named `cairn-store` object across as many chunks as needed.
    pub fn put_capped(name: &str, data: &[u8]) -> Result<(usize, bool)> {
        put(name, data)?;
        Ok((data.len(), false))
    }

    /// Metadata summary of a `cairn-store` object returned by [`query`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct StoreObjectInfo {
        pub id: u64,
        pub name: String,
        pub size: u64,
        pub sealed: bool,
        pub tags: Vec<(String, String)>,
    }

    /// Metadata summary of a `cairn-store` O(1) CoW snapshot returned by [`snap_list`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct StoreSnapshotInfo {
        pub id: u64,
        pub name: String,
        pub object_count: u64,
    }

    pub(crate) fn decode_query_response(raw: &[u8]) -> Result<Vec<StoreObjectInfo>> {
        let mut r = cairn_svc::WireReader::new(raw);
        let count = r
            .read_u16()
            .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))? as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let hdr = cairn_svc::decode_store_obj_summary(&mut r)
                .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
            let mut tags = Vec::with_capacity(hdr.tag_count as usize);
            for _ in 0..hdr.tag_count {
                let (k, v) = cairn_svc::decode_store_tag_pair(&mut r)
                    .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
                tags.push((String::from(k), String::from(v)));
            }
            out.push(StoreObjectInfo {
                id: hdr.id,
                name: String::from(hdr.name),
                size: hdr.size,
                sealed: hdr.sealed,
                tags,
            });
        }
        Ok(out)
    }

    pub(crate) fn decode_snap_list_response(raw: &[u8]) -> Result<Vec<StoreSnapshotInfo>> {
        let mut r = cairn_svc::WireReader::new(raw);
        let count = r
            .read_u16()
            .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))? as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let hdr = cairn_svc::decode_store_snap_summary(&mut r)
                .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
            out.push(StoreSnapshotInfo {
                id: hdr.id,
                name: String::from(hdr.name),
                object_count: hdr.object_count,
            });
        }
        Ok(out)
    }

    /// Query `cairn-store` objects matching an optional `"key=value"` filter (or all objects
    /// when `filter` is `None`).
    pub fn query(filter: Option<&str>) -> Result<Vec<StoreObjectInfo>> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let slot_size = proc.slab().slot_size() as usize;
            if slot_size == 0 {
                return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
            }
            let mut buf = vec![0u8; slot_size];
            let n = proc.store_query(&mut rt.sys, filter, &mut buf)?;
            decode_query_response(&buf[..n])
        })
    }

    /// Set (`Some(value)`) or remove (`None`) metadata tag `key` on named object `name`.
    pub fn tag(name: &str, key: &str, value: Option<&str>) -> Result<()> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            proc.store_tag(&mut rt.sys, name, key, value)?;
            Ok(())
        })
    }

    /// Permanently seal named `cairn-store` object `name` immutable.
    pub fn seal(name: &str) -> Result<()> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            proc.store_seal(&mut rt.sys, name)?;
            Ok(())
        })
    }

    /// Delete an unsealed named `cairn-store` object `name`.
    pub fn delete(name: &str) -> Result<()> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            proc.store_delete(&mut rt.sys, name)?;
            Ok(())
        })
    }

    /// Create an O(1) CoW `cairn-store` snapshot named `label`, returning its snapshot ID.
    pub fn snap_create(label: &str) -> Result<u64> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            Ok(proc.store_snap_create(&mut rt.sys, label)?)
        })
    }

    /// List all `cairn-store` snapshots.
    pub fn snap_list() -> Result<Vec<StoreSnapshotInfo>> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let slot_size = proc.slab().slot_size() as usize;
            if slot_size == 0 {
                return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
            }
            let mut buf = vec![0u8; slot_size];
            let n = proc.store_snap_list(&mut rt.sys, &mut buf)?;
            decode_snap_list_response(&buf[..n])
        })
    }

    /// Atomically roll back `cairn-store` to the named snapshot `label`.
    pub fn rollback(label: &str) -> Result<()> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            proc.store_rollback(&mut rt.sys, label)?;
            Ok(())
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn decode_store_query_and_snap_responses() {
            let mut buf = [0u8; 256];
            let mut w = cairn_svc::WireWriter::new(&mut buf);
            assert!(w.write_u16(2));
            assert!(cairn_svc::encode_store_obj_summary(
                &mut w,
                1,
                "doc/readme",
                42,
                true,
                &[("lang", "en"), ("kind", "doc")],
            ));
            assert!(cairn_svc::encode_store_obj_summary(
                &mut w,
                2,
                "tmp/log",
                128,
                false,
                &[],
            ));
            let len = w.finish();

            let objs = decode_query_response(&buf[..len]).expect("decode_query_response");
            assert_eq!(
                objs,
                vec![
                    StoreObjectInfo {
                        id: 1,
                        name: String::from("doc/readme"),
                        size: 42,
                        sealed: true,
                        tags: vec![
                            (String::from("lang"), String::from("en")),
                            (String::from("kind"), String::from("doc")),
                        ],
                    },
                    StoreObjectInfo {
                        id: 2,
                        name: String::from("tmp/log"),
                        size: 128,
                        sealed: false,
                        tags: Vec::new(),
                    },
                ]
            );
            assert!(decode_query_response(&buf[..1]).is_err());

            let mut sbuf = [0u8; 128];
            let mut sw = cairn_svc::WireWriter::new(&mut sbuf);
            assert!(sw.write_u16(1));
            assert!(cairn_svc::encode_store_snap_summary(&mut sw, 7, "v1", 2));
            let slen = sw.finish();
            let snaps = decode_snap_list_response(&sbuf[..slen]).expect("decode_snap_list");
            assert_eq!(
                snaps,
                vec![StoreSnapshotInfo {
                    id: 7,
                    name: String::from("v1"),
                    object_count: 2,
                }]
            );
            assert!(decode_snap_list_response(&sbuf[..1]).is_err());

            // Without initialized runtime, all store APIs fail cleanly with NotAvailable.
            assert!(matches!(query(None), Err(Error::NotAvailable(_))));
            assert!(matches!(
                tag("a", "k", Some("v")),
                Err(Error::NotAvailable(_))
            ));
            assert!(matches!(seal("a"), Err(Error::NotAvailable(_))));
            assert!(matches!(delete("a"), Err(Error::NotAvailable(_))));
            assert!(matches!(snap_create("s"), Err(Error::NotAvailable(_))));
            assert!(matches!(snap_list(), Err(Error::NotAvailable(_))));
            assert!(matches!(rollback("s"), Err(Error::NotAvailable(_))));
        }
    }
}

/// Monotonic clock, hardware RTC wall-clock, and tickless Ring-0 sleep helpers.
pub mod time {
    use cairn_abi::{Sqe, opcode};

    use crate::rt::with_runtime;

    /// Monotonic nanoseconds elapsed since kernel boot.
    #[inline]
    pub fn now_ns() -> u64 {
        with_runtime(|rt| rt.monotonic_ns()).unwrap_or(0)
    }

    /// Wall-clock UTC Unix timestamp in seconds read from the platform hardware RTC
    /// (PL031 on `aarch64`, CMOS MC146818 on `x86_64`, Goldfish RTC on `riscv64`).
    pub fn wall_clock_unix_secs() -> u64 {
        with_runtime(|rt| {
            let ud = rt.alloc_ud();
            match rt.sys.submit_sync(Sqe {
                opcode: opcode::OP_SYS_INFO,
                user_data: ud,
                args: [4, 0, 0, 0],
                ..Sqe::default()
            }) {
                Ok(cqe) if cqe.result >= 0 => cqe.aux64,
                _ => 0,
            }
        })
        .unwrap_or(0)
    }

    /// Sleep for `duration_ns` nanoseconds using Ring-0's tickless timer deadline.
    #[inline]
    pub fn sleep_ns(duration_ns: u64) {
        let _ = with_runtime(|rt| rt.sleep_ns(duration_ns));
    }

    /// Sleep for `duration_ms` milliseconds.
    #[inline]
    pub fn sleep_ms(duration_ms: u64) {
        sleep_ns(duration_ms.saturating_mul(1_000_000));
    }
}

/// Process lifecycle control.
pub mod process {
    use cairn_abi::enter_flags;
    use cairn_rt::ring_enter;

    use crate::rt::with_runtime;

    /// Flush stdout, report `code` to the supervisor, and terminate cleanly.
    pub fn exit(code: i32) -> ! {
        let _ = with_runtime(|rt| rt.exit(code as i64));
        loop {
            let _ = ring_enter(enter_flags::WAIT, 1, 0);
        }
    }
}

/// Safe high-level Ring-0 system introspection: kernel log (`kmsg`), live SMP telemetry,
/// hardware IOMMU backend, and PCIe ECAM device enumeration.
pub mod sys {
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::sync::atomic::Ordering;

    use cairn_abi::{
        KMSG_SLOTS, KernelLogPage, MAX_TELEMETRY_CPUS, Sqe, SystemTelemetryPage, iommu_kind,
        kmsg_level, kmsg_subsys, opcode, pci_query,
    };

    use crate::error::{Error, Result};
    use crate::rt::try_with_runtime;

    const MAX_PCI_DEVICES: u32 = 32;

    /// One decoded kernel log (`kmsg`) record.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct KmsgEntry {
        pub timestamp_ns: u64,
        pub level: u8,
        pub subsys: u8,
        pub message: String,
    }

    impl KmsgEntry {
        /// Subsystem label (e.g. `"BOOT"`, `"HW"`, `"SMP"`, `"IOMMU"`).
        #[inline]
        pub const fn subsys_name(&self) -> &'static str {
            kmsg_subsys_name(self.subsys)
        }

        /// True if this entry is a warning, error, or fault.
        #[inline]
        pub const fn is_severe(&self) -> bool {
            matches!(
                self.level,
                kmsg_level::WARN | kmsg_level::ERROR | kmsg_level::FAULT
            )
        }
    }

    /// Snapshot of Ring-0's lock-free `KernelLogPage` ring buffer.
    #[derive(Clone, Debug, Default)]
    pub struct KmsgSnapshot {
        pub entries: Vec<KmsgEntry>,
        pub dropped: u64,
    }

    /// Map a `kmsg_subsys::*` code to its short display label.
    pub const fn kmsg_subsys_name(subsys: u8) -> &'static str {
        match subsys {
            kmsg_subsys::BOOT => "BOOT",
            kmsg_subsys::HW => "HW",
            kmsg_subsys::SMP => "SMP",
            kmsg_subsys::IOMMU => "IOMMU",
            kmsg_subsys::SCHED => "SCHED",
            kmsg_subsys::FAULT => "FAULT",
            kmsg_subsys::IRQ => "IRQ",
            _ => "KERN",
        }
    }

    /// Parse a case-insensitive subsystem filter name (`BOOT`, `HW`, `SMP`, `IOMMU`, `SCHED`, `FAULT`, `IRQ`).
    pub fn parse_kmsg_subsys(name: &str) -> Option<u8> {
        if name.eq_ignore_ascii_case("BOOT") {
            Some(kmsg_subsys::BOOT)
        } else if name.eq_ignore_ascii_case("HW") {
            Some(kmsg_subsys::HW)
        } else if name.eq_ignore_ascii_case("SMP") {
            Some(kmsg_subsys::SMP)
        } else if name.eq_ignore_ascii_case("IOMMU") {
            Some(kmsg_subsys::IOMMU)
        } else if name.eq_ignore_ascii_case("SCHED") {
            Some(kmsg_subsys::SCHED)
        } else if name.eq_ignore_ascii_case("FAULT") {
            Some(kmsg_subsys::FAULT)
        } else if name.eq_ignore_ascii_case("IRQ") {
            Some(kmsg_subsys::IRQ)
        } else {
            None
        }
    }

    /// Lazily map Ring-0's read-only `KernelLogPage` and read a snapshot of all buffered entries.
    pub fn kmsg() -> Result<KmsgSnapshot> {
        try_with_runtime(|rt| {
            let kmsg_va = rt.kmsg_map_va;
            if !rt.kmsg_mapped {
                let ud = rt.alloc_ud();
                let cqe = rt
                    .sys
                    .submit_sync(Sqe {
                        opcode: opcode::OP_KMSG_MAP,
                        user_data: ud,
                        args: [kmsg_va, 0, 0, 0],
                        ..Sqe::default()
                    })
                    .map_err(Error::Errno)?;
                if cqe.result < 0 {
                    return Err(Error::Errno(cqe.result));
                }
                rt.kmsg_mapped = true;
            }
            // SAFETY: `OP_KMSG_MAP` mapped a valid read-only `KernelLogPage` at `kmsg_va`.
            let page = unsafe { &*(kmsg_va as *const KernelLogPage) };
            let mut entries = Vec::with_capacity(KMSG_SLOTS);
            let mut dropped_total = 0u64;
            let mut cursor = 0u64;
            while let Some((item, dropped)) = page.read_next(&mut cursor) {
                dropped_total = dropped_total.saturating_add(dropped);
                entries.push(KmsgEntry {
                    timestamp_ns: item.timestamp_ns,
                    level: item.level,
                    subsys: item.subsys,
                    message: String::from(item.as_str()),
                });
            }
            Ok(KmsgSnapshot {
                entries,
                dropped: dropped_total,
            })
        })
    }

    /// Per-CPU counters from Ring-0's `SystemTelemetryPage`.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct CpuStat {
        pub cpu_id: u32,
        pub online: bool,
        pub role: u32,
        pub current_domain_id: u32,
        pub user_ticks: u64,
        pub kernel_ticks: u64,
        pub sqpoll_ticks: u64,
        pub idle_ticks: u64,
    }

    /// Atomic snapshot of Ring-0's live `SystemTelemetryPage`.
    #[derive(Clone, Debug, Default)]
    pub struct SystemTelemetry {
        pub online_cpus: u32,
        pub iommu_kind: u32,
        pub iommu_domains: u32,
        pub active_rings: u32,
        pub active_domains: u32,
        pub active_vcores: u32,
        pub running_vcores: u32,
        pub total_frames: u64,
        pub free_frames: u64,
        pub slab_frames: u64,
        pub qsbr_epoch: u64,
        pub qsbr_quarantined: u64,
        pub sqpoll_total_ops: u64,
        pub trap_total_count: u64,
        pub uptime_ns: u64,
        pub cpus: Vec<CpuStat>,
    }

    /// Lazily map Ring-0's read-only `SystemTelemetryPage` and capture a live snapshot.
    pub fn telemetry() -> Result<SystemTelemetry> {
        try_with_runtime(|rt| {
            let telem_va = rt.telem_map_va;
            if !rt.telem_mapped {
                let ud = rt.alloc_ud();
                let cqe = rt
                    .sys
                    .submit_sync(Sqe {
                        opcode: opcode::OP_SYS_TELEMETRY_MAP,
                        user_data: ud,
                        args: [telem_va, 0, 0, 0],
                        ..Sqe::default()
                    })
                    .map_err(Error::Errno)?;
                if cqe.result < 0 {
                    return Err(Error::Errno(cqe.result));
                }
                rt.telem_mapped = true;
            }
            // SAFETY: `OP_SYS_TELEMETRY_MAP` mapped a valid read-only `SystemTelemetryPage` at `telem_va`.
            let page = unsafe { &*(telem_va as *const SystemTelemetryPage) };
            let online_cpus = page.online_cpus.load(Ordering::Acquire);
            let cpu_count = (online_cpus as usize).clamp(1, MAX_TELEMETRY_CPUS);
            let mut cpus = Vec::with_capacity(cpu_count);
            for i in 0..cpu_count {
                let c = &page.cpus[i];
                cpus.push(CpuStat {
                    cpu_id: i as u32,
                    online: c.online.load(Ordering::Acquire) != 0,
                    role: c.role.load(Ordering::Acquire),
                    current_domain_id: c.current_domain_id.load(Ordering::Acquire),
                    user_ticks: c.user_ticks.load(Ordering::Acquire),
                    kernel_ticks: c.kernel_ticks.load(Ordering::Acquire),
                    sqpoll_ticks: c.sqpoll_ticks.load(Ordering::Acquire),
                    idle_ticks: c.idle_ticks.load(Ordering::Acquire),
                });
            }
            Ok(SystemTelemetry {
                online_cpus,
                iommu_kind: page.iommu_kind.load(Ordering::Acquire),
                iommu_domains: page.iommu_domains.load(Ordering::Acquire),
                active_rings: page.active_rings.load(Ordering::Acquire),
                active_domains: page.active_domains.load(Ordering::Acquire),
                active_vcores: page.active_vcores.load(Ordering::Acquire),
                running_vcores: page.running_vcores.load(Ordering::Acquire),
                total_frames: page.total_frames.load(Ordering::Acquire),
                free_frames: page.free_frames.load(Ordering::Acquire),
                slab_frames: page.slab_frames.load(Ordering::Acquire),
                qsbr_epoch: page.qsbr_epoch.load(Ordering::Acquire),
                qsbr_quarantined: page.qsbr_quarantined.load(Ordering::Acquire),
                sqpoll_total_ops: page.sqpoll_total_ops.load(Ordering::Acquire),
                trap_total_count: page.trap_total_count.load(Ordering::Acquire),
                uptime_ns: page.uptime_ns.load(Ordering::Acquire),
                cpus,
            })
        })
    }

    /// Return the active hardware IOMMU backend identifier (`cairn_abi::iommu_kind::*`).
    pub fn iommu_backend() -> Result<u32> {
        try_with_runtime(|rt| {
            let (_, iommu, _) = rt.sys_info_clock()?;
            Ok(iommu)
        })
    }

    /// Human-readable name for a `cairn_abi::iommu_kind::*` value.
    pub const fn iommu_kind_name(kind: u32) -> &'static str {
        match kind {
            iommu_kind::ARM_SMMUV3 => "ARM SMMUv3",
            iommu_kind::INTEL_VTD => "Intel VT-d",
            iommu_kind::RISCV_IOMMU => "RISC-V IOMMU",
            iommu_kind::IDENTITY_FALLBACK => "Identity Fallback",
            _ => "Unknown IOMMU",
        }
    }

    /// Decoded PCIe Base Address Register (BAR) entry.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct PciBarInfo {
        pub base: u64,
        pub size: u64,
        pub flags: u32,
    }

    /// Decoded VirtIO modern PCI capability (`cfg_type` 1..=4).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct VirtioCapInfo {
        pub present: bool,
        pub bar: u8,
        pub offset: u32,
        pub notify_mult: u64,
    }

    /// Decoded PCIe device discovered via `OP_PCI_ENUM_INFO`.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PciDeviceInfo {
        pub idx: u32,
        pub bus: u8,
        pub dev: u8,
        pub func: u8,
        pub vendor_id: u16,
        pub device_id: u16,
        pub class: u8,
        pub subclass: u8,
        pub prog_if: u8,
        pub irq_line: u8,
        pub bars: [PciBarInfo; 6],
        pub has_virtio_caps: bool,
        pub virtio_caps: [VirtioCapInfo; 4],
    }

    impl PciDeviceInfo {
        /// Short human-readable PCI class label (`Stor`, `Eth`, `IOMMU`, `Brdg`, ...).
        pub const fn class_short(&self) -> &'static str {
            pci_class_short(self.class, self.subclass)
        }
    }

    /// Short human-readable label for a `(class, subclass)` pair.
    pub const fn pci_class_short(class: u8, subclass: u8) -> &'static str {
        match (class, subclass) {
            (0x01, 0x00) => "SCSI",
            (0x01, 0x01) => "IDE",
            (0x01, 0x06) => "SATA",
            (0x01, 0x08) => "NVMe",
            (0x01, _) => "Stor",
            (0x02, 0x00) => "Eth",
            (0x02, _) => "Net",
            (0x03, _) => "Disp",
            (0x06, 0x00) => "Host",
            (0x06, 0x04) => "Brdg",
            (0x06, _) => "Brdg",
            (0x08, 0x06) => "IOMMU",
            (0x0c, 0x03) => "USB",
            _ => "Dev",
        }
    }

    /// Enumerate all PCIe devices visible to Ring-0 (`0..32`) with BAR and VirtIO cap metadata.
    pub fn pci_devices() -> Result<Vec<PciDeviceInfo>> {
        try_with_runtime(|rt| {
            let mut devs = Vec::new();
            for dev_idx in 0..MAX_PCI_DEVICES {
                let ud = rt.alloc_ud();
                let Ok(id_cqe) = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_PCI_ENUM_INFO,
                    user_data: ud,
                    args: [dev_idx as u64, pci_query::IDENTITY, 0, 0],
                    ..Sqe::default()
                }) else {
                    break;
                };
                if id_cqe.result < 0 {
                    break;
                }
                let packed_vd = id_cqe.result as u64;
                let bdf_irq = id_cqe.aux32;
                let class_packed = id_cqe.aux64;
                let mut entry = PciDeviceInfo {
                    idx: dev_idx,
                    bus: ((bdf_irq >> 16) & 0xFF) as u8,
                    dev: ((bdf_irq >> 11) & 0x1F) as u8,
                    func: ((bdf_irq >> 8) & 0x07) as u8,
                    vendor_id: ((packed_vd >> 16) & 0xFFFF) as u16,
                    device_id: (packed_vd & 0xFFFF) as u16,
                    class: ((class_packed >> 16) & 0xFF) as u8,
                    subclass: ((class_packed >> 8) & 0xFF) as u8,
                    prog_if: (class_packed & 0xFF) as u8,
                    irq_line: (bdf_irq & 0xFF) as u8,
                    bars: [PciBarInfo::default(); 6],
                    has_virtio_caps: false,
                    virtio_caps: [VirtioCapInfo::default(); 4],
                };

                for bar_idx in 0..6u64 {
                    let ud = rt.alloc_ud();
                    if let Ok(cqe) = rt.sys.submit_sync(Sqe {
                        opcode: opcode::OP_PCI_ENUM_INFO,
                        user_data: ud,
                        args: [dev_idx as u64, pci_query::BAR_INFO, bar_idx, 0],
                        ..Sqe::default()
                    }) && cqe.result >= 0
                    {
                        entry.bars[bar_idx as usize] = PciBarInfo {
                            base: cqe.aux64,
                            size: cqe.result as u64,
                            flags: cqe.aux32,
                        };
                    }
                }

                for cfg_type in 1..=4u64 {
                    let ud = rt.alloc_ud();
                    if let Ok(cqe) = rt.sys.submit_sync(Sqe {
                        opcode: opcode::OP_PCI_ENUM_INFO,
                        user_data: ud,
                        args: [dev_idx as u64, pci_query::VIRTIO_CAP, cfg_type, 0],
                        ..Sqe::default()
                    }) && cqe.result >= 0
                    {
                        if cfg_type == 1 {
                            entry.has_virtio_caps = true;
                        }
                        entry.virtio_caps[(cfg_type - 1) as usize] = VirtioCapInfo {
                            present: true,
                            bar: cqe.result as u8,
                            offset: cqe.aux32,
                            notify_mult: cqe.aux64,
                        };
                    }
                }

                devs.push(entry);
            }
            Ok(devs)
        })
    }

    /// Snapshot of one supervisor-tracked domain returned by [`domains`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DomainInfo {
        pub alias: String,
        pub cap_id: cairn_abi::CapId,
        pub domain_id: u32,
        pub trust_tier: cairn_abi::TrustTier,
        pub state: i64,
        pub ring_enters: u64,
        pub sqes_processed: u64,
        pub faults_inline: u64,
        pub faults_pager: u64,
        pub quota_used: u64,
        pub quota_limit: u64,
        pub tap_active: bool,
    }

    /// Query active supervisor-tracked domains via `cairn.proc.v1` (`PROC_OP_LIST_DOMAINS`).
    pub fn domains() -> Result<Vec<DomainInfo>> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let mut buf = [cairn_svc::proc::ProcDomainRecord::default(); 32];
            let count = proc.list_domains(&mut rt.sys, &mut buf)?;
            let mut out = Vec::with_capacity(count);
            for rec in &buf[..count] {
                let tier = match rec.trust_tier {
                    0 => cairn_abi::TrustTier::Kernel,
                    1 => cairn_abi::TrustTier::System,
                    2 => cairn_abi::TrustTier::User,
                    _ => cairn_abi::TrustTier::Untrusted,
                };
                out.push(DomainInfo {
                    alias: String::from(rec.alias_str()),
                    cap_id: cairn_abi::CapId(rec.cap_id),
                    domain_id: rec.domain_id,
                    trust_tier: tier,
                    state: rec.state as i64,
                    ring_enters: rec.ring_enters,
                    sqes_processed: rec.sqes_processed,
                    faults_inline: rec.faults_inline,
                    faults_pager: rec.faults_pager,
                    quota_used: rec.quota_used,
                    quota_limit: rec.quota_limit,
                    tap_active: rec.tap_active != 0,
                });
            }
            Ok(out)
        })
    }

    /// Request the supervisor to revoke a tracked domain capability (`PROC_OP_REVOKE_DOMAIN`).
    /// Returns the number of CDT nodes torn down on success.
    pub fn revoke_domain(cap_id: cairn_abi::CapId) -> Result<u64> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            Ok(proc.revoke_domain(&mut rt.sys, cap_id)?)
        })
    }
}

/// Low-level capability-scoped networking primitives (`Ipv4Addr`, DNS `resolve`, `TcpStream`,
/// `TcpListener`, `UdpSocket`) — mirroring Rust's `std::net` with zero PCI or IOMMU authority.
///
/// Higher-level protocols (HTTP, TLS 1.3, SNTP) live in external libraries (e.g. `cairn-net`)
/// or standalone userland apps layered on top of `cairn::std::net`.
pub mod net {
    use core::fmt;

    use crate::error::{Error, Result};
    use crate::rt::try_with_runtime;

    /// An IPv4 address (`a.b.c.d`).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct Ipv4Addr(pub [u8; 4]);

    impl Ipv4Addr {
        pub const LOCALHOST: Self = Self([127, 0, 0, 1]);
        pub const UNSPECIFIED: Self = Self([0, 0, 0, 0]);

        #[inline]
        pub const fn new(a: u8, b: u8, c: u8, d: u8) -> Self {
            Self([a, b, c, d])
        }

        #[inline]
        pub const fn octets(self) -> [u8; 4] {
            self.0
        }

        /// Parse a dotted-quad IPv4 literal (`"10.0.2.15"`).
        pub fn parse(s: &str) -> Option<Self> {
            let mut parts = s.split('.');
            let a = parts.next()?.parse::<u8>().ok()?;
            let b = parts.next()?.parse::<u8>().ok()?;
            let c = parts.next()?.parse::<u8>().ok()?;
            let d = parts.next()?.parse::<u8>().ok()?;
            if parts.next().is_some() {
                return None;
            }
            Some(Self([a, b, c, d]))
        }
    }

    impl fmt::Display for Ipv4Addr {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}.{}.{}.{}", self.0[0], self.0[1], self.0[2], self.0[3])
        }
    }

    /// Resolve a hostname (or IPv4 literal) to an [`Ipv4Addr`] via DNS.
    pub fn resolve(hostname: &str) -> Result<Ipv4Addr> {
        if let Some(ip) = Ipv4Addr::parse(hostname) {
            return Ok(ip);
        }
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            Ok(Ipv4Addr(proc.net_dns_resolve(&mut rt.sys, hostname)?))
        })
    }

    /// A connected TCP stream backed by Cairn's out-of-process network service.
    #[derive(Debug)]
    pub struct TcpStream {
        conn_id: u32,
        closed: bool,
    }

    impl TcpStream {
        /// Open an outbound TCP connection to `(addr, port)`.
        pub fn connect(addr: Ipv4Addr, port: u16) -> Result<Self> {
            try_with_runtime(|rt| {
                let proc = rt
                    .proc
                    .as_mut()
                    .ok_or(Error::NotAvailable("proc channel"))?;
                let conn_id = proc.net_tcp_connect(&mut rt.sys, addr.0, port)?;
                Ok(Self {
                    conn_id,
                    closed: false,
                })
            })
        }

        /// Read up to `buf.len()` bytes from the stream (`Ok(0)` indicates EOF).
        pub fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
            if self.closed {
                return Ok(0);
            }
            try_with_runtime(|rt| {
                let proc = rt
                    .proc
                    .as_mut()
                    .ok_or(Error::NotAvailable("proc channel"))?;
                Ok(proc.net_tcp_recv(&mut rt.sys, self.conn_id, buf)?)
            })
        }

        /// Write bytes to the stream, returning the number of bytes sent.
        pub fn write(&mut self, buf: &[u8]) -> Result<usize> {
            if self.closed {
                return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
            }
            try_with_runtime(|rt| {
                let proc = rt
                    .proc
                    .as_mut()
                    .ok_or(Error::NotAvailable("proc channel"))?;
                Ok(proc.net_tcp_send(&mut rt.sys, self.conn_id, buf)?)
            })
        }

        /// Write the entire buffer to the stream across as many chunks as needed.
        pub fn write_all(&mut self, mut buf: &[u8]) -> Result<()> {
            while !buf.is_empty() {
                let n = self.write(buf)?;
                if n == 0 {
                    return Err(Error::Errno(cairn_abi::errno::ERR_AGAIN));
                }
                buf = &buf[n..];
            }
            Ok(())
        }

        /// Close the TCP stream explicitly.
        pub fn close(mut self) -> Result<()> {
            self.close_inner()
        }

        fn close_inner(&mut self) -> Result<()> {
            if self.closed {
                return Ok(());
            }
            self.closed = true;
            try_with_runtime(|rt| {
                let proc = rt
                    .proc
                    .as_mut()
                    .ok_or(Error::NotAvailable("proc channel"))?;
                Ok(proc.net_tcp_close(&mut rt.sys, self.conn_id)?)
            })
        }
    }

    impl Drop for TcpStream {
        fn drop(&mut self) {
            let _ = self.close_inner();
        }
    }

    /// A TCP socket server listening for incoming connections on a local port.
    #[derive(Debug)]
    pub struct TcpListener {
        port: u16,
    }

    impl TcpListener {
        /// Bind and start listening for incoming TCP connections on `port`.
        pub fn bind(port: u16) -> Result<Self> {
            try_with_runtime(|rt| {
                let proc = rt
                    .proc
                    .as_mut()
                    .ok_or(Error::NotAvailable("proc channel"))?;
                proc.net_tcp_listen(&mut rt.sys, port)?;
                Ok(Self { port })
            })
        }

        /// Local port this listener is bound to.
        #[inline]
        pub const fn port(&self) -> u16 {
            self.port
        }

        /// Accept one incoming TCP connection (polling up to `max_polls` ticks).
        /// Returns `(stream, peer_ip, peer_port)` or `Err(ERR_AGAIN)` if none arrived.
        pub fn accept_timeout(&self, max_polls: u32) -> Result<(TcpStream, Ipv4Addr, u16)> {
            try_with_runtime(|rt| {
                let proc = rt
                    .proc
                    .as_mut()
                    .ok_or(Error::NotAvailable("proc channel"))?;
                let (conn_id, ip, peer_port) =
                    proc.net_tcp_accept(&mut rt.sys, self.port, max_polls)?;
                Ok((
                    TcpStream {
                        conn_id,
                        closed: false,
                    },
                    Ipv4Addr(ip),
                    peer_port,
                ))
            })
        }

        /// Accept one incoming TCP connection with a default poll budget.
        pub fn accept(&self) -> Result<(TcpStream, Ipv4Addr, u16)> {
            self.accept_timeout(4_000)
        }
    }

    /// A UDP datagram socket bound to a local port.
    #[derive(Debug)]
    pub struct UdpSocket {
        local_port: u16,
    }

    impl UdpSocket {
        /// Create a UDP socket bound to `local_port`.
        #[inline]
        pub const fn bind(local_port: u16) -> Self {
            Self { local_port }
        }

        /// Send a UDP datagram to `(addr, port)`.
        pub fn send_to(&self, buf: &[u8], addr: Ipv4Addr, port: u16) -> Result<usize> {
            try_with_runtime(|rt| {
                let proc = rt
                    .proc
                    .as_mut()
                    .ok_or(Error::NotAvailable("proc channel"))?;
                Ok(proc.net_udp_send(&mut rt.sys, addr.0, port, self.local_port, buf)?)
            })
        }

        /// Receive a UDP datagram into `buf`, returning `(len, src_ip, src_port)`.
        pub fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Ipv4Addr, u16)> {
            try_with_runtime(|rt| {
                let proc = rt
                    .proc
                    .as_mut()
                    .ok_or(Error::NotAvailable("proc channel"))?;
                let (n, ip, src_port) = proc.net_udp_recv(&mut rt.sys, self.local_port, buf)?;
                Ok((n, Ipv4Addr(ip), src_port))
            })
        }
    }
}
