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

    /// One directory entry returned by [`read_dir`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DirEntry {
        pub name: String,
        pub is_dir: bool,
        pub size: u64,
    }

    /// File or directory metadata returned by [`metadata`] and [`File::metadata`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Metadata {
        pub is_dir: bool,
        pub size: u64,
    }

    /// Enumeration of possible methods to seek within an open [`File`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SeekFrom {
        Start(u64),
        Current(i64),
        End(i64),
    }

    pub(crate) fn decode_dir_entries(raw: &[u8]) -> Result<Vec<DirEntry>> {
        let mut r = cairn_svc::WireReader::new(raw);
        let count = r
            .read_u16()
            .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))? as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let entry = cairn_svc::proc::decode_fs_dir_entry(&mut r)
                .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
            out.push(DirEntry {
                name: String::from(entry.name),
                is_dir: entry.is_dir,
                size: entry.size,
            });
        }
        Ok(out)
    }

    pub(crate) fn compute_seek_offset(
        cur_pos: u64,
        pos: SeekFrom,
        file_len: impl FnOnce() -> Result<u64>,
    ) -> Result<u64> {
        let target: i128 = match pos {
            SeekFrom::Start(n) => i128::from(n),
            SeekFrom::Current(delta) => i128::from(cur_pos) + i128::from(delta),
            SeekFrom::End(delta) => i128::from(file_len()?) + i128::from(delta),
        };
        if target < 0 {
            return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
        }
        u64::try_from(target).map_err(|_| Error::Errno(cairn_abi::errno::ERR_OVERFLOW))
    }

    /// List directory entries at `path` (e.g. `"/ext4"`, `"/boot"`, or `"/"`).
    pub fn read_dir(path: &str) -> Result<Vec<DirEntry>> {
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
            let n = proc.fs_list_dir(&mut rt.sys, path, &mut buf)?;
            decode_dir_entries(&buf[..n])
        })
    }

    /// Create a directory at `path` (requires writable `/ext4/...` path).
    pub fn create_dir(path: &str) -> Result<()> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            proc.fs_mkdir(&mut rt.sys, path)?;
            Ok(())
        })
    }

    /// Remove a file or empty directory at `path` (requires writable `/ext4/...` path).
    pub fn remove(path: &str) -> Result<()> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            proc.fs_remove(&mut rt.sys, path)?;
            Ok(())
        })
    }

    /// Query file or directory metadata for `path`.
    pub fn metadata(path: &str) -> Result<Metadata> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let stat = proc.fs_stat(&mut rt.sys, path)?;
            if !stat.exists {
                return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
            }
            Ok(Metadata {
                is_dir: stat.is_dir,
                size: stat.size,
            })
        })
    }

    /// Returns `true` if a file or directory exists at `path`.
    pub fn exists(path: &str) -> bool {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let stat = proc.fs_stat(&mut rt.sys, path)?;
            Ok(stat.exists)
        })
        .unwrap_or(false)
    }

    /// Streaming seekable file handle backed by chunked `cairn.proc.v1` `FS_READ`/`FS_WRITE`
    /// offset operations.
    #[derive(Clone, Debug)]
    pub struct File {
        path: String,
        pos: u64,
        writable: bool,
    }

    impl File {
        /// Open an existing file at `path` for reading.
        pub fn open(path: &str) -> Result<Self> {
            let meta = metadata(path)?;
            if meta.is_dir {
                return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
            }
            Ok(Self {
                path: String::from(path),
                pos: 0,
                writable: false,
            })
        }

        /// Create or truncate a file at `path` for reading and writing.
        pub fn create(path: &str) -> Result<Self> {
            write(path, &[])?;
            Ok(Self {
                path: String::from(path),
                pos: 0,
                writable: true,
            })
        }

        /// Read up to `buf.len()` bytes starting at the current cursor, advancing the cursor.
        /// Returns `Ok(0)` at EOF.
        pub fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let offset = self.pos;
            let path = self.path.as_str();
            let n = try_with_runtime(|rt| {
                let proc = rt
                    .proc
                    .as_mut()
                    .ok_or(Error::NotAvailable("proc channel"))?;
                let slot_size = proc.slab().slot_size() as usize;
                if slot_size == 0 {
                    return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
                }
                let req_len = buf.len().min(slot_size);
                let n = proc.fs_read_at(&mut rt.sys, path, offset, &mut buf[..req_len])?;
                Ok(n.min(req_len))
            })?;
            self.pos = self.pos.saturating_add(n as u64);
            Ok(n)
        }

        /// Read all remaining bytes from the current cursor until EOF into `buf`.
        pub fn read_to_end(&mut self, buf: &mut Vec<u8>) -> Result<usize> {
            let chunk_size = max_transfer_size().max(1);
            let mut chunk = vec![0u8; chunk_size];
            let mut total = 0usize;
            loop {
                let n = self.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                total = total.saturating_add(n);
                if total >= MAX_STREAM_READ_BYTES {
                    break;
                }
            }
            Ok(total)
        }

        /// Write up to one slab chunk from `buf` at the current cursor, advancing the cursor.
        pub fn write(&mut self, buf: &[u8]) -> Result<usize> {
            if !self.writable {
                return Err(Error::Errno(cairn_abi::errno::ERR_PERM));
            }
            if buf.is_empty() {
                return Ok(0);
            }
            let offset = self.pos;
            let path = self.path.as_str();
            let written = try_with_runtime(|rt| {
                let proc = rt
                    .proc
                    .as_mut()
                    .ok_or(Error::NotAvailable("proc channel"))?;
                let slot_size = proc.slab().slot_size() as usize;
                if slot_size == 0 {
                    return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
                }
                let chunk_len = buf.len().min(slot_size);
                proc.fs_write_at(&mut rt.sys, path, offset, &buf[..chunk_len])?;
                Ok(chunk_len)
            })?;
            self.pos = self.pos.saturating_add(written as u64);
            Ok(written)
        }

        /// Write the entire `buf` across as many chunks as needed.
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

        /// Seek to a new byte offset in the file and return the resulting position.
        pub fn seek(&mut self, pos: SeekFrom) -> Result<u64> {
            let next = compute_seek_offset(self.pos, pos, || Ok(self.metadata()?.size))?;
            self.pos = next;
            Ok(next)
        }

        /// Reset the file cursor to byte offset 0.
        #[inline]
        pub fn rewind(&mut self) -> Result<()> {
            self.seek(SeekFrom::Start(0)).map(|_| ())
        }

        /// Flush buffered file writes (writes commit synchronously through the host block device).
        #[inline]
        pub fn flush(&mut self) -> Result<()> {
            Ok(())
        }

        /// Query metadata for the underlying file.
        #[inline]
        pub fn metadata(&self) -> Result<Metadata> {
            metadata(&self.path)
        }
    }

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

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn decode_dir_entries_and_seek_calculations() {
            let mut buf = [0u8; 128];
            let mut w = cairn_svc::WireWriter::new(&mut buf);
            assert!(w.write_u16(2));
            assert!(cairn_svc::proc::encode_fs_dir_entry(&mut w, "hello.txt", false, 64));
            assert!(cairn_svc::proc::encode_fs_dir_entry(&mut w, "docs", true, 0));
            let len = w.finish();

            let entries = decode_dir_entries(&buf[..len]).expect("decode_dir_entries");
            assert_eq!(
                entries,
                vec![
                    DirEntry {
                        name: String::from("hello.txt"),
                        is_dir: false,
                        size: 64,
                    },
                    DirEntry {
                        name: String::from("docs"),
                        is_dir: true,
                        size: 0,
                    },
                ]
            );
            assert!(decode_dir_entries(&buf[..1]).is_err());

            assert_eq!(
                compute_seek_offset(10, SeekFrom::Start(42), || Ok(100)),
                Ok(42)
            );
            assert_eq!(
                compute_seek_offset(10, SeekFrom::Current(-4), || Ok(100)),
                Ok(6)
            );
            assert_eq!(
                compute_seek_offset(10, SeekFrom::Current(-11), || Ok(100)),
                Err(Error::Errno(cairn_abi::errno::ERR_INVAL))
            );
            assert_eq!(
                compute_seek_offset(10, SeekFrom::End(-25), || Ok(100)),
                Ok(75)
            );
            assert_eq!(
                compute_seek_offset(10, SeekFrom::End(-101), || Ok(100)),
                Err(Error::Errno(cairn_abi::errno::ERR_INVAL))
            );

            assert!(!exists("/ext4/none"));
            assert!(matches!(read_dir("/ext4"), Err(Error::NotAvailable(_))));
            assert!(matches!(create_dir("/ext4/d"), Err(Error::NotAvailable(_))));
            assert!(matches!(remove("/ext4/d"), Err(Error::NotAvailable(_))));
            assert!(matches!(metadata("/ext4/f"), Err(Error::NotAvailable(_))));
            assert!(matches!(File::open("/ext4/f"), Err(Error::NotAvailable(_))));
            assert!(matches!(File::create("/ext4/f"), Err(Error::NotAvailable(_))));
        }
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

    /// Fluent, type-safe query builder over `cairn-store` objects.
    ///
    /// Example:
    /// ```ignore
    /// let docs = cairn::std::store::Query::new()
    ///     .tag("kind", "doc")
    ///     .has_tag("author")
    ///     .sealed(true)
    ///     .name_prefix("notes/")
    ///     .limit(10)
    ///     .run()?;
    /// ```
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Query {
        tags: Vec<(String, String)>,
        has_tags: Vec<String>,
        sealed: Option<bool>,
        name_prefix: Option<String>,
        limit: Option<usize>,
    }

    impl Query {
        /// Create an empty query matching all objects.
        #[inline]
        pub fn new() -> Self {
            Self::default()
        }

        /// Require that matching objects carry metadata tag `key = val`.
        pub fn tag(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
            self.tags.push((key.into(), val.into()));
            self
        }

        /// Require that matching objects carry metadata tag `key` (with any value).
        pub fn has_tag(mut self, key: impl Into<String>) -> Self {
            self.has_tags.push(key.into());
            self
        }

        /// Filter objects by their immutable `sealed` flag.
        pub fn sealed(mut self, sealed: bool) -> Self {
            self.sealed = Some(sealed);
            self
        }

        /// Require that matching object names start with `prefix`.
        pub fn name_prefix(mut self, prefix: impl Into<String>) -> Self {
            self.name_prefix = Some(prefix.into());
            self
        }

        /// Cap the number of returned objects to at most `max`.
        pub fn limit(mut self, max: usize) -> Self {
            self.limit = Some(max);
            self
        }

        /// Build a server-side wire filter string for pushdown when tokens are whitespace-safe.
        pub(crate) fn build_wire_filter(&self) -> Option<String> {
            let mut parts: Vec<String> = Vec::new();
            for (k, v) in &self.tags {
                if !k.is_empty()
                    && !k.contains(char::is_whitespace)
                    && !k.contains('=')
                    && !v.contains(char::is_whitespace)
                {
                    parts.push(alloc::format!("{k}={v}"));
                }
            }
            for k in &self.has_tags {
                if !k.is_empty() && !k.contains(char::is_whitespace) && !k.contains('=') {
                    parts.push(k.clone());
                }
            }
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(" "))
            }
        }

        /// Evaluate all configured predicates against a single [`StoreObjectInfo`].
        pub(crate) fn matches(&self, obj: &StoreObjectInfo) -> bool {
            if let Some(want_sealed) = self.sealed
                && obj.sealed != want_sealed
            {
                return false;
            }
            if let Some(prefix) = &self.name_prefix
                && !obj.name.starts_with(prefix.as_str())
            {
                return false;
            }
            for (k, v) in &self.tags {
                if !obj.tags.iter().any(|(tk, tv)| tk == k && tv == v) {
                    return false;
                }
            }
            for k in &self.has_tags {
                if !obj.tags.iter().any(|(tk, _)| tk == k) {
                    return false;
                }
            }
            true
        }

        /// Apply all predicates and the optional `limit` to an object list.
        pub(crate) fn apply(&self, objs: Vec<StoreObjectInfo>) -> Vec<StoreObjectInfo> {
            let iter = objs.into_iter().filter(|o| self.matches(o));
            match self.limit {
                Some(max) => iter.take(max).collect(),
                None => iter.collect(),
            }
        }

        /// Execute the query against `cairn-store`.
        pub fn run(self) -> Result<Vec<StoreObjectInfo>> {
            let wire_filter = self.build_wire_filter();
            let raw = query(wire_filter.as_deref())?;
            Ok(self.apply(raw))
        }
    }

    /// List all objects currently stored in `cairn-store`.
    #[inline]
    pub fn list() -> Result<Vec<StoreObjectInfo>> {
        query(None)
    }

    /// Query all `cairn-store` objects carrying metadata tag `key = val`.
    #[inline]
    pub fn by_tag(key: &str, val: &str) -> Result<Vec<StoreObjectInfo>> {
        Query::new().tag(key, val).run()
    }

    /// Return `true` if a named object `name` exists in `cairn-store`.
    pub fn exists(name: &str) -> Result<bool> {
        if name.is_empty() {
            return Ok(false);
        }
        let filter = if !name.contains(char::is_whitespace) && !name.contains('=') {
            Some(name)
        } else {
            None
        };
        let objs = query(filter)?;
        Ok(objs.into_iter().any(|o| o.name == name))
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
            assert!(matches!(list(), Err(Error::NotAvailable(_))));
            assert!(matches!(by_tag("k", "v"), Err(Error::NotAvailable(_))));
            assert!(matches!(exists("a"), Err(Error::NotAvailable(_))));
            assert!(matches!(
                Query::new().tag("kind", "doc").run(),
                Err(Error::NotAvailable(_))
            ));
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

        #[test]
        fn query_builder_filters_tags_sealed_prefix_and_limit() {
            let sample = vec![
                StoreObjectInfo {
                    id: 1,
                    name: String::from("doc/readme"),
                    size: 100,
                    sealed: true,
                    tags: vec![
                        (String::from("kind"), String::from("doc")),
                        (String::from("lang"), String::from("en")),
                    ],
                },
                StoreObjectInfo {
                    id: 2,
                    name: String::from("doc/draft"),
                    size: 50,
                    sealed: false,
                    tags: vec![
                        (String::from("kind"), String::from("doc")),
                        (String::from("author"), String::from("alice")),
                    ],
                },
                StoreObjectInfo {
                    id: 3,
                    name: String::from("doc/spec"),
                    size: 200,
                    sealed: true,
                    tags: vec![
                        (String::from("kind"), String::from("doc")),
                        (String::from("author"), String::from("bob")),
                    ],
                },
                StoreObjectInfo {
                    id: 4,
                    name: String::from("bin/stone"),
                    size: 8192,
                    sealed: true,
                    tags: vec![(String::from("tag"), String::from("bin"))],
                },
            ];

            // Tag key=val match
            let docs = Query::new().tag("kind", "doc").apply(sample.clone());
            assert_eq!(docs.len(), 3);

            // has_tag match
            let authored = Query::new().has_tag("author").apply(sample.clone());
            assert_eq!(authored.len(), 2);
            assert_eq!(authored[0].id, 2);
            assert_eq!(authored[1].id, 3);

            // sealed match (true and false)
            let unsealed = Query::new().sealed(false).apply(sample.clone());
            assert_eq!(unsealed.len(), 1);
            assert_eq!(unsealed[0].name, "doc/draft");

            let sealed_docs = Query::new()
                .tag("kind", "doc")
                .sealed(true)
                .apply(sample.clone());
            assert_eq!(sealed_docs.len(), 2);
            assert_eq!(sealed_docs[0].id, 1);
            assert_eq!(sealed_docs[1].id, 3);

            // name_prefix + limit
            let limited = Query::new()
                .name_prefix("doc/")
                .limit(2)
                .apply(sample.clone());
            assert_eq!(limited.len(), 2);
            assert_eq!(limited[0].name, "doc/readme");
            assert_eq!(limited[1].name, "doc/draft");

            // Combined chain
            let q = Query::new()
                .tag("kind", "doc")
                .has_tag("author")
                .sealed(true)
                .name_prefix("doc/")
                .limit(5);
            assert_eq!(q.build_wire_filter().as_deref(), Some("kind=doc author"));
            let res = q.apply(sample.clone());
            assert_eq!(res.len(), 1);
            assert_eq!(res[0].name, "doc/spec");

            // Limit 0 returns empty
            assert!(Query::new().limit(0).apply(sample).is_empty());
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

/// Process lifecycle control and child command spawning (`Command`, `Output`).
pub mod process {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use cairn_abi::enter_flags;
    use cairn_rt::ring_enter;

    use crate::error::{Error, Result};
    use crate::rt::{try_with_runtime, with_runtime};

    /// Captured output and exit status of a spawned child command.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Output {
        pub status: i32,
        pub stdout: Vec<u8>,
    }

    /// Fluent builder for spawning child programs from `initrd` or `cairn-store`
    /// over `cairn.proc.v1` (`PROC_SPAWN`).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Command {
        program: String,
        args: Vec<String>,
        env: Vec<(String, String)>,
    }

    impl Command {
        /// Create a new [`Command`] configured to launch `program`.
        pub fn new(program: impl Into<String>) -> Self {
            Self {
                program: program.into(),
                args: Vec::new(),
                env: Vec::new(),
            }
        }

        /// Append a single argument to pass to the child program.
        pub fn arg(&mut self, arg: impl Into<String>) -> &mut Self {
            self.args.push(arg.into());
            self
        }

        /// Append multiple arguments to pass to the child program.
        pub fn args<I, S>(&mut self, args: I) -> &mut Self
        where
            I: IntoIterator<Item = S>,
            S: Into<String>,
        {
            for a in args {
                self.args.push(a.into());
            }
            self
        }

        /// Set a scoped environment variable (`LaunchProp`) on the child program.
        pub fn env(&mut self, key: impl Into<String>, val: impl Into<String>) -> &mut Self {
            let k = key.into();
            let v = val.into();
            if let Some((_, existing)) = self.env.iter_mut().find(|(ek, _)| ek == &k) {
                *existing = v;
            } else {
                self.env.push((k, v));
            }
            self
        }

        /// Execute the child program, capturing its stdout and returning [`Output`].
        pub fn output(&self) -> Result<Output> {
            try_with_runtime(|rt| {
                let proc = rt
                    .proc
                    .as_mut()
                    .ok_or(Error::NotAvailable("proc channel"))?;
                let slot_size = proc.slab().slot_size() as usize;
                let mut buf = vec![0u8; slot_size];
                let arg_refs: Vec<&str> = self.args.iter().map(String::as_str).collect();
                let env_refs: Vec<(&str, &str)> = self
                    .env
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                let (status, n) = proc.proc_spawn(
                    &mut rt.sys,
                    &self.program,
                    &arg_refs,
                    &env_refs,
                    &mut buf,
                )?;
                buf.truncate(n);
                Ok(Output {
                    status,
                    stdout: buf,
                })
            })
        }

        /// Execute the child program and return its exit status code.
        pub fn status(&self) -> Result<i32> {
            try_with_runtime(|rt| {
                let proc = rt
                    .proc
                    .as_mut()
                    .ok_or(Error::NotAvailable("proc channel"))?;
                let arg_refs: Vec<&str> = self.args.iter().map(String::as_str).collect();
                let env_refs: Vec<(&str, &str)> = self
                    .env
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                let (status, _) =
                    proc.proc_spawn(&mut rt.sys, &self.program, &arg_refs, &env_refs, &mut [])?;
                Ok(status)
            })
        }
    }

    /// Flush stdout, report `code` to the supervisor, and terminate cleanly.
    pub fn exit(code: i32) -> ! {
        let _ = with_runtime(|rt| rt.exit(code as i64));
        loop {
            let _ = ring_enter(enter_flags::WAIT, 1, 0);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn command_builder_collects_args_and_env() {
            let mut cmd = Command::new("stone");
            cmd.arg("ls")
                .args(["--sealed", "--limit", "5"])
                .env("THEME", "dark")
                .env("THEME", "nord");
            assert_eq!(cmd.program, "stone");
            assert_eq!(cmd.args, vec!["ls", "--sealed", "--limit", "5"]);
            assert_eq!(
                cmd.env,
                vec![(String::from("THEME"), String::from("nord"))]
            );
            assert!(matches!(cmd.output(), Err(Error::NotAvailable(_))));
            assert!(matches!(cmd.status(), Err(Error::NotAvailable(_))));
        }
    }
}

/// True multi-VCore SMP threading (`spawn`, `JoinHandle`, `yield_now`, `available_parallelism`).
pub mod thread {
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, Ordering};

    use cairn_abi::{CapId, PAGE_SIZE, Sqe, cap_rights, enter_flags, errno, opcode};
    use cairn_rt::ring_enter;

    use crate::error::{Error, Result};
    use crate::rt::{try_with_runtime, with_runtime};

    /// Dedicated stack size per spawned VCore thread (64 KiB = 16 pages).
    const THREAD_STACK_PAGES: u64 = 16;
    const THREAD_STACK_BYTES: u64 = THREAD_STACK_PAGES * (PAGE_SIZE as u64);

    struct ThreadShared<T> {
        done: AtomicBool,
        result: UnsafeCell<Option<T>>,
    }

    // SAFETY: The spawned VCore writes `result` once before publishing `done = true` with
    // `Ordering::Release`. `JoinHandle::join` reads `result` only after observing `done == true`
    // with `Ordering::Acquire` and `Arc::strong_count == 1`.
    unsafe impl<T: Send> Sync for ThreadShared<T> {}

    struct ThreadStart<F, T> {
        func: F,
        shared: Arc<ThreadShared<T>>,
    }

    extern "C" fn thread_trampoline<F, T>(arg0: usize) -> !
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        // SAFETY: `spawn` allocated `ThreadStart` via `Box::into_raw` and passed it once in `arg0`.
        let start = unsafe { Box::from_raw(arg0 as *mut ThreadStart<F, T>) };
        let ThreadStart { func, shared } = *start;
        let val = func();
        // SAFETY: Exclusive single write prior to releasing `done = true`.
        unsafe {
            *shared.result.get() = Some(val);
        }
        shared.done.store(true, Ordering::Release);
        drop(shared);
        loop {
            let _ = ring_enter(enter_flags::WAIT, 1, 0);
        }
    }

    /// Handle to a spawned SMP VCore thread, allowing the caller to wait for completion and
    /// reclaim its dedicated stack and VCore capability.
    pub struct JoinHandle<T> {
        vcore_cap: CapId,
        stack_mem_cap: CapId,
        stack_va: u64,
        shared: Arc<ThreadShared<T>>,
    }

    impl<T: Send + 'static> JoinHandle<T> {
        /// Wait for the spawned VCore to finish, reclaim its stack and VCore capability, and
        /// return its computed value `T`.
        pub fn join(self) -> Result<T> {
            // Wait outside `GLOBAL_RT` so the worker thread can call `cairn::std::*` safely.
            while !self.shared.done.load(Ordering::Acquire)
                || Arc::strong_count(&self.shared) > 1
            {
                yield_now();
            }

            let vcore_cap = self.vcore_cap;
            let stack_mem_cap = self.stack_mem_cap;
            let stack_va = self.stack_va;

            let _ = try_with_runtime(|rt| {
                let ud = rt.alloc_ud();
                let _ = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_VCORE_STOP,
                    cap_or_grant: vcore_cap.raw(),
                    user_data: ud,
                    ..Sqe::default()
                });
                let ud = rt.alloc_ud();
                let _ = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_REVOKE,
                    cap_or_grant: vcore_cap.raw(),
                    user_data: ud,
                    ..Sqe::default()
                });
                let ud = rt.alloc_ud();
                let _ = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_MEM_UNMAP,
                    cap_or_grant: CapId::SELF_DOMAIN.raw(),
                    user_data: ud,
                    args: [stack_va, THREAD_STACK_BYTES, 0, 0],
                    ..Sqe::default()
                });
                let ud = rt.alloc_ud();
                let _ = rt.sys.submit_sync(Sqe {
                    opcode: opcode::OP_CAP_REVOKE,
                    cap_or_grant: stack_mem_cap.raw(),
                    user_data: ud,
                    ..Sqe::default()
                });
                Ok(())
            });

            // SAFETY: `done == true` (Acquire) and `Arc::strong_count == 1`, so we have
            // exclusive access to `self.shared.result`.
            let val = unsafe { (*self.shared.result.get()).take() };
            val.ok_or(Error::Errno(errno::ERR_INVAL))
        }
    }

    /// Spawn a new thread running `f` concurrently on a dedicated SMP VCore inside this domain.
    ///
    /// Allocates a 64 KiB thread stack via `OP_MEM_ALLOC` + `OP_MEM_MAP(va = 0)` (kernel VMA
    /// auto-allocator) and starts a new VCore on `CapId::SELF_DOMAIN` via `OP_VCORE_CREATE`.
    pub fn spawn<F, T>(f: F) -> Result<JoinHandle<T>>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        try_with_runtime(|rt| {
            // 1. Allocate 64 KiB (16 pages) backing memory billed to SELF_QUOTA.
            let ud = rt.alloc_ud();
            let alloc_cqe = rt
                .sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_MEM_ALLOC,
                    cap_or_grant: CapId::SELF_QUOTA.raw(),
                    user_data: ud,
                    args: [THREAD_STACK_PAGES, 0, 0, 0],
                    ..Sqe::default()
                })
                .map_err(Error::Errno)?;
            if alloc_cqe.result < 0 {
                return Err(Error::Errno(alloc_cqe.result));
            }
            let stack_mem_cap = CapId(alloc_cqe.result as u32);

            // 2. Map RW into SELF_DOMAIN using `va = 0` so Ring-0 auto-allocates a disjoint VMA.
            let ud = rt.alloc_ud();
            let map_res = rt
                .sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_MEM_MAP,
                    cap_or_grant: stack_mem_cap.raw(),
                    user_data: ud,
                    args: [
                        CapId::SELF_DOMAIN.raw() as u64,
                        0,
                        (cap_rights::READ | cap_rights::WRITE) as u64,
                        0,
                    ],
                    ..Sqe::default()
                })
                .map_err(Error::Errno);
            let stack_va = match map_res {
                Ok(cqe) if cqe.result >= 0 && cqe.aux64 != 0 => cqe.aux64,
                Ok(cqe) => {
                    let ud = rt.alloc_ud();
                    let _ = rt.sys.submit_sync(Sqe {
                        opcode: opcode::OP_CAP_REVOKE,
                        cap_or_grant: stack_mem_cap.raw(),
                        user_data: ud,
                        ..Sqe::default()
                    });
                    return Err(Error::Errno(if cqe.result < 0 {
                        cqe.result
                    } else {
                        errno::ERR_INVAL
                    }));
                }
                Err(e) => {
                    let ud = rt.alloc_ud();
                    let _ = rt.sys.submit_sync(Sqe {
                        opcode: opcode::OP_CAP_REVOKE,
                        cap_or_grant: stack_mem_cap.raw(),
                        user_data: ud,
                        ..Sqe::default()
                    });
                    return Err(e);
                }
            };

            let shared = Arc::new(ThreadShared {
                done: AtomicBool::new(false),
                result: UnsafeCell::new(None),
            });
            let start_ptr = Box::into_raw(Box::new(ThreadStart {
                func: f,
                shared: Arc::clone(&shared),
            }));

            // 3. Create & schedule the new VCore on SELF_DOMAIN with `start_ptr` in `arg0`.
            let ud = rt.alloc_ud();
            let vcore_res = rt
                .sys
                .submit_sync(Sqe {
                    opcode: opcode::OP_VCORE_CREATE,
                    cap_or_grant: CapId::SELF_DOMAIN.raw(),
                    user_data: ud,
                    args: [
                        thread_trampoline::<F, T> as *const () as usize as u64,
                        stack_va.wrapping_add(THREAD_STACK_BYTES),
                        start_ptr as usize as u64,
                        0,
                    ],
                    ..Sqe::default()
                })
                .map_err(Error::Errno);

            let vcore_cap = match vcore_res {
                Ok(cqe) if cqe.result >= 0 => CapId(cqe.result as u32),
                Ok(cqe) => {
                    // SAFETY: VCore creation failed so ownership of `start_ptr` never transferred.
                    unsafe {
                        drop(Box::from_raw(start_ptr));
                    }
                    let ud = rt.alloc_ud();
                    let _ = rt.sys.submit_sync(Sqe {
                        opcode: opcode::OP_MEM_UNMAP,
                        cap_or_grant: CapId::SELF_DOMAIN.raw(),
                        user_data: ud,
                        args: [stack_va, THREAD_STACK_BYTES, 0, 0],
                        ..Sqe::default()
                    });
                    let ud = rt.alloc_ud();
                    let _ = rt.sys.submit_sync(Sqe {
                        opcode: opcode::OP_CAP_REVOKE,
                        cap_or_grant: stack_mem_cap.raw(),
                        user_data: ud,
                        ..Sqe::default()
                    });
                    return Err(Error::Errno(cqe.result));
                }
                Err(e) => {
                    // SAFETY: VCore creation failed so ownership of `start_ptr` never transferred.
                    unsafe {
                        drop(Box::from_raw(start_ptr));
                    }
                    let ud = rt.alloc_ud();
                    let _ = rt.sys.submit_sync(Sqe {
                        opcode: opcode::OP_MEM_UNMAP,
                        cap_or_grant: CapId::SELF_DOMAIN.raw(),
                        user_data: ud,
                        args: [stack_va, THREAD_STACK_BYTES, 0, 0],
                        ..Sqe::default()
                    });
                    let ud = rt.alloc_ud();
                    let _ = rt.sys.submit_sync(Sqe {
                        opcode: opcode::OP_CAP_REVOKE,
                        cap_or_grant: stack_mem_cap.raw(),
                        user_data: ud,
                        ..Sqe::default()
                    });
                    return Err(e);
                }
            };

            Ok(JoinHandle {
                vcore_cap,
                stack_mem_cap,
                stack_va,
                shared,
            })
        })
    }

    /// Cooperatively yield the calling VCore's remaining time slice to the Ring-0 scheduler.
    #[inline]
    pub fn yield_now() {
        let _ = ring_enter(enter_flags::YIELD, 0, 0);
    }

    /// Return the number of online CPU cores reported by Ring-0 (`OP_SYS_INFO(0)`), clamped to `>= 1`.
    pub fn available_parallelism() -> usize {
        with_runtime(|rt| {
            let ud = rt.alloc_ud();
            match rt.sys.submit_sync(Sqe {
                opcode: opcode::OP_SYS_INFO,
                user_data: ud,
                args: [0, 0, 0, 0],
                ..Sqe::default()
            }) {
                Ok(cqe) if cqe.result > 0 => cqe.result as usize,
                _ => 1,
            }
        })
        .unwrap_or(1)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn thread_api_without_runtime_is_safe() {
            assert_eq!(available_parallelism(), 1);
            assert!(matches!(spawn(|| 42u32), Err(Error::NotAvailable(_))));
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
/// `TlsStream`, `TcpListener`, `UdpSocket`) — mirroring Rust's `std::net` with zero PCI or IOMMU
/// authority.
pub mod net {
    use alloc::vec::Vec;
    use core::fmt;
    use core::sync::atomic::{AtomicU64, Ordering};

    use cairn_net::tls::{Tls13Client, TlsState, TlsVerifyMode};

    use crate::error::{Error, Result};
    use crate::rt::try_with_runtime;

    static TLS_ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(1);

    pub(crate) fn tls_entropy(hostname: &str, port: u16) -> ([u8; 32], [u8; 32]) {
        let seq = TLS_ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mono = crate::std::time::now_ns();
        let wall = crate::std::time::wall_clock_unix_secs();
        let stack_addr = (&seq as *const u64) as usize as u64;

        let mut h1 = cairn_crypto::Sha256::new();
        h1.update(b"cairn-tls13-client-random");
        h1.update(&seq.to_le_bytes());
        h1.update(&mono.to_le_bytes());
        h1.update(&wall.to_le_bytes());
        h1.update(&stack_addr.to_le_bytes());
        h1.update(&port.to_le_bytes());
        h1.update(hostname.as_bytes());
        let client_random = h1.finalize();

        let mut h2 = cairn_crypto::Sha256::new();
        h2.update(b"cairn-tls13-x25519-ephemeral");
        h2.update(&client_random);
        h2.update(&seq.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
        h2.update(&crate::std::time::now_ns().to_le_bytes());
        let ephemeral_secret = h2.finalize();

        (client_random, ephemeral_secret)
    }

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

    /// Strict-by-default TLS 1.3 stream (`cairn-net` + `cairn-crypto`) over [`TcpStream`].
    pub struct TlsStream {
        stream: TcpStream,
        tls: Tls13Client,
        rx_buf: Vec<u8>,
    }

    impl TlsStream {
        /// Resolve `hostname`, connect TCP on `port`, and complete a strictly verified TLS 1.3
        /// handshake using Cairn's embedded WebPKI root CA bundle (`cairn_crypto::default_root_ca_ders()`)
        /// and hardware RTC wall-clock time (`cairn::std::time::wall_clock_unix_secs()`).
        pub fn connect(hostname: &str, port: u16) -> Result<Self> {
            let roots = cairn_crypto::default_root_ca_ders();
            let now_unix_secs = crate::std::time::wall_clock_unix_secs();
            Self::connect_with_mode(
                hostname,
                port,
                TlsVerifyMode::Strict {
                    root_cas_der: &roots,
                    now_unix_secs,
                },
            )
        }

        /// Explicit opt-out constructor that skips X.509 certificate chain and `CertificateVerify`
        /// validation. Intended only for local or self-signed development endpoints.
        pub fn connect_insecure(hostname: &str, port: u16) -> Result<Self> {
            Self::connect_with_mode(hostname, port, TlsVerifyMode::InsecureNoVerify)
        }

        fn connect_with_mode(
            hostname: &str,
            port: u16,
            mode: TlsVerifyMode<'_>,
        ) -> Result<Self> {
            let ip = resolve(hostname)?;
            let mut stream = TcpStream::connect(ip, port)?;
            let (client_random, ephemeral_secret) = tls_entropy(hostname, port);
            let mut tls = Tls13Client::new_with_mode(hostname, client_random, ephemeral_secret, mode);

            let client_hello = tls.build_client_hello();
            stream.write_all(&client_hello)?;

            let mut wire = [0u8; 4096];
            while !tls.is_established() {
                let n = stream.read(&mut wire)?;
                if n == 0 {
                    return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
                }
                if let Some(client_fin) = tls.process_server_bytes(&wire[..n])? {
                    stream.write_all(&client_fin)?;
                }
            }

            Ok(Self {
                stream,
                tls,
                rx_buf: Vec::new(),
            })
        }

        /// Return the negotiated TLS 1.3 cipher suite ID (e.g. `0x1303`, `0x1301`, or `0x1302`).
        #[inline]
        pub fn cipher_suite(&self) -> Option<u16> {
            self.tls.cipher_suite()
        }

        /// Read decrypted application bytes into `buf` (`Ok(0)` indicates clean EOF / `close_notify`).
        pub fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            if !self.rx_buf.is_empty() {
                let n = buf.len().min(self.rx_buf.len());
                buf[..n].copy_from_slice(&self.rx_buf[..n]);
                self.rx_buf.drain(..n);
                return Ok(n);
            }
            if self.tls.state() == TlsState::Closed {
                return Ok(0);
            }

            let mut wire = [0u8; 4096];
            for _ in 0..256 {
                let n = self.stream.read(&mut wire)?;
                if n == 0 {
                    let (app, _closed) = self.tls.process_app_bytes(&[])?;
                    if app.is_empty() {
                        return Ok(0);
                    }
                    let take = buf.len().min(app.len());
                    buf[..take].copy_from_slice(&app[..take]);
                    if take < app.len() {
                        self.rx_buf.extend_from_slice(&app[take..]);
                    }
                    return Ok(take);
                }

                let (app, closed) = self.tls.process_app_bytes(&wire[..n])?;
                if !app.is_empty() {
                    let take = buf.len().min(app.len());
                    buf[..take].copy_from_slice(&app[..take]);
                    if take < app.len() {
                        self.rx_buf.extend_from_slice(&app[take..]);
                    }
                    return Ok(take);
                }
                if closed {
                    return Ok(0);
                }
            }
            Err(Error::Errno(cairn_abi::errno::ERR_AGAIN))
        }

        /// Encrypt and transmit `buf` as TLS 1.3 application data record(s).
        pub fn write(&mut self, buf: &[u8]) -> Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let record = self.tls.encrypt_app_data(buf)?;
            self.stream.write_all(&record)?;
            Ok(buf.len())
        }

        /// Encrypt and transmit the entire `buf`.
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

        /// Send a TLS 1.3 `close_notify` alert and close the underlying [`TcpStream`].
        pub fn close(mut self) -> Result<()> {
            if self.tls.is_established()
                && let Ok(alert) = self.tls.build_close_notify()
            {
                let _ = self.stream.write_all(&alert);
            }
            self.stream.close()
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn tls_entropy_is_unique_and_connect_fails_cleanly_without_runtime() {
            let (r1, e1) = tls_entropy("example.com", 443);
            let (r2, e2) = tls_entropy("example.com", 443);
            assert_ne!(r1, [0u8; 32]);
            assert_ne!(e1, [0u8; 32]);
            assert_ne!(r1, e1);
            assert_ne!(r1, r2);
            assert_ne!(e1, e2);

            assert!(matches!(
                TlsStream::connect("example.com", 443),
                Err(Error::NotAvailable(_))
            ));
            assert!(matches!(
                TlsStream::connect_insecure("127.0.0.1", 8443),
                Err(Error::NotAvailable(_))
            ));
        }
    }
}
