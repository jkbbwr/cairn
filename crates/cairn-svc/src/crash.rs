//! Cairn OS Post-Mortem Crash Capture Service protocol (`cairn.crash.v1`).
//!
//! Captures structured post-mortem crash reports when a domain faults or trips a watchdog,
//! retains them in a bounded ring buffer (default 32 reports), formats human-readable
//! crash summaries with normalized PIE-relative PCs (`pc - load_bias`) for instant
//! symbolization with `just sym`, and produces pathless `cairn-store` persistence payloads
//! tagged `(owner:"crash", kind:"crash", name:"<service>-<crash_id>")`.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use cairn_abi::{CapId, Cqe, RingProducer, Sqe, errno};
use cairn_rt::{SlabView, UserBootstrap};

use crate::rpc::{RpcClient, SysRingOps};
use crate::wire::{TextWriter, WireReader, WireWriter};

/// Wire protocol identifier advertised by `crash-svc` in `broker-svc` and `SVC_OP_DESCRIBE`.
pub const CRASH_SVC_PROTOCOL: &str = "cairn.crash.v1";

/// Completion marker emitted via `OP_NOP` by `crash-svc` after parking cleanly on
/// [`crash_op::SHUTDOWN`].
pub const CRASH_SVC_SHUTDOWN_MARKER: u64 = 0xCAFE_BABE_0000_0031;

/// Pathless `cairn-store` owner tag for persisted crash reports.
pub const CRASH_STORE_OWNER: &str = "crash";

/// Pathless `cairn-store` kind tag for persisted crash reports.
pub const CRASH_STORE_KIND: &str = "crash";

/// Default shared `BufferSlab` slot used for outbound client RPC requests.
pub const CRASH_REQ_SLOT_IDX: u32 = 0;

/// Default shared `BufferSlab` slot used for inbound server RPC responses.
pub const CRASH_RESP_SLOT_IDX: u32 = 1;

/// Default byte offset within a `BufferSlab` slot.
pub const DEFAULT_IO_SLAB_OFFSET: u32 = 0;

/// Default bounded capacity of the in-RAM post-mortem crash ring.
pub const CRASH_RING_CAPACITY: usize = 32;

/// Maximum number of backtrace return addresses retained per [`CrashReport`].
pub const CRASH_MAX_BACKTRACE_FRAMES: usize = 16;

/// Maximum raw tail bytes captured from a dead domain's `FlightRecorder` ring (2 KiB).
pub const CRASH_MAX_FLIGHT_TAIL_BYTES: usize = 2048;

/// Maximum UTF-8 byte length of `CrashReport::service_name`.
pub const CRASH_MAX_SERVICE_NAME_LEN: usize = 64;

/// Maximum UTF-8 byte length of a formatted symbol annotation (`"<sym>+0x<off>"`).
pub const CRASH_MAX_SYMBOL_LEN: usize = 96;

/// Trailing wire magic (`"SYM1"`) marking an optional [`CrashSymbols`] section appended
/// immediately after an encoded [`CrashReport`] in [`crash_op::RECORD_CRASH`].
const CRASH_SYMBOLS_MAGIC: u32 = 0x5359_4D31;

/// Fixed wire size of [`CrashStats`] (40 bytes).
pub const CRASH_STATS_WIRE_SIZE: usize = 40;

/// High-bit tag applied to `OP_DOORBELL_RING` `user_data` values submitted on the
/// client's `SystemRing`.
const SYS_DOORBELL_UD_TAG: u64 = 0x4352_0000_0000_0000;

/// Architecture identifiers stored in [`CrashReport::arch`].
pub mod crash_arch {
    pub const AARCH64: u8 = 0;
    pub const X86_64: u8 = 1;
    pub const RISCV64: u8 = 2;

    /// Returns the human-readable architecture name for `arch`.
    #[inline]
    pub const fn name(arch: u8) -> &'static str {
        match arch {
            AARCH64 => "aarch64",
            X86_64 => "x86_64",
            RISCV64 => "riscv64",
            _ => "unknown",
        }
    }
}

/// Fault classification codes stored in [`CrashReport::fault_kind`].
pub mod crash_fault {
    pub const PAGE_FAULT: u8 = 0;
    pub const ILLEGAL_INSN: u8 = 1;
    pub const ACCESS_FAULT: u8 = 2;
    pub const PANIC: u8 = 3;
    pub const WATCHDOG_TIMEOUT: u8 = 4;

    /// Returns the human-readable fault classification label for `kind`.
    #[inline]
    pub const fn name(kind: u8) -> &'static str {
        match kind {
            PAGE_FAULT => "PageFault",
            ILLEGAL_INSN => "IllegalInsn",
            ACCESS_FAULT => "AccessFault",
            PANIC => "Panic",
            WATCHDOG_TIMEOUT => "WatchdogTimeout",
            _ => "Unknown",
        }
    }
}

/// Wire opcodes for the Cairn Post-Mortem Crash Capture Service (`cairn.crash.v1`).
pub mod crash_op {
    /// Ingest a [`CrashReport`] (Supervisor/System-gated). Assigns a monotonic `crash_id`,
    /// retains in the bounded 32-entry ring, and prepares a pathless `cairn-store` payload.
    /// - Request (`slot_idx = 0`): encoded [`CrashReport`]
    /// - Response: `Cqe { result: OK, aux32: retained_count, aux64: crash_id, .. }`
    pub const RECORD_CRASH: u16 = 1;

    /// List summaries of all retained crash reports (oldest to newest).
    /// - Request (`slot_idx = 1`): `len = max_resp_bytes`
    /// - Response (`slot_idx = 1`): `[count: u16][CrashSummary...]`
    pub const LIST_CRASHES: u16 = 2;

    /// Fetch a full binary [`CrashReport`] by `crash_id`.
    /// - Request (`slot_idx = 1`): `args[0] = crash_id`, `len = max_resp_bytes`
    /// - Response (`slot_idx = 1`): encoded [`CrashReport`]
    pub const GET_CRASH: u16 = 3;

    /// Fetch the formatted human-readable post-mortem report text by `crash_id`.
    /// - Request (`slot_idx = 1`): `args[0] = crash_id`, `len = max_resp_bytes`
    /// - Response (`slot_idx = 1`): UTF-8 bytes from [`CrashReport::format_text`]
    pub const GET_CRASH_TEXT: u16 = 4;

    /// Clear all retained crash reports from the in-RAM ring (Admin-gated).
    /// - Request: no slab payload
    /// - Response: `Cqe { result: OK, aux32: cleared_count, .. }`
    pub const CLEAR_CRASHES: u16 = 5;

    /// Query crash capture counters and ring occupancy ([`CrashStats`]).
    /// - Request (`slot_idx = 1`): `len = max_resp_bytes`
    /// - Response (`slot_idx = 1`): 40-byte encoded [`CrashStats`]
    pub const STATS: u16 = 6;

    /// Gracefully shut down and park `crash-svc`.
    pub const SHUTDOWN: u16 = 7;

    /// Universal service self-description (`0xFFFF`).
    pub const DESCRIBE: u16 = crate::SVC_OP_DESCRIBE;
}

/// Structured post-mortem crash report for a faulted Cairn domain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrashReport {
    pub crash_id: u64,
    pub domain_id: u32,
    pub vcore_id: u16,
    pub arch: u8,
    pub fault_kind: u8,
    pub service_name: String,
    pub mono_ns: u64,
    pub load_bias: u64,
    pub pc: u64,
    pub sp: u64,
    pub fp: u64,
    pub lr: u64,
    pub far: u64,
    pub esr: u64,
    pub backtrace: Vec<u64>,
    pub flight_tail: Vec<u8>,
}

/// Optional ELF `.symtab`/`.strtab` symbol annotations paired with a [`CrashReport`].
///
/// Carried as a backwards-compatible trailing section on [`crash_op::RECORD_CRASH`] so
/// existing callers constructing bare [`CrashReport`] structs remain wire-compatible.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrashSymbols {
    /// Resolved symbol+offset for `CrashReport::pc` (empty if unresolved).
    pub pc_sym: String,
    /// Resolved symbol+offset for `CrashReport::lr` (empty if unresolved).
    pub lr_sym: String,
    /// Resolved symbol+offset strings parallel to `CrashReport::backtrace`.
    pub backtrace_syms: Vec<String>,
}

impl CrashSymbols {
    /// Returns `true` when no symbol annotations are populated.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pc_sym.is_empty()
            && self.lr_sym.is_empty()
            && self.backtrace_syms.iter().all(String::is_empty)
    }

    fn clip_string(s: &mut String) {
        if s.len() > CRASH_MAX_SYMBOL_LEN {
            let cut = floor_char_boundary(s, CRASH_MAX_SYMBOL_LEN);
            s.truncate(cut);
        }
    }

    fn sanitize(&mut self, max_frames: usize) {
        Self::clip_string(&mut self.pc_sym);
        Self::clip_string(&mut self.lr_sym);
        if self.backtrace_syms.len() > max_frames {
            self.backtrace_syms.truncate(max_frames);
        }
        for sym in &mut self.backtrace_syms {
            Self::clip_string(sym);
        }
    }

    fn encoded_len_hint(&self) -> usize {
        if self.is_empty() {
            return 0;
        }
        let mut n = 4 + 2 + self.pc_sym.len() + 2 + self.lr_sym.len() + 2;
        for s in &self.backtrace_syms {
            n += 2 + s.len();
        }
        n
    }
}

/// Lightweight `no_std` Rust v0 (`_R...`, RFC 2603) symbol path demangler.
/// Extracts the human-readable module/type/function path (e.g. `cairn_svc::rpc::RpcClient::wait_for_cqe_inner`)
/// while stripping crate disambiguators and verbose generic parameter lists for compact crash traces.
pub fn demangle_rust_v0(sym: &str) -> Option<String> {
    let body = sym.strip_prefix("_R")?;
    let bytes = body.as_bytes();
    if bytes.is_empty() {
        return None;
    }

    struct V0Parser<'a> {
        bytes: &'a [u8],
        pos: usize,
    }

    impl<'a> V0Parser<'a> {
        fn peek(&self) -> Option<u8> {
            self.bytes.get(self.pos).copied()
        }

        fn next(&mut self) -> Option<u8> {
            let b = self.peek()?;
            self.pos += 1;
            Some(b)
        }

        /// Parse RFC 2603 base-62 number terminated by `_`:
        /// `_` -> 0, `<digit>_` -> digit + 1, etc.
        fn parse_base62(&mut self) -> Option<usize> {
            let mut acc: usize = 0;
            let mut any = false;
            loop {
                let b = self.next()?;
                if b == b'_' {
                    return Some(if any { acc.checked_add(1)? } else { 0 });
                }
                let d = match b {
                    b'0'..=b'9' => (b - b'0') as usize,
                    b'a'..=b'z' => (b - b'a') as usize + 10,
                    b'A'..=b'Z' => (b - b'A') as usize + 36,
                    _ => return None,
                };
                acc = acc.checked_mul(62)?.checked_add(d)?;
                any = true;
            }
        }

        fn parse_disambiguator(&mut self) -> Option<()> {
            if self.peek() == Some(b's') {
                self.pos += 1;
                let _ = self.parse_base62()?;
            }
            Some(())
        }

        fn parse_ident(&mut self) -> Option<&'a str> {
            self.parse_disambiguator()?;
            if self.peek() == Some(b'u') {
                self.pos += 1;
            }
            let num_start = self.pos;
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
            if self.pos == num_start {
                return None;
            }
            let len: usize = core::str::from_utf8(&self.bytes[num_start..self.pos])
                .ok()?
                .parse()
                .ok()?;
            if self.peek() == Some(b'_') {
                self.pos += 1;
            }
            let end = self.pos.checked_add(len)?;
            if end > self.bytes.len() {
                return None;
            }
            let s = core::str::from_utf8(&self.bytes[self.pos..end]).ok()?;
            self.pos = end;
            Some(s)
        }

        fn parse_path(&mut self, depth: u8) -> Option<String> {
            if depth > 16 {
                return None;
            }
            match self.next()? {
                b'C' => {
                    let id = self.parse_ident()?;
                    Some(String::from(id))
                }
                b'M' => {
                    // Inherent impl: `M <impl-path> <type>`
                    self.parse_disambiguator()?;
                    let _impl_path = self.parse_path(depth + 1)?;
                    self.parse_type(depth + 1)
                }
                b'X' => {
                    // Trait impl: `X <impl-path> <type> <trait-path>`
                    self.parse_disambiguator()?;
                    let _impl_path = self.parse_path(depth + 1)?;
                    let ty = self.parse_type(depth + 1)?;
                    let _trait_path = self.parse_path(depth + 1)?;
                    Some(ty)
                }
                b'Y' => {
                    let ty = self.parse_type(depth + 1)?;
                    let _trait_path = self.parse_path(depth + 1)?;
                    Some(ty)
                }
                b'N' => {
                    let ns = self.next()?;
                    let parent = self.parse_path(depth + 1)?;
                    let id = self.parse_ident()?;
                    if id.is_empty() {
                        match ns {
                            b'C' => Some(format!("{parent}::{{closure}}")),
                            b'S' => Some(format!("{parent}::{{shim}}")),
                            _ => Some(parent),
                        }
                    } else if parent.is_empty() {
                        Some(String::from(id))
                    } else {
                        Some(format!("{parent}::{id}"))
                    }
                }
                b'I' => {
                    // Generic instantiation: return the base path cleanly without noisy type args.
                    let base = self.parse_path(depth + 1)?;
                    if depth > 0 {
                        // Skip `<generic-arg>* E` so outer `N`/`M`/`X` parsers stay aligned.
                        while let Some(b) = self.peek() {
                            if b == b'E' {
                                self.pos += 1;
                                break;
                            }
                            if b == b'L' {
                                self.pos += 1;
                                let _ = self.parse_base62()?;
                            } else if b == b'K' {
                                self.pos += 1;
                                let _ = self.parse_type(depth + 1)?;
                                // Const hex payload terminated by `_`
                                while let Some(cb) = self.next() {
                                    if cb == b'_' {
                                        break;
                                    }
                                }
                            } else if self.parse_type(depth + 1).is_none() {
                                break;
                            }
                        }
                    }
                    Some(base)
                }
                b'B' => {
                    let target = self.parse_base62()?;
                    if target >= self.bytes.len() {
                        return None;
                    }
                    let mut sub = V0Parser {
                        bytes: self.bytes,
                        pos: target,
                    };
                    sub.parse_path(depth + 1)
                }
                _ => None,
            }
        }

        fn parse_type(&mut self, depth: u8) -> Option<String> {
            if depth > 16 {
                return None;
            }
            let b = self.peek()?;
            match b {
                b'C' | b'M' | b'X' | b'Y' | b'N' | b'I' => self.parse_path(depth + 1),
                b'B' => {
                    self.pos += 1;
                    let target = self.parse_base62()?;
                    if target >= self.bytes.len() {
                        return None;
                    }
                    let mut sub = V0Parser {
                        bytes: self.bytes,
                        pos: target,
                    };
                    sub.parse_type(depth + 1)
                }
                b'R' | b'Q' => {
                    self.pos += 1;
                    if self.peek() == Some(b'L') {
                        self.pos += 1;
                        let _ = self.parse_base62()?;
                    }
                    let inner = self.parse_type(depth + 1)?;
                    Some(if b == b'Q' {
                        format!("&mut {inner}")
                    } else {
                        format!("&{inner}")
                    })
                }
                b'P' | b'O' => {
                    self.pos += 1;
                    let inner = self.parse_type(depth + 1)?;
                    Some(if b == b'O' {
                        format!("*mut {inner}")
                    } else {
                        format!("*const {inner}")
                    })
                }
                b'S' => {
                    self.pos += 1;
                    let inner = self.parse_type(depth + 1)?;
                    Some(format!("[{inner}]"))
                }
                b'a' => { self.pos += 1; Some(String::from("i8")) }
                b'b' => { self.pos += 1; Some(String::from("bool")) }
                b'c' => { self.pos += 1; Some(String::from("char")) }
                b'd' => { self.pos += 1; Some(String::from("f64")) }
                b'e' => { self.pos += 1; Some(String::from("str")) }
                b'f' => { self.pos += 1; Some(String::from("f32")) }
                b'h' => { self.pos += 1; Some(String::from("u8")) }
                b'i' => { self.pos += 1; Some(String::from("isize")) }
                b'j' => { self.pos += 1; Some(String::from("usize")) }
                b'l' => { self.pos += 1; Some(String::from("i32")) }
                b'm' => { self.pos += 1; Some(String::from("u32")) }
                b's' => { self.pos += 1; Some(String::from("i16")) }
                b't' => { self.pos += 1; Some(String::from("u16")) }
                b'u' => { self.pos += 1; Some(String::from("()")) }
                b'x' => { self.pos += 1; Some(String::from("i64")) }
                b'y' => { self.pos += 1; Some(String::from("u64")) }
                b'z' => { self.pos += 1; Some(String::from("!")) }
                _ => None,
            }
        }
    }

    let mut parser = V0Parser { bytes, pos: 0 };
    let path = parser.parse_path(0)?;
    if path.is_empty() { None } else { Some(path) }
}

/// Lightweight `no_std` demangler for Rust legacy (`_ZN...E`) and v0 (`_R...`) symbol names,
/// stripping compiler disambiguator hashes for readable crash backtraces.
pub fn demangle_rust_legacy(sym: &str) -> String {
    if sym.starts_with("_R")
        && let Some(v0) = demangle_rust_v0(sym)
    {
        return v0;
    }
    let Some(rest) = sym.strip_prefix("_ZN").and_then(|s| s.strip_suffix('E')) else {
        return String::from(sym);
    };
    let bytes = rest.as_bytes();
    let mut pos = 0usize;
    let mut parts: Vec<String> = Vec::new();
    while pos < bytes.len() {
        let num_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == num_start {
            return String::from(sym);
        }
        let Ok(len) = rest[num_start..pos].parse::<usize>() else {
            return String::from(sym);
        };
        if pos.saturating_add(len) > bytes.len() {
            return String::from(sym);
        }
        let raw_part = &rest[pos..pos + len];
        pos += len;
        let cleaned = raw_part
            .replace("$LT$", "<")
            .replace("$GT$", ">")
            .replace("$LP$", "(")
            .replace("$RP$", ")")
            .replace("$C$", ",")
            .replace("$SP$", "@")
            .replace("$BP$", "*")
            .replace("$RF$", "&")
            .replace("$u20$", " ")
            .replace("$u27$", "'")
            .replace("$u5b$", "[")
            .replace("$u5d$", "]")
            .replace("$u7b$", "{")
            .replace("$u7d$", "}")
            .replace("..", "::");
        parts.push(cleaned);
    }
    if parts.is_empty() {
        return String::from(sym);
    }
    if let Some(last) = parts.last()
        && last.len() == 17
        && last.starts_with('h')
        && last.as_bytes()[1..].iter().all(|b| b.is_ascii_hexdigit())
    {
        parts.pop();
    }
    parts.join("::")
}

/// Formats a resolved ELF symbol name and byte offset as `"<name>+0x<off>"`,
/// demangling Rust legacy symbol names and clamping cleanly to [`CRASH_MAX_SYMBOL_LEN`]
/// while preserving `+0x<off>`.
pub fn format_symbol_offset(name: &str, offset: u64) -> String {
    let readable = demangle_rust_legacy(name);
    let suffix = format!("+{offset:#x}");
    let max_name = CRASH_MAX_SYMBOL_LEN.saturating_sub(suffix.len());
    let clipped = if readable.len() > max_name {
        &readable[..floor_char_boundary(&readable, max_name)]
    } else {
        readable.as_str()
    };
    format!("{clipped}{suffix}")
}

/// Compact summary row returned by [`crash_op::LIST_CRASHES`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrashSummary {
    pub crash_id: u64,
    pub domain_id: u32,
    pub service_name: String,
    pub fault_kind: u8,
    pub pc: u64,
    pub mono_ns: u64,
}

/// Telemetry counters returned by [`crash_op::STATS`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CrashStats {
    pub total_recorded: u64,
    pub retained_count: u32,
    pub ring_capacity: u32,
    pub evicted_count: u64,
    pub latest_crash_id: u64,
    pub requests_served: u64,
}

/// Store-ready persistence payload generated on crash ingestion under Cairn's pathless
/// `cairn-store` convention (`owner:"crash"`, `kind:"crash"`, `name:"<svc>-<crash_id>"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrashStorePayload {
    pub crash_id: u64,
    pub owner: &'static str,
    pub kind: &'static str,
    pub name: String,
    pub text: String,
    pub binary: Vec<u8>,
}

/// Sanitizes a service name into a pathless, dot-free `cairn-store` object name prefix.
pub fn sanitize_service_name(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars().take(CRASH_MAX_SERVICE_NAME_LEN) {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        String::from("unknown")
    } else {
        String::from(trimmed)
    }
}

impl CrashReport {
    /// Computes the PIE-relative offset `addr - self.load_bias` when `addr >= self.load_bias`.
    #[inline]
    pub const fn relative_addr(&self, addr: u64) -> Option<u64> {
        addr.checked_sub(self.load_bias)
    }

    /// Returns the pathless `cairn-store` object name (`"<sanitized_service>-<crash_id>"`,
    /// guaranteed to contain no dots or path separators).
    pub fn store_name(&self) -> String {
        format!("{}-{}", sanitize_service_name(&self.service_name), self.crash_id)
    }

    /// Builds the compact [`CrashSummary`] view for this report.
    pub fn summary(&self) -> CrashSummary {
        CrashSummary {
            crash_id: self.crash_id,
            domain_id: self.domain_id,
            service_name: self.service_name.clone(),
            fault_kind: self.fault_kind,
            pc: self.pc,
            mono_ns: self.mono_ns,
        }
    }

    /// Builds a store-ready [`CrashStorePayload`] tagged
    /// `(owner:"crash", kind:"crash", name:"<svc>-<crash_id>")`.
    pub fn to_store_payload(&self) -> CrashStorePayload {
        self.to_store_payload_with_symbols(&CrashSymbols::default())
    }

    /// Builds a store-ready [`CrashStorePayload`] including optional resolved ELF symbols.
    pub fn to_store_payload_with_symbols(&self, syms: &CrashSymbols) -> CrashStorePayload {
        let mut binary = vec![0u8; self.encoded_len_hint() + syms.encoded_len_hint() + 16];
        let mut w = WireWriter::new(&mut binary);
        if !encode_crash_report_with_symbols(&mut w, self, syms) {
            let _ = encode_crash_report(&mut w, self);
        }
        let len = w.finish();
        binary.truncate(len);
        CrashStorePayload {
            crash_id: self.crash_id,
            owner: CRASH_STORE_OWNER,
            kind: CRASH_STORE_KIND,
            name: self.store_name(),
            text: self.format_text_with_symbols(syms),
            binary,
        }
    }

    fn encoded_len_hint(&self) -> usize {
        96 + self.service_name.len() + self.backtrace.len() * 8 + self.flight_tail.len()
    }

    /// Formats a human-readable post-mortem crash report showing normalized relative PCs
    /// (`pc - load_bias`) for instant symbolization with `just sym`.
    pub fn format_text(&self) -> String {
        self.format_text_with_symbols(&CrashSymbols::default())
    }

    /// Formats a human-readable post-mortem crash report with optional resolved ELF
    /// symbol names (`<sym+0xoff>`) displayed alongside PC, LR, and backtrace offsets.
    pub fn format_text_with_symbols(&self, syms: &CrashSymbols) -> String {
        let mut out = String::with_capacity(512);
        let _ = writeln!(out, "=== Cairn Crash Report #{} ===", self.crash_id);
        let _ = writeln!(
            out,
            "service: {}  store: (owner:{}, kind:{}, name:{})",
            if self.service_name.is_empty() {
                "unknown"
            } else {
                &self.service_name
            },
            CRASH_STORE_OWNER,
            CRASH_STORE_KIND,
            self.store_name(),
        );
        let _ = writeln!(
            out,
            "domain: {}  vcore: {}  arch: {}  fault: {}",
            self.domain_id,
            self.vcore_id,
            crash_arch::name(self.arch),
            crash_fault::name(self.fault_kind),
        );
        let _ = writeln!(
            out,
            "mono_ns: {}  load_bias: 0x{:016x}",
            self.mono_ns, self.load_bias
        );

        match self.relative_addr(self.pc) {
            Some(rel) => {
                if !syms.pc_sym.is_empty() {
                    let _ = writeln!(
                        out,
                        "pc:  0x{:016x}  (rel +0x{:016x})  <{}>",
                        self.pc, rel, syms.pc_sym
                    );
                } else {
                    let _ = writeln!(out, "pc:  0x{:016x}  (rel +0x{:016x})", self.pc, rel);
                }
            }
            None => {
                if !syms.pc_sym.is_empty() {
                    let _ = writeln!(
                        out,
                        "pc:  0x{:016x}  (rel <below-bias>)  <{}>",
                        self.pc, syms.pc_sym
                    );
                } else {
                    let _ = writeln!(out, "pc:  0x{:016x}  (rel <below-bias>)", self.pc);
                }
            }
        }
        match self.relative_addr(self.lr) {
            Some(rel) => {
                if !syms.lr_sym.is_empty() {
                    let _ = writeln!(
                        out,
                        "lr:  0x{:016x}  (rel +0x{:016x})  <{}>",
                        self.lr, rel, syms.lr_sym
                    );
                } else {
                    let _ = writeln!(out, "lr:  0x{:016x}  (rel +0x{:016x})", self.lr, rel);
                }
            }
            None => {
                if !syms.lr_sym.is_empty() {
                    let _ = writeln!(out, "lr:  0x{:016x}  <{}>", self.lr, syms.lr_sym);
                } else {
                    let _ = writeln!(out, "lr:  0x{:016x}", self.lr);
                }
            }
        }
        let _ = writeln!(out, "sp:  0x{:016x}  fp:  0x{:016x}", self.sp, self.fp);
        let _ = writeln!(out, "far: 0x{:016x}  esr: 0x{:016x}", self.far, self.esr);

        let _ = writeln!(out, "backtrace ({} frames):", self.backtrace.len());
        for (idx, &addr) in self.backtrace.iter().enumerate() {
            let sym = syms
                .backtrace_syms
                .get(idx)
                .map(String::as_str)
                .unwrap_or("");
            match self.relative_addr(addr) {
                Some(rel) => {
                    if !sym.is_empty() {
                        let _ = writeln!(
                            out,
                            "  #{:02} 0x{:016x} (rel +0x{:016x})  <{}>",
                            idx, addr, rel, sym
                        );
                    } else {
                        let _ = writeln!(out, "  #{:02} 0x{:016x} (rel +0x{:016x})", idx, addr, rel);
                    }
                }
                None => {
                    if !sym.is_empty() {
                        let _ = writeln!(out, "  #{:02} 0x{:016x}  <{}>", idx, addr, sym);
                    } else {
                        let _ = writeln!(out, "  #{:02} 0x{:016x}", idx, addr);
                    }
                }
            }
        }

        let _ = write!(out, "flight_tail ({} bytes)", self.flight_tail.len());
        if !self.flight_tail.is_empty() {
            let preview_len = self.flight_tail.len().min(32);
            out.push_str(": ");
            for &b in &self.flight_tail[..preview_len] {
                let _ = write!(out, "{:02x}", b);
            }
            if self.flight_tail.len() > preview_len {
                out.push_str("...");
            }
        }
        out.push('\n');
        out
    }
}

impl CrashStats {
    /// Serializes [`CrashStats`] into 40 little-endian wire bytes.
    pub fn to_bytes(&self) -> [u8; CRASH_STATS_WIRE_SIZE] {
        let mut buf = [0u8; CRASH_STATS_WIRE_SIZE];
        let mut w = WireWriter::new(&mut buf);
        let _ = w.write_u64(self.total_recorded);
        let _ = w.write_u32(self.retained_count);
        let _ = w.write_u32(self.ring_capacity);
        let _ = w.write_u64(self.evicted_count);
        let _ = w.write_u64(self.latest_crash_id);
        let _ = w.write_u64(self.requests_served);
        buf
    }

    /// Decodes [`CrashStats`] from 40 little-endian wire bytes.
    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < CRASH_STATS_WIRE_SIZE {
            return None;
        }
        let mut r = WireReader::new(buf);
        Some(Self {
            total_recorded: r.read_u64()?,
            retained_count: r.read_u32()?,
            ring_capacity: r.read_u32()?,
            evicted_count: r.read_u64()?,
            latest_crash_id: r.read_u64()?,
            requests_served: r.read_u64()?,
        })
    }
}

/// Encodes a [`CrashReport`] into `w`.
pub fn encode_crash_report(w: &mut WireWriter<'_>, rep: &CrashReport) -> bool {
    let mark = w.checkpoint();
    let bt_len = rep.backtrace.len().min(CRASH_MAX_BACKTRACE_FRAMES);
    let ft_len = rep.flight_tail.len().min(CRASH_MAX_FLIGHT_TAIL_BYTES);
    let svc_bytes = rep.service_name.as_bytes();
    let svc_clipped = &rep.service_name[..floor_char_boundary(&rep.service_name, svc_bytes.len().min(CRASH_MAX_SERVICE_NAME_LEN))];

    if !w.write_u64(rep.crash_id)
        || !w.write_u32(rep.domain_id)
        || !w.write_u16(rep.vcore_id)
        || !w.write_u8(rep.arch)
        || !w.write_u8(rep.fault_kind)
        || !w.write_str16(svc_clipped)
        || !w.write_u64(rep.mono_ns)
        || !w.write_u64(rep.load_bias)
        || !w.write_u64(rep.pc)
        || !w.write_u64(rep.sp)
        || !w.write_u64(rep.fp)
        || !w.write_u64(rep.lr)
        || !w.write_u64(rep.far)
        || !w.write_u64(rep.esr)
        || !w.write_u16(bt_len as u16)
    {
        w.rewind(mark);
        return false;
    }
    for &frame in &rep.backtrace[..bt_len] {
        if !w.write_u64(frame) {
            w.rewind(mark);
            return false;
        }
    }
    if !w.write_bytes16(&rep.flight_tail[..ft_len]) {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes a [`CrashReport`] from `r`.
pub fn decode_crash_report(r: &mut WireReader<'_>) -> Option<CrashReport> {
    let crash_id = r.read_u64()?;
    let domain_id = r.read_u32()?;
    let vcore_id = r.read_u16()?;
    let arch = r.read_u8()?;
    let fault_kind = r.read_u8()?;
    let service_name = String::from(r.read_str16()?);
    let mono_ns = r.read_u64()?;
    let load_bias = r.read_u64()?;
    let pc = r.read_u64()?;
    let sp = r.read_u64()?;
    let fp = r.read_u64()?;
    let lr = r.read_u64()?;
    let far = r.read_u64()?;
    let esr = r.read_u64()?;
    let bt_count = r.read_u16()? as usize;
    if bt_count > CRASH_MAX_BACKTRACE_FRAMES {
        return None;
    }
    let mut backtrace = Vec::with_capacity(bt_count);
    for _ in 0..bt_count {
        backtrace.push(r.read_u64()?);
    }
    let flight_slice = r.read_bytes16()?;
    if flight_slice.len() > CRASH_MAX_FLIGHT_TAIL_BYTES {
        return None;
    }
    Some(CrashReport {
        crash_id,
        domain_id,
        vcore_id,
        arch,
        fault_kind,
        service_name,
        mono_ns,
        load_bias,
        pc,
        sp,
        fp,
        lr,
        far,
        esr,
        backtrace,
        flight_tail: flight_slice.to_vec(),
    })
}

fn clip_symbol(s: &str) -> &str {
    &s[..floor_char_boundary(s, s.len().min(CRASH_MAX_SYMBOL_LEN))]
}

/// Encodes [`CrashSymbols`] (preceded by [`CRASH_SYMBOLS_MAGIC`]) into `w`.
pub fn encode_crash_symbols(w: &mut WireWriter<'_>, syms: &CrashSymbols) -> bool {
    let mark = w.checkpoint();
    let bt_len = syms.backtrace_syms.len().min(CRASH_MAX_BACKTRACE_FRAMES);
    if !w.write_u32(CRASH_SYMBOLS_MAGIC)
        || !w.write_str16(clip_symbol(&syms.pc_sym))
        || !w.write_str16(clip_symbol(&syms.lr_sym))
        || !w.write_u16(bt_len as u16)
    {
        w.rewind(mark);
        return false;
    }
    for s in &syms.backtrace_syms[..bt_len] {
        if !w.write_str16(clip_symbol(s)) {
            w.rewind(mark);
            return false;
        }
    }
    true
}

/// Decodes a [`CrashSymbols`] section (starting with [`CRASH_SYMBOLS_MAGIC`]) from `r`.
pub fn decode_crash_symbols(r: &mut WireReader<'_>) -> Option<CrashSymbols> {
    if r.read_u32()? != CRASH_SYMBOLS_MAGIC {
        return None;
    }
    let pc_sym = String::from(r.read_str16()?);
    let lr_sym = String::from(r.read_str16()?);
    let bt_count = r.read_u16()? as usize;
    if bt_count > CRASH_MAX_BACKTRACE_FRAMES {
        return None;
    }
    let mut backtrace_syms = Vec::with_capacity(bt_count);
    for _ in 0..bt_count {
        backtrace_syms.push(String::from(r.read_str16()?));
    }
    let mut syms = CrashSymbols {
        pc_sym,
        lr_sym,
        backtrace_syms,
    };
    syms.sanitize(CRASH_MAX_BACKTRACE_FRAMES);
    Some(syms)
}

/// Encodes a [`CrashReport`] followed by optional [`CrashSymbols`] into `w`.
pub fn encode_crash_report_with_symbols(
    w: &mut WireWriter<'_>,
    rep: &CrashReport,
    syms: &CrashSymbols,
) -> bool {
    let mark = w.checkpoint();
    if !encode_crash_report(w, rep) {
        w.rewind(mark);
        return false;
    }
    if !syms.is_empty() && !encode_crash_symbols(w, syms) {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes a [`CrashReport`] and optional trailing [`CrashSymbols`] from `r`.
pub fn decode_crash_report_with_symbols(r: &mut WireReader<'_>) -> Option<(CrashReport, CrashSymbols)> {
    let report = decode_crash_report(r)?;
    let symbols = if r.remaining() >= 4 {
        decode_crash_symbols(r).unwrap_or_default()
    } else {
        CrashSymbols::default()
    };
    Some((report, symbols))
}

/// Encodes a [`CrashSummary`] into `w`.
pub fn encode_crash_summary(w: &mut WireWriter<'_>, s: &CrashSummary) -> bool {
    let mark = w.checkpoint();
    if !w.write_u64(s.crash_id)
        || !w.write_u32(s.domain_id)
        || !w.write_str16(&s.service_name)
        || !w.write_u8(s.fault_kind)
        || !w.write_u64(s.pc)
        || !w.write_u64(s.mono_ns)
    {
        w.rewind(mark);
        return false;
    }
    true
}

/// Decodes a [`CrashSummary`] from `r`.
pub fn decode_crash_summary(r: &mut WireReader<'_>) -> Option<CrashSummary> {
    Some(CrashSummary {
        crash_id: r.read_u64()?,
        domain_id: r.read_u32()?,
        service_name: String::from(r.read_str16()?),
        fault_kind: r.read_u8()?,
        pc: r.read_u64()?,
        mono_ns: r.read_u64()?,
    })
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

struct RetainedCrash {
    report: CrashReport,
    symbols: CrashSymbols,
}

/// Pure `#![no_std]` post-mortem crash ring engine (`cairn.crash.v1`).
///
/// Host-testable with zero OS dependencies; wrapped by `userspace/crash-svc` for bare-metal
/// PIE execution.
pub struct CrashEngine {
    reports: VecDeque<RetainedCrash>,
    capacity: usize,
    next_crash_id: u64,
    total_recorded: u64,
    evicted_count: u64,
    requests_served: u64,
}

impl CrashEngine {
    /// Creates a new [`CrashEngine`] with the default bounded capacity
    /// ([`CRASH_RING_CAPACITY`] = 32 reports).
    pub const fn new() -> Self {
        Self::with_capacity(CRASH_RING_CAPACITY)
    }

    /// Creates a new [`CrashEngine`] with a custom bounded ring capacity (clamped to >= 1).
    pub const fn with_capacity(capacity: usize) -> Self {
        let cap = if capacity == 0 { 1 } else { capacity };
        Self {
            reports: VecDeque::new(),
            capacity: cap,
            next_crash_id: 1,
            total_recorded: 0,
            evicted_count: 0,
            requests_served: 0,
        }
    }

    /// Returns `true` if `op` acquires a shared `BufferSlab` slot in `prepare_sqe`.
    #[inline]
    pub const fn op_uses_slab(op: u16) -> bool {
        matches!(
            op,
            crash_op::RECORD_CRASH
                | crash_op::LIST_CRASHES
                | crash_op::GET_CRASH
                | crash_op::GET_CRASH_TEXT
                | crash_op::STATS
        )
    }

    /// Current crash capture statistics.
    pub fn stats(&self) -> CrashStats {
        CrashStats {
            total_recorded: self.total_recorded,
            retained_count: self.reports.len() as u32,
            ring_capacity: self.capacity as u32,
            evicted_count: self.evicted_count,
            latest_crash_id: self.reports.back().map_or(0, |r| r.report.crash_id),
            requests_served: self.requests_served,
        }
    }

    /// Writes the universal `SVC_OP_DESCRIBE` self-description payload into `dst`.
    pub fn write_describe(&self, dst: &mut [u8]) -> usize {
        let mut tw = TextWriter::new(dst);
        tw.write_str("service=crash-svc proto=");
        tw.write_str(CRASH_SVC_PROTOCOL);
        tw.write_str(" retained=");
        tw.write_u64(self.reports.len() as u64);
        tw.write_str("/");
        tw.write_u64(self.capacity as u64);
        tw.write_str(" total=");
        tw.write_u64(self.total_recorded);
        tw.write_str(" evicted=");
        tw.write_u64(self.evicted_count);
        tw.write_str(" store=");
        tw.write_str(CRASH_STORE_OWNER);
        tw.write_str(":");
        tw.write_str(CRASH_STORE_KIND);
        tw.write_str(" reqs=");
        tw.write_u64(self.requests_served);
        tw.written()
    }

    /// Ingests a post-mortem [`CrashReport`] (Supervisor/System-gated).
    ///
    /// Assigns a monotonic `crash_id`, enforces bounded backtrace (16 frames) and flight
    /// recorder tail (2 KiB) caps, fills `mono_ns` if zero, evicts the oldest report when
    /// the ring is full, and returns the store-ready [`CrashStorePayload`].
    pub fn record_crash(
        &mut self,
        is_system: bool,
        report: CrashReport,
        now_mono_ns: u64,
    ) -> Result<CrashStorePayload, i64> {
        self.record_crash_with_symbols(is_system, report, CrashSymbols::default(), now_mono_ns)
    }

    /// Ingests a post-mortem [`CrashReport`] together with resolved ELF [`CrashSymbols`]
    /// (Supervisor/System-gated).
    pub fn record_crash_with_symbols(
        &mut self,
        is_system: bool,
        mut report: CrashReport,
        mut symbols: CrashSymbols,
        now_mono_ns: u64,
    ) -> Result<CrashStorePayload, i64> {
        if !is_system {
            return Err(errno::ERR_PERM);
        }
        let crash_id = self.next_crash_id;
        self.next_crash_id = self
            .next_crash_id
            .checked_add(1)
            .ok_or(errno::ERR_OVERFLOW)?;

        report.crash_id = crash_id;
        if report.mono_ns == 0 {
            report.mono_ns = now_mono_ns;
        }
        if report.service_name.len() > CRASH_MAX_SERVICE_NAME_LEN {
            let cut = floor_char_boundary(&report.service_name, CRASH_MAX_SERVICE_NAME_LEN);
            report.service_name.truncate(cut);
        }
        if report.backtrace.len() > CRASH_MAX_BACKTRACE_FRAMES {
            report.backtrace.truncate(CRASH_MAX_BACKTRACE_FRAMES);
        }
        if report.flight_tail.len() > CRASH_MAX_FLIGHT_TAIL_BYTES {
            // Preserve the most recent tail bytes (up to 2 KiB).
            let keep_from = report.flight_tail.len() - CRASH_MAX_FLIGHT_TAIL_BYTES;
            report.flight_tail.drain(..keep_from);
        }
        symbols.sanitize(CRASH_MAX_BACKTRACE_FRAMES);

        let payload = report.to_store_payload_with_symbols(&symbols);

        if self.reports.len() >= self.capacity {
            let _ = self.reports.pop_front();
            self.evicted_count = self.evicted_count.saturating_add(1);
        }
        self.reports.push_back(RetainedCrash { report, symbols });
        self.total_recorded = self.total_recorded.saturating_add(1);
        Ok(payload)
    }

    /// Lists summaries of all retained crash reports in chronological order.
    pub fn list_crashes(&self) -> Vec<CrashSummary> {
        self.reports.iter().map(|e| e.report.summary()).collect()
    }

    /// Fetches a retained [`CrashReport`] by `crash_id`.
    pub fn get_crash(&self, crash_id: u64) -> Result<&CrashReport, i64> {
        self.reports
            .iter()
            .find(|r| r.report.crash_id == crash_id)
            .map(|r| &r.report)
            .ok_or(errno::ERR_INVAL)
    }

    /// Fetches the retained [`CrashSymbols`] for `crash_id`.
    pub fn get_crash_symbols(&self, crash_id: u64) -> Result<&CrashSymbols, i64> {
        self.reports
            .iter()
            .find(|r| r.report.crash_id == crash_id)
            .map(|r| &r.symbols)
            .ok_or(errno::ERR_INVAL)
    }

    /// Fetches the formatted human-readable post-mortem report text by `crash_id`
    /// (including resolved ELF symbols when captured).
    pub fn get_crash_text(&self, crash_id: u64) -> Result<String, i64> {
        let entry = self
            .reports
            .iter()
            .find(|r| r.report.crash_id == crash_id)
            .ok_or(errno::ERR_INVAL)?;
        Ok(entry.report.format_text_with_symbols(&entry.symbols))
    }

    /// Clears all retained crash reports (Admin-gated). Returns the number of cleared reports.
    pub fn clear_crashes(&mut self, is_admin: bool) -> Result<u32, i64> {
        if !is_admin {
            return Err(errno::ERR_PERM);
        }
        let n = self.reports.len() as u32;
        self.reports.clear();
        Ok(n)
    }

    /// Dispatches one `cairn.crash.v1` SQE against `slab`.
    ///
    /// Returns `(cqe, should_shutdown)`.
    pub fn handle_sqe(
        &mut self,
        slab: &mut SlabView,
        sqe: &Sqe,
        acquire_err: i64,
        is_system: bool,
        is_admin: bool,
        now_mono_ns: u64,
    ) -> (Cqe, bool) {
        self.requests_served = self.requests_served.saturating_add(1);
        let slot_size = slab.slot_size() as usize;

        match sqe.opcode {
            crash_op::RECORD_CRASH => {
                if acquire_err != errno::OK {
                    return (Cqe::simple(sqe.user_data, acquire_err, 0), false);
                }
                let Some(req) = slab
                    .slot_slice(sqe.slot_idx, sqe.slab_offset, sqe.len)
                    .map(<[u8]>::to_vec)
                else {
                    return (Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0), false);
                };
                let mut r = WireReader::new(&req);
                let cqe = match decode_crash_report_with_symbols(&mut r) {
                    Some((report, symbols)) => {
                        match self.record_crash_with_symbols(is_system, report, symbols, now_mono_ns) {
                            Ok(payload) => Cqe {
                                user_data: sqe.user_data,
                                result: errno::OK,
                                flags: 0,
                                aux32: self.reports.len() as u32,
                                aux64: payload.crash_id,
                            },
                            Err(e) => Cqe::simple(sqe.user_data, e, 0),
                        }
                    }
                    None => Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0),
                };
                (cqe, false)
            }

            crash_op::LIST_CRASHES => {
                if acquire_err != errno::OK {
                    return (Cqe::simple(sqe.user_data, acquire_err, 0), false);
                }
                let max_resp = (sqe.len as usize).min(slot_size);
                let mut out = vec![0u8; max_resp];
                let mut w = WireWriter::new(&mut out);
                let cqe = if !w.write_u16(0) {
                    Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                } else {
                    let mut count = 0u16;
                    for entry in &self.reports {
                        let summary = entry.report.summary();
                        if !encode_crash_summary(&mut w, &summary) {
                            break;
                        }
                        count = count.saturating_add(1);
                    }
                    let _ = w.patch_u16(0, count);
                    let n = w.finish();
                    if slab.write_from(sqe.slot_idx, sqe.slab_offset, &out[..n]) {
                        Cqe::slab(
                            sqe.user_data,
                            n as i64,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            count as u32,
                        )
                    } else {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    }
                };
                (cqe, false)
            }

            crash_op::GET_CRASH => {
                if acquire_err != errno::OK {
                    return (Cqe::simple(sqe.user_data, acquire_err, 0), false);
                }
                let crash_id = sqe.args[0];
                let cqe = match self.get_crash(crash_id) {
                    Ok(rep) => {
                        let max_resp = (sqe.len as usize).min(slot_size);
                        let mut out = vec![0u8; max_resp];
                        let mut w = WireWriter::new(&mut out);
                        if encode_crash_report(&mut w, rep) {
                            let n = w.finish();
                            if slab.write_from(sqe.slot_idx, sqe.slab_offset, &out[..n]) {
                                Cqe::slab(
                                    sqe.user_data,
                                    n as i64,
                                    0,
                                    sqe.slab_slot,
                                    sqe.slab_gen,
                                    sqe.slot_idx,
                                    rep.crash_id as u32,
                                )
                            } else {
                                Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                            }
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                        }
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }

            crash_op::GET_CRASH_TEXT => {
                if acquire_err != errno::OK {
                    return (Cqe::simple(sqe.user_data, acquire_err, 0), false);
                }
                let crash_id = sqe.args[0];
                let cqe = match self.get_crash_text(crash_id) {
                    Ok(text) => {
                        let max_resp = (sqe.len as usize).min(slot_size);
                        let bytes = text.as_bytes();
                        let cut = floor_char_boundary(&text, bytes.len().min(max_resp));
                        if slab.write_from(sqe.slot_idx, sqe.slab_offset, &bytes[..cut]) {
                            Cqe::slab(
                                sqe.user_data,
                                cut as i64,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                crash_id as u32,
                            )
                        } else {
                            Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                        }
                    }
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }

            crash_op::CLEAR_CRASHES => {
                let cqe = match self.clear_crashes(is_admin) {
                    Ok(cleared) => Cqe {
                        user_data: sqe.user_data,
                        result: errno::OK,
                        flags: 0,
                        aux32: cleared,
                        aux64: 0,
                    },
                    Err(e) => Cqe::simple(sqe.user_data, e, 0),
                };
                (cqe, false)
            }

            crash_op::STATS => {
                if acquire_err != errno::OK {
                    return (Cqe::simple(sqe.user_data, acquire_err, 0), false);
                }
                let max_resp = (sqe.len as usize).min(slot_size);
                let cqe = if max_resp < CRASH_STATS_WIRE_SIZE {
                    Cqe::simple(sqe.user_data, errno::ERR_OVERFLOW, 0)
                } else {
                    let bytes = self.stats().to_bytes();
                    if slab.write_from(sqe.slot_idx, sqe.slab_offset, &bytes) {
                        Cqe::slab(
                            sqe.user_data,
                            CRASH_STATS_WIRE_SIZE as i64,
                            0,
                            sqe.slab_slot,
                            sqe.slab_gen,
                            sqe.slot_idx,
                            0,
                        )
                    } else {
                        Cqe::simple(sqe.user_data, errno::ERR_INVAL, 0)
                    }
                };
                (cqe, false)
            }

            crash_op::SHUTDOWN => (Cqe::simple(sqe.user_data, errno::OK, 0), true),

            _ => (Cqe::simple(sqe.user_data, errno::ERR_NOSYS, 0), false),
        }
    }
}

impl Default for CrashEngine {
    fn default() -> Self {
        Self::new()
    }
}

/// `#![no_std]` SPSC RPC client handle for `crash-svc` (`cairn.crash.v1`).
pub struct CrashServiceClient {
    rpc: RpcClient,
}

impl CrashServiceClient {
    /// Creates a new [`CrashServiceClient`] over an established peer SPSC ring, shared
    /// `BufferSlab`, and peer wakeup `Doorbell`.
    #[inline]
    pub const fn new(ring: RingProducer, slab: SlabView, doorbell: CapId) -> Self {
        Self {
            rpc: RpcClient::new(ring, slab, doorbell).with_doorbell_tag(SYS_DOORBELL_UD_TAG),
        }
    }

    /// Constructs a [`CrashServiceClient`] from a producer domain's [`UserBootstrap`].
    ///
    /// # Safety
    /// Must be called at most once per domain; the peer ring and slab mappings in `boot`
    /// must be valid and have at least 2 slots.
    pub unsafe fn from_bootstrap(boot: &UserBootstrap) -> Option<Self> {
        let rpc = unsafe { RpcClient::from_bootstrap(boot, 2)? }
            .with_doorbell_tag(SYS_DOORBELL_UD_TAG);
        Some(Self { rpc })
    }

    /// Queries the universal `SVC_OP_DESCRIBE` string from `crash-svc`.
    pub fn describe<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        out: &mut [u8],
    ) -> Result<usize, i64> {
        self.rpc.describe_slot(sys, CRASH_RESP_SLOT_IDX, out)
    }

    /// Submits a [`CrashReport`] for capture (Supervisor/System-gated).
    /// Returns the newly assigned monotonic `crash_id`.
    pub fn record_crash<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        report: &CrashReport,
    ) -> Result<u64, i64> {
        self.record_crash_with_symbols(sys, report, &CrashSymbols::default())
    }

    /// Submits a [`CrashReport`] together with optional resolved ELF [`CrashSymbols`]
    /// (Supervisor/System-gated), falling back cleanly to the bare [`CrashReport`] if
    /// the combined wire encoding exceeds the shared slab slot size.
    pub fn record_crash_with_symbols<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        report: &CrashReport,
        symbols: &CrashSymbols,
    ) -> Result<u64, i64> {
        let slot_size = self.rpc.slab().slot_size() as usize;
        let mut req = vec![0u8; slot_size];
        let mut w = WireWriter::new(&mut req);
        if !encode_crash_report_with_symbols(&mut w, report, symbols)
            && !encode_crash_report(&mut w, report)
        {
            return Err(errno::ERR_OVERFLOW);
        }
        let n = w.finish();
        if !self
            .rpc
            .slab_mut()
            .write_from(CRASH_REQ_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &req[..n])
        {
            return Err(errno::ERR_INVAL);
        }
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            crash_op::RECORD_CRASH,
            ud,
            CRASH_REQ_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            n as u32,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(cqe.aux64)
    }

    /// Lists summaries of all retained crash reports.
    pub fn list_crashes<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
    ) -> Result<Vec<CrashSummary>, i64> {
        let max_len = self.rpc.slab().slot_size();
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            crash_op::LIST_CRASHES,
            ud,
            CRASH_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            max_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, CRASH_RESP_SLOT_IDX)?;
        let len = (cqe.result as usize).min(max_len as usize);
        let mut raw = vec![0u8; len];
        if !self
            .rpc
            .slab()
            .read_into(CRASH_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut raw)
        {
            return Err(errno::ERR_INVAL);
        }
        let mut r = WireReader::new(&raw);
        let count = r.read_u16().ok_or(errno::ERR_INVAL)? as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(decode_crash_summary(&mut r).ok_or(errno::ERR_INVAL)?);
        }
        Ok(out)
    }

    /// Fetches a full structured [`CrashReport`] by `crash_id`.
    pub fn get_crash<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        crash_id: u64,
    ) -> Result<CrashReport, i64> {
        let max_len = self.rpc.slab().slot_size();
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            crash_op::GET_CRASH,
            ud,
            CRASH_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            max_len,
            [crash_id, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, CRASH_RESP_SLOT_IDX)?;
        let len = (cqe.result as usize).min(max_len as usize);
        let mut raw = vec![0u8; len];
        if !self
            .rpc
            .slab()
            .read_into(CRASH_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut raw)
        {
            return Err(errno::ERR_INVAL);
        }
        let mut r = WireReader::new(&raw);
        decode_crash_report(&mut r).ok_or(errno::ERR_INVAL)
    }

    /// Fetches the formatted human-readable post-mortem text report for `crash_id`.
    pub fn get_crash_text<S: SysRingOps + ?Sized>(
        &mut self,
        sys: &mut S,
        crash_id: u64,
    ) -> Result<String, i64> {
        let max_len = self.rpc.slab().slot_size();
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            crash_op::GET_CRASH_TEXT,
            ud,
            CRASH_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            max_len,
            [crash_id, 0, 0, 0],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, CRASH_RESP_SLOT_IDX)?;
        let len = (cqe.result as usize).min(max_len as usize);
        let mut raw = vec![0u8; len];
        if !self
            .rpc
            .slab()
            .read_into(CRASH_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut raw)
        {
            return Err(errno::ERR_INVAL);
        }
        String::from_utf8(raw).map_err(|_| errno::ERR_INVAL)
    }

    /// Clears all retained crash reports (Admin-gated). Returns the cleared count.
    pub fn clear_crashes<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<u32, i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: crash_op::CLEAR_CRASHES,
            user_data: ud,
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        Ok(cqe.aux32)
    }

    /// Queries [`CrashStats`] from `crash-svc`.
    pub fn stats<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<CrashStats, i64> {
        let max_len = self.rpc.slab().slot_size();
        let ud = self.rpc.next_user_data();
        let sqe = self.rpc.slab_sqe(
            crash_op::STATS,
            ud,
            CRASH_RESP_SLOT_IDX,
            DEFAULT_IO_SLAB_OFFSET,
            max_len,
            [0; 4],
        );
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        self.rpc.verify_slab_cqe(&cqe, CRASH_RESP_SLOT_IDX)?;
        let len = (cqe.result as usize).min(max_len as usize);
        let mut raw = vec![0u8; len];
        if !self
            .rpc
            .slab()
            .read_into(CRASH_RESP_SLOT_IDX, DEFAULT_IO_SLAB_OFFSET, &mut raw)
        {
            return Err(errno::ERR_INVAL);
        }
        CrashStats::from_bytes(&raw).ok_or(errno::ERR_INVAL)
    }

    /// Requests clean shutdown of `crash-svc`.
    pub fn shutdown<S: SysRingOps + ?Sized>(&mut self, sys: &mut S) -> Result<(), i64> {
        let ud = self.rpc.next_user_data();
        let sqe = Sqe {
            opcode: crash_op::SHUTDOWN,
            user_data: ud,
            ..Sqe::default()
        };
        let cqe = self.rpc.submit_sqe(sys, sqe)?;
        if cqe.result < 0 {
            Err(cqe.result)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SVC_OP_DESCRIBE;
    use cairn_abi::{ConsumerControl, ProducerControl, RingConsumer};
    use std::boxed::Box;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    struct DummySysRing;

    impl SysRingOps for DummySysRing {
        fn drain_cq_discard(&mut self) {}
        fn ring_doorbell(&mut self, _doorbell: CapId, _user_data: u64) {}
        fn yield_vcore(&mut self) {
            thread::yield_now();
        }
        fn wait_any_self(&mut self, _timeout_ns: u64, _user_data: u64) {
            thread::yield_now();
        }
    }

    fn sample_report(service: &str, domain_id: u32) -> CrashReport {
        let load_bias = 0x0000_0000_0040_0000;
        CrashReport {
            crash_id: 0,
            domain_id,
            vcore_id: 1,
            arch: crash_arch::AARCH64,
            fault_kind: crash_fault::PAGE_FAULT,
            service_name: String::from(service),
            mono_ns: 987_654_321,
            load_bias,
            pc: load_bias + 0x1234,
            sp: 0x0000_0000_7fff_f000,
            fp: 0x0000_0000_7fff_f040,
            lr: load_bias + 0x0abc,
            far: 0xdead_beef_0000_0010,
            esr: 0x9200_0004,
            backtrace: vec![load_bias + 0x1234, load_bias + 0x0abc, load_bias + 0x0100],
            flight_tail: (0u8..=255u8).cycle().take(512).collect(),
        }
    }

    #[test]
    fn record_format_relative_pc_flight_tail_and_store_tags() {
        let mut engine = CrashEngine::new();
        let rep = sample_report("net-svc.elf", 7);

        // Non-system callers are rejected on RECORD_CRASH.
        assert_eq!(engine.record_crash(false, rep.clone(), 100), Err(errno::ERR_PERM));

        let payload = engine.record_crash(true, rep, 100).expect("record_crash");
        assert_eq!(payload.crash_id, 1);
        assert_eq!(payload.owner, "crash");
        assert_eq!(payload.kind, "crash");
        // Pathless store convention: dots sanitized to '-'.
        assert_eq!(payload.name, "net-svc-elf-1");
        assert!(!payload.name.contains('.'));

        // Formatted text includes normalized relative PC (`pc - load_bias = 0x1234`) & LR (`0x0abc`).
        assert!(payload.text.contains("pc:  0x0000000000401234  (rel +0x0000000000001234)"));
        assert!(payload.text.contains("lr:  0x0000000000400abc  (rel +0x0000000000000abc)"));
        assert!(payload.text.contains("#02 0x0000000000400100 (rel +0x0000000000000100)"));
        assert!(payload.text.contains("arch: aarch64  fault: PageFault"));
        assert!(payload.text.contains("flight_tail (512 bytes)"));

        // Binary payload decodes cleanly and preserves exact flight_tail bytes.
        let mut r = WireReader::new(&payload.binary);
        let decoded = decode_crash_report(&mut r).expect("decode binary payload");
        assert_eq!(decoded.crash_id, 1);
        assert_eq!(decoded.flight_tail.len(), 512);
        assert_eq!(decoded.flight_tail[0], 0);
        assert_eq!(decoded.flight_tail[255], 255);
        assert_eq!(decoded.flight_tail[511], 255);

        // Oversized backtrace (>16) and oversized flight_tail (>2048) are bounded cleanly,
        // keeping the MOST RECENT 2048 tail bytes.
        let mut big = sample_report("vault-svc", 9);
        big.backtrace = (0..24u64).map(|i| big.load_bias + i * 4).collect();
        big.flight_tail = (0..3000u32).map(|i| (i & 0xFF) as u8).collect();
        let p2 = engine.record_crash(true, big, 200).expect("record big");
        let stored = engine.get_crash(p2.crash_id).unwrap();
        assert_eq!(stored.backtrace.len(), CRASH_MAX_BACKTRACE_FRAMES);
        assert_eq!(stored.flight_tail.len(), CRASH_MAX_FLIGHT_TAIL_BYTES);
        // Most recent 2048 bytes start at index 3000 - 2048 = 952.
        assert_eq!(stored.flight_tail[0], (952 & 0xFF) as u8);
        assert_eq!(stored.flight_tail[2047], (2999 & 0xFF) as u8);
    }

    #[test]
    fn bounded_ring_eviction_and_admin_clear() {
        let mut engine = CrashEngine::new(); // capacity = 32
        for i in 1..=40u32 {
            let mut rep = sample_report("worker", i);
            rep.mono_ns = 0; // should auto-populate from now_mono_ns
            let p = engine.record_crash(true, rep, i as u64 * 1000).unwrap();
            assert_eq!(p.crash_id, i as u64);
        }

        let stats = engine.stats();
        assert_eq!(stats.total_recorded, 40);
        assert_eq!(stats.retained_count, CRASH_RING_CAPACITY as u32);
        assert_eq!(stats.ring_capacity, CRASH_RING_CAPACITY as u32);
        assert_eq!(stats.evicted_count, 8);
        assert_eq!(stats.latest_crash_id, 40);

        // Reports 1..=8 were evicted; 9..=40 remain.
        assert_eq!(engine.get_crash(1), Err(errno::ERR_INVAL));
        assert_eq!(engine.get_crash(8), Err(errno::ERR_INVAL));
        let ninth = engine.get_crash(9).expect("9th retained");
        assert_eq!(ninth.mono_ns, 9_000);
        assert_eq!(engine.list_crashes().len(), CRASH_RING_CAPACITY);
        assert_eq!(engine.list_crashes()[0].crash_id, 9);
        assert_eq!(engine.list_crashes()[31].crash_id, 40);

        // Non-admin clear is denied; admin clear empties ring.
        assert_eq!(engine.clear_crashes(false), Err(errno::ERR_PERM));
        assert_eq!(engine.clear_crashes(true), Ok(CRASH_RING_CAPACITY as u32));
        assert!(engine.list_crashes().is_empty());
        assert_eq!(engine.stats().retained_count, 0);
    }

    #[test]
    fn crash_client_engine_spsc_loopback() {
        const RING_LEN: u32 = 16;
        const SLOT_SIZE: u32 = 4096;
        const SLOT_COUNT: u32 = 4;
        const SLAB_SLOT: u16 = 9;
        const SLAB_GEN: u16 = 4;

        let prod_ctrl = Box::into_raw(Box::new(ProducerControl::new()));
        let cons_ctrl = Box::into_raw(Box::new(ConsumerControl::new()));
        let sq_mem = Box::into_raw(vec![Sqe::default(); RING_LEN as usize].into_boxed_slice())
            as *mut Sqe;
        let cq_mem = Box::into_raw(vec![Cqe::default(); RING_LEN as usize].into_boxed_slice())
            as *mut Cqe;
        let slab_mem =
            Box::into_raw(vec![0u8; (SLOT_SIZE * SLOT_COUNT) as usize].into_boxed_slice())
                as *mut u8;

        let prod_addr = prod_ctrl as usize;
        let cons_addr = cons_ctrl as usize;
        let sq_addr = sq_mem as usize;
        let cq_addr = cq_mem as usize;
        let slab_addr = slab_mem as usize;

        let peer_prod = unsafe {
            RingProducer::new(
                core::ptr::NonNull::new_unchecked(prod_ctrl),
                core::ptr::NonNull::new_unchecked(cons_ctrl),
                core::ptr::NonNull::new_unchecked(sq_mem),
                RING_LEN,
                core::ptr::NonNull::new_unchecked(cq_mem),
                RING_LEN,
            )
        };
        let client_slab =
            unsafe { SlabView::new(slab_mem, SLAB_SLOT, SLAB_GEN, SLOT_SIZE, SLOT_COUNT) };

        let shutdown_seen = Arc::new(AtomicBool::new(false));
        let shutdown_srv = Arc::clone(&shutdown_seen);

        let srv = thread::spawn(move || {
            let mut peer_cons = unsafe {
                RingConsumer::new(
                    core::ptr::NonNull::new_unchecked(prod_addr as *mut ProducerControl),
                    core::ptr::NonNull::new_unchecked(cons_addr as *mut ConsumerControl),
                    core::ptr::NonNull::new_unchecked(sq_addr as *mut Sqe),
                    RING_LEN,
                    core::ptr::NonNull::new_unchecked(cq_addr as *mut Cqe),
                    RING_LEN,
                )
            };
            let mut server_slab = unsafe {
                SlabView::new(
                    slab_addr as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLOT_SIZE,
                    SLOT_COUNT,
                )
            };
            let mut engine = CrashEngine::new();
            let mut done = false;

            loop {
                let mut handled = false;
                while let Some(sqe) = peer_cons.pop_sqe() {
                    handled = true;
                    let (reply, shutdown) = if sqe.opcode == SVC_OP_DESCRIBE {
                        let written = match server_slab.slot_slice_mut(
                            sqe.slot_idx,
                            sqe.slab_offset,
                            sqe.len,
                        ) {
                            Some(dst) => engine.write_describe(dst) as i64,
                            None => errno::ERR_INVAL,
                        };
                        (
                            Cqe::slab(
                                sqe.user_data,
                                written,
                                0,
                                sqe.slab_slot,
                                sqe.slab_gen,
                                sqe.slot_idx,
                                0,
                            ),
                            false,
                        )
                    } else {
                        engine.handle_sqe(&mut server_slab, &sqe, errno::OK, true, true, 55_000)
                    };
                    while peer_cons.push_cqe(reply).is_err() {
                        peer_cons.flush_cq();
                        thread::yield_now();
                    }
                    if shutdown {
                        shutdown_srv.store(true, Ordering::Release);
                        done = true;
                        break;
                    }
                }
                if handled {
                    peer_cons.commit_sq();
                    peer_cons.flush_cq();
                }
                if done {
                    break;
                }
                thread::yield_now();
            }
        });

        let mut sys = DummySysRing;
        let mut client = CrashServiceClient::new(peer_prod, client_slab, CapId::INVALID);

        let mut rep1 = sample_report("httpd", 12);
        rep1.arch = crash_arch::X86_64;
        rep1.fault_kind = crash_fault::ILLEGAL_INSN;
        let id1 = client.record_crash(&mut sys, &rep1).expect("RECORD_CRASH 1");
        assert_eq!(id1, 1);

        let mut rep2 = sample_report("sshd", 13);
        rep2.arch = crash_arch::RISCV64;
        rep2.fault_kind = crash_fault::WATCHDOG_TIMEOUT;
        rep2.flight_tail = vec![0xAA; CRASH_MAX_FLIGHT_TAIL_BYTES];
        let id2 = client.record_crash(&mut sys, &rep2).expect("RECORD_CRASH 2");
        assert_eq!(id2, 2);

        let summaries = client.list_crashes(&mut sys).expect("LIST_CRASHES");
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].service_name, "httpd");
        assert_eq!(summaries[1].service_name, "sshd");
        assert_eq!(summaries[1].fault_kind, crash_fault::WATCHDOG_TIMEOUT);

        let fetched = client.get_crash(&mut sys, id2).expect("GET_CRASH");
        assert_eq!(fetched.crash_id, 2);
        assert_eq!(fetched.arch, crash_arch::RISCV64);
        assert_eq!(fetched.flight_tail.len(), CRASH_MAX_FLIGHT_TAIL_BYTES);
        assert!(fetched.flight_tail.iter().all(|&b| b == 0xAA));

        let text = client.get_crash_text(&mut sys, id1).expect("GET_CRASH_TEXT");
        assert!(text.contains("service: httpd"));
        assert!(text.contains("arch: x86_64  fault: IllegalInsn"));
        assert!(text.contains("rel +0x0000000000001234"));

        let stats = client.stats(&mut sys).expect("STATS");
        assert_eq!(stats.total_recorded, 2);
        assert_eq!(stats.retained_count, 2);
        assert_eq!(stats.latest_crash_id, 2);

        let mut desc_buf = [0u8; 256];
        let desc_len = client.describe(&mut sys, &mut desc_buf).expect("DESCRIBE");
        let desc = core::str::from_utf8(&desc_buf[..desc_len]).unwrap();
        assert!(desc.contains(CRASH_SVC_PROTOCOL));
        assert!(desc.contains("store=crash:crash"));

        assert_eq!(client.clear_crashes(&mut sys), Ok(2));
        assert!(client.list_crashes(&mut sys).unwrap().is_empty());
        assert_eq!(client.get_crash(&mut sys, id1), Err(errno::ERR_INVAL));

        client.shutdown(&mut sys).expect("SHUTDOWN");
        srv.join().expect("server thread");
        assert!(shutdown_seen.load(Ordering::Acquire));

        unsafe {
            drop(Box::from_raw(prod_ctrl));
            drop(Box::from_raw(cons_ctrl));
            drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
                sq_mem,
                RING_LEN as usize,
            )));
            drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
                cq_mem,
                RING_LEN as usize,
            )));
            drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(
                slab_mem,
                (SLOT_SIZE * SLOT_COUNT) as usize,
            )));
        }
    }

    #[test]
    fn domain_set_name_sqe_encoding_and_decoding() {
        let sqe = cairn_rt::sqe_domain_set_name(CapId(17), "fb-svc", 0xABCD);
        assert_eq!(sqe.opcode, cairn_abi::opcode::OP_DOMAIN_SET_NAME);
        assert_eq!(sqe.cap_or_grant, 17);
        assert_eq!(sqe.user_data, 0xABCD);
        assert_eq!(sqe.len, 6);
        assert_eq!(sqe.args[3], 6);

        let (buf, len) =
            cairn_abi::unpack_domain_debug_name([sqe.args[0], sqe.args[1], sqe.args[2]], sqe.len as u8);
        assert_eq!(len, 6);
        assert_eq!(core::str::from_utf8(&buf[..len as usize]).unwrap(), "fb-svc");

        // Long names truncate cleanly at 24 bytes without panicking.
        let long_sqe = cairn_rt::sqe_domain_set_name(
            CapId::SELF_DOMAIN,
            "super-long-service-name-exceeding-24-bytes",
            99,
        );
        assert_eq!(long_sqe.cap_or_grant, CapId::SELF_DOMAIN.raw());
        assert_eq!(long_sqe.len, 24);
        let (lbuf, llen) = cairn_abi::unpack_domain_debug_name(
            [long_sqe.args[0], long_sqe.args[1], long_sqe.args[2]],
            long_sqe.len as u8,
        );
        assert_eq!(llen, 24);
        assert_eq!(
            core::str::from_utf8(&lbuf[..llen as usize]).unwrap(),
            "super-long-service-name-"
        );
    }

    #[test]
    fn symbolized_crash_report_codec_and_formatting() {
        let rep = sample_report("fault-probe", 17);
        let syms = CrashSymbols {
            pc_sym: format_symbol_offset("fault_probe::trigger_fault", 0x14),
            lr_sym: format_symbol_offset("_start", 0xbc),
            backtrace_syms: vec![
                format_symbol_offset("fault_probe::trigger_fault", 0x14),
                format_symbol_offset("_start", 0xbc),
                String::new(),
            ],
        };

        // Round-trip wire codec with trailing CrashSymbols trailer.
        let mut wire = vec![0u8; 4096];
        let mut w = WireWriter::new(&mut wire);
        assert!(encode_crash_report_with_symbols(&mut w, &rep, &syms));
        let encoded_len = w.finish();

        let mut r = WireReader::new(&wire[..encoded_len]);
        let (decoded_rep, decoded_syms) =
            decode_crash_report_with_symbols(&mut r).expect("decode with symbols");
        assert_eq!(decoded_rep, rep);
        assert_eq!(decoded_syms, syms);

        // Backwards compatibility: bare CrashReport decodes with empty CrashSymbols.
        let mut bare = vec![0u8; 4096];
        let mut bw = WireWriter::new(&mut bare);
        assert!(encode_crash_report(&mut bw, &rep));
        let bare_len = bw.finish();
        let mut br = WireReader::new(&bare[..bare_len]);
        let (bare_rep, bare_syms) =
            decode_crash_report_with_symbols(&mut br).expect("decode bare report");
        assert_eq!(bare_rep, rep);
        assert!(bare_syms.is_empty());

        // Engine ingestion + formatted text include resolved symbol names alongside offsets.
        let mut engine = CrashEngine::new();
        let payload = engine
            .record_crash_with_symbols(true, rep, syms.clone(), 42_000)
            .expect("record_crash_with_symbols");
        assert!(payload.text.contains(
            "pc:  0x0000000000401234  (rel +0x0000000000001234)  <fault_probe::trigger_fault+0x14>"
        ));
        assert!(payload.text.contains(
            "lr:  0x0000000000400abc  (rel +0x0000000000000abc)  <_start+0xbc>"
        ));
        assert!(payload.text.contains(
            "#00 0x0000000000401234 (rel +0x0000000000001234)  <fault_probe::trigger_fault+0x14>"
        ));
        assert!(payload.text.contains(
            "#01 0x0000000000400abc (rel +0x0000000000000abc)  <_start+0xbc>"
        ));
        // Unresolved frame #02 renders cleanly without angle brackets.
        assert!(payload.text.contains("#02 0x0000000000400100 (rel +0x0000000000000100)\n"));
        assert_eq!(engine.get_crash_text(payload.crash_id).unwrap(), payload.text);
        assert_eq!(engine.get_crash_symbols(payload.crash_id).unwrap(), &syms);

        // Oversized symbol names are clamped while preserving `+0x<off>`.
        let huge_sym = "a".repeat(200);
        let formatted = format_symbol_offset(&huge_sym, 0x1234);
        assert!(formatted.len() <= CRASH_MAX_SYMBOL_LEN);
        assert!(formatted.ends_with("+0x1234"));
    }

    #[test]
    fn demangles_rust_v0_and_legacy_symbols() {
        assert_eq!(
            demangle_rust_legacy("_RNvMs_NtCs6LNRk5Ynnkz_4term4gridNtB4_8TermGrid16render_to_canvas"),
            "term::grid::TermGrid::render_to_canvas"
        );
        assert_eq!(
            demangle_rust_legacy("_RNvNtCsfIHinItZzV1_5cairn2rt18current_vcore_slot"),
            "cairn::rt::current_vcore_slot"
        );
        assert_eq!(
            demangle_rust_legacy(
                "_RINvNtCsfIHinItZzV1_5cairn2rt9run_entryNvCs6LNRk5Ynnkz_4term4mainINtNtCs7T0hUuAl0WS_4core6result6ResultuNtNtB4_5error5ErrorEEBD_"
            ),
            "cairn::rt::run_entry"
        );
        assert_eq!(
            demangle_rust_legacy(
                "_RINvNtCs7T0hUuAl0WS_4core3ptr9drop_glueNtNtCslY8ftK13P7J_9cairn_svc3rpc9RpcClientECs6LNRk5Ynnkz_4term"
            ),
            "core::ptr::drop_glue"
        );
        assert_eq!(
            demangle_rust_legacy("_ZN4term15run_interactive17h0123456789abcdefE"),
            "term::run_interactive"
        );
        assert_eq!(demangle_rust_legacy("_start"), "_start");
    }
}
