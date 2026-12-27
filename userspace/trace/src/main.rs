#![no_std]
#![no_main]

//! Cairn OS live capability-native SPSC Ring & Service Tracer (`trace.elf`).
//!
//! Attaches a live `OP_RING_TAP_ATTACH` interposition tap onto a `CapEndpoint`
//! capability (requiring `cap_rights::TAP` and `domain_priv::RING_CREATE`),
//! forwards SQEs/CQEs transparently 1:1, decodes service opcodes, correlates
//! per-RPC round-trip latency, and emits `strace`-style or NDJSON traces.

use core::ptr;
use core::sync::atomic::Ordering;

use cairn::abi::ring::{
    CONSUMER_FLAG_SQ_NOTIFY_ON_EMPTY, ConsumerControl, Cqe, PRODUCER_FLAG_CQ_NOTIFY_ON_EMPTY,
    ProducerControl, Sqe,
};
use cairn::abi::{PAGE_SIZE, errno, opcode, sqe_flags};
use cairn::lifecycle;
use cairn::prelude::*;
use cairn::std::{env, io, time};
use cairn::svc::trace::{
    LatencyTracker, ServiceProtocol, TraceEvent, TraceFilter, TraceStats, format_trace_json,
    format_trace_line,
};

/// Collision-free virtual base address for `OP_RING_TAP_ATTACH` ring + RO slab pages.
const TAP_BASE_VA: u64 = 0x0000_0000_0500_0000;
/// Peer SPSC ring capacity (entries per ring, matching Ring-0 `PEER_RING_LEN`).
const PEER_RING_LEN: u32 = 32;
const PEER_RING_MASK: u32 = PEER_RING_LEN - 1;
/// Short user-space spin iterations before yielding when the tapped ring is idle.
const IDLE_SPIN_ITERS: u32 = 64;

const RESET: &str = "\x1b[0m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const BOLD_WHITE: &str = "\x1b[1;37m";
const BOLD_RED: &str = "\x1b[1;31m";
const DIM_GRAY: &str = "\x1b[90m";

fn print_help() {
    println!("{BOLD_CYAN}trace{RESET} — Cairn OS capability-native SPSC Ring & Service Tracer");
    println!();
    println!("{BOLD_WHITE}USAGE:{RESET}");
    println!("  trace --cap <ep_cap_id> [--proto <fs|store|net|broker|vault|...>] [--op <num>]");
    println!("        [--count <N>] [--errors-only] [--min-us <us>] [--stats] [--json] [--resync]");
    println!("  trace --list-protocols");
    println!();
    println!("{BOLD_WHITE}OPTIONS:{RESET}");
    println!("  --cap <id|@id>       Target CapEndpoint capability slot (requires cap_rights::TAP)");
    println!("  --proto <name>       Service protocol decoder (e.g. fs, store, net, cairn.fs.v1)");
    println!("  --op <num>           Only show events matching numeric opcode (decimal or 0x...)");
    println!("  --count <N>          Stop cleanly after emitting N matching events");
    println!("  --errors-only        Only emit failed CQEs (result < 0)");
    println!("  --min-us <us>        Only emit matched CQEs with latency >= <us> microseconds");
    println!("  --stats              Print per-opcode table & latency histogram on exit");
    println!("  --json               Emit newline-delimited JSON (NDJSON) records");
    println!("  --resync             Attach in TAP_RESYNC_MODE instead of strict 1:1 mode");
    println!("  --list-protocols     List all known Cairn service protocols & decoded opcodes");
    println!("  -h, --help           Show this help message");
}

fn print_protocols() {
    println!(
        "{BOLD_CYAN}Known Cairn Service Protocols ({} services):{RESET}",
        ServiceProtocol::ALL_KNOWN.len()
    );
    for proto in ServiceProtocol::ALL_KNOWN {
        let ops = proto.known_opcodes();
        println!(
            "  {BOLD_WHITE}{:<8}{RESET} {:<20} ({} opcodes)",
            proto.short_name(),
            proto.protocol_id(),
            ops.len()
        );
        for &(op, name) in ops {
            if op == cairn::svc::SVC_OP_DESCRIBE {
                println!("    {DIM_GRAY}0x{op:04x}{RESET}  {name}");
            } else {
                println!("    {DIM_GRAY}{op:>6}{RESET}  {name}");
            }
        }
    }
    io::flush();
}

fn parse_u64_arg(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn parse_cap_arg(raw: &str) -> Option<CapId> {
    let s = raw.trim().strip_prefix('@').unwrap_or(raw.trim());
    let val = parse_u64_arg(s)?;
    u32::try_from(val).ok().map(CapId)
}

struct CliConfig {
    cap: CapId,
    proto: ServiceProtocol,
    filter: TraceFilter,
    max_count: Option<u64>,
    show_stats: bool,
    json_mode: bool,
    resync_mode: bool,
}

enum ParsedCli {
    Help,
    ListProtocols,
    Run(CliConfig),
}

fn parse_cli(args: &[String]) -> Result<ParsedCli> {
    if args.is_empty() {
        return Ok(ParsedCli::Help);
    }

    let mut cap: Option<CapId> = None;
    let mut proto = ServiceProtocol::Unknown;
    let mut opcode_filter: Option<u16> = None;
    let mut max_count: Option<u64> = None;
    let mut errors_only = false;
    let mut min_latency_us = 0u64;
    let mut show_stats = false;
    let mut json_mode = false;
    let mut resync_mode = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-h" | "--help" => return Ok(ParsedCli::Help),
            "--list-protocols" => return Ok(ParsedCli::ListProtocols),
            "--errors-only" => errors_only = true,
            "--stats" => show_stats = true,
            "--json" => json_mode = true,
            "--resync" => resync_mode = true,
            "--cap" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| {
                    Error::exit_with(1, format!("{BOLD_RED}trace:{RESET} --cap requires a capability ID"))
                })?;
                cap = Some(parse_cap_arg(val).ok_or_else(|| {
                    Error::exit_with(
                        1,
                        format!("{BOLD_RED}trace:{RESET} invalid capability ID '{val}' (expected e.g. 11 or @11)"),
                    )
                })?);
            }
            "--proto" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| {
                    Error::exit_with(1, format!("{BOLD_RED}trace:{RESET} --proto requires a protocol name"))
                })?;
                proto = ServiceProtocol::from_name(val).ok_or_else(|| {
                    Error::exit_with(
                        1,
                        format!(
                            "{BOLD_RED}trace:{RESET} unknown protocol '{val}' (run 'trace --list-protocols')"
                        ),
                    )
                })?;
            }
            "--op" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| {
                    Error::exit_with(1, format!("{BOLD_RED}trace:{RESET} --op requires an opcode number"))
                })?;
                let parsed = parse_u64_arg(val)
                    .and_then(|v| u16::try_from(v).ok())
                    .ok_or_else(|| {
                        Error::exit_with(
                            1,
                            format!("{BOLD_RED}trace:{RESET} invalid opcode '{val}' (expected 0..65535)"),
                        )
                    })?;
                opcode_filter = Some(parsed);
            }
            "--count" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| {
                    Error::exit_with(1, format!("{BOLD_RED}trace:{RESET} --count requires a number"))
                })?;
                let parsed = parse_u64_arg(val).ok_or_else(|| {
                    Error::exit_with(
                        1,
                        format!("{BOLD_RED}trace:{RESET} invalid --count '{val}'"),
                    )
                })?;
                if parsed > 0 {
                    max_count = Some(parsed);
                }
            }
            "--min-us" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| {
                    Error::exit_with(1, format!("{BOLD_RED}trace:{RESET} --min-us requires microseconds"))
                })?;
                min_latency_us = parse_u64_arg(val).ok_or_else(|| {
                    Error::exit_with(
                        1,
                        format!("{BOLD_RED}trace:{RESET} invalid --min-us '{val}'"),
                    )
                })?;
            }
            _ => {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}trace:{RESET} unknown argument '{arg}' (run 'trace --help')"),
                ));
            }
        }
        i += 1;
    }

    let cap = cap.ok_or_else(|| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}trace:{RESET} missing required --cap <ep_cap_id> (run 'trace --help')"),
        )
    })?;

    Ok(ParsedCli::Run(CliConfig {
        cap,
        proto,
        filter: TraceFilter {
            protocol: None,
            opcode_filter,
            errors_only,
            min_latency_us,
        },
        max_count,
        show_stats,
        json_mode,
        resync_mode,
    }))
}

fn attach_ring_tap(ep_cap: CapId, base_va: u64, resync_mode: bool) -> Result<(u32, u64)> {
    let flags = if resync_mode {
        sqe_flags::TAP_RESYNC_MODE
    } else {
        0
    };
    let cqe = cairn::__rt::with_vcore_sys(|sys, vc| {
        let ud = vc.alloc_ud();
        sys.submit_sync(Sqe {
            opcode: opcode::OP_RING_TAP_ATTACH,
            flags,
            cap_or_grant: ep_cap.raw(),
            user_data: ud,
            args: [base_va, 0, 0, 0],
            ..Sqe::default()
        })
    })
    .ok_or(Error::NotAvailable("SystemRing"))?
    .map_err(Error::Errno)?;

    if cqe.result < 0 {
        return Err(Error::Errno(cqe.result));
    }
    Ok((cqe.aux32, cqe.aux64))
}

fn detach_ring_tap(ep_cap: CapId) {
    let _ = cairn::__rt::with_vcore_sys(|sys, vc| {
        let ud = vc.alloc_ud();
        let _ = sys.submit_sync(Sqe {
            opcode: opcode::OP_RING_TAP_DETACH,
            flags: 0,
            cap_or_grant: ep_cap.raw(),
            user_data: ud,
            args: [0; 4],
            ..Sqe::default()
        });
    });
}

fn explain_attach_error(ep_cap: CapId, err: Error) -> Error {
    match err {
        Error::Errno(errno::ERR_PERM) => Error::exit_with(
            1,
            format!(
                "{BOLD_RED}trace:{RESET} OP_RING_TAP_ATTACH on @{} denied (ERR_PERM).\r\n\
                 Live ring interposition requires both cap_rights::TAP on the CapEndpoint\r\n\
                 and domain_priv::RING_CREATE (run from the SAK Admin Console or a System-tier supervisor).",
                ep_cap.raw()
            ),
        ),
        Error::Errno(errno::ERR_BADCAP) => Error::exit_with(
            1,
            format!(
                "{BOLD_RED}trace:{RESET} capability @{} is not a valid CapEndpoint in this CSpace (ERR_BADCAP).",
                ep_cap.raw()
            ),
        ),
        Error::Errno(errno::ERR_REVOKED) => Error::exit_with(
            1,
            format!(
                "{BOLD_RED}trace:{RESET} CapEndpoint @{} has been revoked (ERR_REVOKED).",
                ep_cap.raw()
            ),
        ),
        Error::Errno(errno::ERR_BUSY) => Error::exit_with(
            1,
            format!(
                "{BOLD_RED}trace:{RESET} another ring tap is already attached to @{} (ERR_BUSY).",
                ep_cap.raw()
            ),
        ),
        Error::Errno(errno::ERR_INVAL) => Error::exit_with(
            1,
            format!(
                "{BOLD_RED}trace:{RESET} CapEndpoint @{} has no active peer SPSC ring bound (ERR_INVAL).",
                ep_cap.raw()
            ),
        ),
        other => Error::exit_with(
            1,
            format!(
                "{BOLD_RED}trace:{RESET} OP_RING_TAP_ATTACH on @{} failed: {other}",
                ep_cap.raw()
            ),
        ),
    }
}

/// RAII guard ensuring `OP_RING_TAP_DETACH` runs on every exit path.
struct TapSession {
    ep_cap: CapId,
    base_va: u64,
    fwd_sq: u32,
    fwd_cq: u32,
    attached: bool,
}

enum RawTapItem {
    Sqe(Sqe),
    Cqe(Cqe),
}

impl TapSession {
    fn attach(ep_cap: CapId, base_va: u64, resync_mode: bool) -> Result<(Self, u32, u64)> {
        let (slot_count, slot_size) =
            attach_ring_tap(ep_cap, base_va, resync_mode).map_err(|e| explain_attach_error(ep_cap, e))?;

        let mut session = Self {
            ep_cap,
            base_va,
            fwd_sq: 0,
            fwd_cq: 0,
            attached: true,
        };
        session.sync_initial_inflight();
        Ok((session, slot_count, slot_size))
    }

    #[inline]
    fn up_prod(&self) -> &ProducerControl {
        // SAFETY: `OP_RING_TAP_ATTACH` mapped `peer_prod_pa` RO at `base_va`.
        unsafe { &*(self.base_va as *const ProducerControl) }
    }

    #[inline]
    fn up_cons(&self) -> &ConsumerControl {
        // SAFETY: `OP_RING_TAP_ATTACH` mapped `tap_up_cons_pa` RW at `base_va + PAGE_SIZE`.
        unsafe { &*((self.base_va + PAGE_SIZE as u64) as *const ConsumerControl) }
    }

    #[inline]
    fn dn_prod(&self) -> &ProducerControl {
        // SAFETY: `OP_RING_TAP_ATTACH` mapped `tap_dn_prod_pa` RW at `base_va + 2 * PAGE_SIZE`.
        unsafe { &*((self.base_va + (2 * PAGE_SIZE) as u64) as *const ProducerControl) }
    }

    #[inline]
    fn dn_cons(&self) -> &ConsumerControl {
        // SAFETY: `OP_RING_TAP_ATTACH` mapped `peer_cons_pa` RO at `base_va + 3 * PAGE_SIZE`.
        unsafe { &*((self.base_va + (3 * PAGE_SIZE) as u64) as *const ConsumerControl) }
    }

    #[inline]
    fn up_sq_ptr(&self) -> *const Sqe {
        (self.base_va + 64) as *const Sqe
    }

    #[inline]
    fn up_cq_ptr(&self) -> *mut Cqe {
        (self.base_va + PAGE_SIZE as u64 + 64) as *mut Cqe
    }

    #[inline]
    fn dn_sq_ptr(&self) -> *mut Sqe {
        (self.base_va + (2 * PAGE_SIZE) as u64 + 64) as *mut Sqe
    }

    #[inline]
    fn dn_cq_ptr(&self) -> *const Cqe {
        (self.base_va + (3 * PAGE_SIZE) as u64 + 64) as *const Cqe
    }

    /// Mirrors any SQEs/CQEs that were already in flight at the instant of `OP_RING_TAP_ATTACH`
    /// so the consumer/producer never read zeroed entries from the freshly allocated tap pages.
    fn sync_initial_inflight(&mut self) {
        let sq_tail = self.dn_prod().sq_tail.load(Ordering::Acquire);
        let sq_head = self.up_cons().sq_head.load(Ordering::Acquire);
        let pending_sq = sq_tail.wrapping_sub(sq_head).min(PEER_RING_LEN);
        for offset in 0..pending_sq {
            let idx = (sq_head.wrapping_add(offset) & PEER_RING_MASK) as usize;
            // SAFETY: `idx < PEER_RING_LEN` fits within the mapped 4 KiB SQ page.
            unsafe {
                let sqe = ptr::read_volatile(self.up_sq_ptr().add(idx));
                ptr::write_volatile(self.dn_sq_ptr().add(idx), sqe);
            }
        }
        self.fwd_sq = sq_tail;

        let cq_tail = self.up_cons().cq_tail.load(Ordering::Acquire);
        let cq_head = self.dn_prod().cq_head.load(Ordering::Acquire);
        let pending_cq = cq_tail.wrapping_sub(cq_head).min(PEER_RING_LEN);
        for offset in 0..pending_cq {
            let idx = (cq_head.wrapping_add(offset) & PEER_RING_MASK) as usize;
            // SAFETY: `idx < PEER_RING_LEN` fits within the mapped 4 KiB CQ page.
            unsafe {
                let cqe = ptr::read_volatile(self.dn_cq_ptr().add(idx));
                ptr::write_volatile(self.up_cq_ptr().add(idx), cqe);
            }
        }
        self.fwd_cq = cq_tail;
    }

    /// Performs one lock-free 1:1 forwarding pass, invoking `on_item` for every
    /// newly observed SQE or CQE. Returns `true` if any ring traffic was forwarded.
    fn poll_and_forward(&mut self, mut on_item: impl FnMut(RawTapItem)) -> bool {
        let mut active = false;

        // 1. Forward newly submitted SQEs (upstream producer -> downstream consumer).
        let new_sq_tail = self.up_prod().sq_tail.load(Ordering::Acquire);
        let sq_delta = new_sq_tail.wrapping_sub(self.fwd_sq).min(PEER_RING_LEN);
        if sq_delta > 0 {
            for _ in 0..sq_delta {
                let idx = (self.fwd_sq & PEER_RING_MASK) as usize;
                // SAFETY: `idx < PEER_RING_LEN` is in-bounds of the mapped ring pages.
                let sqe = unsafe {
                    let s = ptr::read_volatile(self.up_sq_ptr().add(idx));
                    ptr::write_volatile(self.dn_sq_ptr().add(idx), s);
                    s
                };
                self.fwd_sq = self.fwd_sq.wrapping_add(1);
                on_item(RawTapItem::Sqe(sqe));
            }
            self.dn_prod().sq_tail.store(self.fwd_sq, Ordering::Release);
            active = true;
        }

        // 2. Mirror consumer SQ progress back to upstream producer (preserves backpressure).
        let real_sq_head = self.dn_cons().sq_head.load(Ordering::Acquire);
        self.up_cons().sq_head.store(real_sq_head, Ordering::Release);

        // 3. Forward newly completed CQEs (downstream consumer -> upstream producer).
        let new_cq_tail = self.dn_cons().cq_tail.load(Ordering::Acquire);
        let cq_delta = new_cq_tail.wrapping_sub(self.fwd_cq).min(PEER_RING_LEN);
        if cq_delta > 0 {
            for _ in 0..cq_delta {
                let idx = (self.fwd_cq & PEER_RING_MASK) as usize;
                // SAFETY: `idx < PEER_RING_LEN` is in-bounds of the mapped ring pages.
                let cqe = unsafe {
                    let c = ptr::read_volatile(self.dn_cq_ptr().add(idx));
                    ptr::write_volatile(self.up_cq_ptr().add(idx), c);
                    c
                };
                self.fwd_cq = self.fwd_cq.wrapping_add(1);
                on_item(RawTapItem::Cqe(cqe));
            }
            self.up_cons().cq_tail.store(self.fwd_cq, Ordering::Release);
            active = true;
        }

        // 4. Mirror producer CQ consumption back to downstream consumer.
        let real_cq_head = self.up_prod().cq_head.load(Ordering::Acquire);
        self.dn_prod().cq_head.store(real_cq_head, Ordering::Release);

        // 5. Mirror Dekker idle-notify bits so doorbells continue firing transparently.
        let dn_notify = self.dn_cons().flags.load(Ordering::Acquire) & CONSUMER_FLAG_SQ_NOTIFY_ON_EMPTY;
        if dn_notify != 0 {
            self.up_cons()
                .flags
                .fetch_or(CONSUMER_FLAG_SQ_NOTIFY_ON_EMPTY, Ordering::Release);
        } else {
            self.up_cons()
                .flags
                .fetch_and(!CONSUMER_FLAG_SQ_NOTIFY_ON_EMPTY, Ordering::Release);
        }

        let up_notify = self.up_prod().flags.load(Ordering::Acquire) & PRODUCER_FLAG_CQ_NOTIFY_ON_EMPTY;
        if up_notify != 0 {
            self.dn_prod()
                .flags
                .fetch_or(PRODUCER_FLAG_CQ_NOTIFY_ON_EMPTY, Ordering::Release);
        } else {
            self.dn_prod()
                .flags
                .fetch_and(!PRODUCER_FLAG_CQ_NOTIFY_ON_EMPTY, Ordering::Release);
        }

        active
    }

    fn detach(mut self) {
        if self.attached {
            detach_ring_tap(self.ep_cap);
            self.attached = false;
        }
    }
}

impl Drop for TapSession {
    fn drop(&mut self) {
        if self.attached {
            detach_ring_tap(self.ep_cap);
            self.attached = false;
        }
    }
}

fn check_lifecycle_stop() -> bool {
    while let Some(ev) = lifecycle::try_next() {
        match ev.event() {
            LifecycleEvent::Interrupt
            | LifecycleEvent::Stop { .. }
            | LifecycleEvent::Shutdown { .. } => {
                ev.ack(LifecycleState::Draining);
                return true;
            }
            _ => {
                ev.ack(LifecycleState::Running);
            }
        }
    }
    lifecycle::is_cancelled()
}

fn check_stdin_quit() -> bool {
    let mut buf = [0u8; 8];
    if let Ok(n) = io::read_stdin(&mut buf) {
        for &b in &buf[..n] {
            if b == 0x03 || b == b'q' || b == b'Q' {
                return true;
            }
        }
    }
    false
}

#[cairn::main]
fn main() -> Result<()> {
    let args = env::args();
    let cfg = match parse_cli(&args)? {
        ParsedCli::Help => {
            print_help();
            return Ok(());
        }
        ParsedCli::ListProtocols => {
            print_protocols();
            return Ok(());
        }
        ParsedCli::Run(cfg) => cfg,
    };

    let (mut tap, slot_count, slot_size) =
        TapSession::attach(cfg.cap, TAP_BASE_VA, cfg.resync_mode)?;

    lifecycle::set_state(LifecycleState::Running);

    if !cfg.json_mode {
        println!(
            "{BOLD_CYAN}trace:{RESET} attached live OP_RING_TAP to @{} proto={} ({}) slab={}x{}B (Ctrl+C to detach)",
            cfg.cap.raw(),
            cfg.proto.short_name(),
            cfg.proto.protocol_id(),
            slot_count,
            slot_size
        );
        io::flush();
    }

    let mut tracker = LatencyTracker::new();
    let mut stats = TraceStats::new();
    let mut emitted = 0u64;
    let mut idle_spins = 0u32;

    loop {
        if check_lifecycle_stop() {
            break;
        }

        let mut printed_any = false;
        let mut limit_reached = false;

        let active = tap.poll_and_forward(|item| {
            let now_ns = time::now_ns();
            let (ev, latency_us) = match item {
                RawTapItem::Sqe(sqe) => {
                    tracker.record_sqe(sqe.user_data, sqe.opcode, now_ns);
                    (TraceEvent::from_sqe(now_ns, &sqe), None)
                }
                RawTapItem::Cqe(cqe) => {
                    let matched = tracker.match_cqe(cqe.user_data, now_ns);
                    let ev = TraceEvent::from_cqe(now_ns, &cqe, matched.map(|m| m.opcode));
                    (ev, matched.map(|m| m.latency_us))
                }
            };
            stats.record(&ev, latency_us);
            if !limit_reached && cfg.filter.matches(&ev, cfg.proto, latency_us) {
                let line = if cfg.json_mode {
                    format_trace_json(&ev, cfg.proto, latency_us)
                } else {
                    format_trace_line(&ev, cfg.proto, latency_us)
                };
                println!("{line}");
                printed_any = true;
                emitted = emitted.saturating_add(1);
                if cfg.max_count.is_some_and(|max| emitted >= max) {
                    limit_reached = true;
                }
            }
        });

        if printed_any {
            io::flush();
        }
        if limit_reached {
            break;
        }

        if active {
            idle_spins = 0;
        } else if idle_spins < IDLE_SPIN_ITERS {
            idle_spins += 1;
            core::hint::spin_loop();
        } else {
            idle_spins = 0;
            if check_stdin_quit() {
                break;
            }
            time::sleep_ms(1);
        }
    }

    tap.detach();

    if cfg.show_stats {
        let summary = stats.format_summary(cfg.proto);
        let _ = io::write_raw(io::to_crlf(&summary).as_bytes());
    }
    io::flush();
    Ok(())
}
