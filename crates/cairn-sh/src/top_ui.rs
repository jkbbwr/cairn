//! `htop`-style live system telemetry header renderer for Cairn OS `top`.
//!
//! Renders 2-column per-CPU utilization bars (user/kernel/`SQPOLL` + role tags)
//! and Cairn-native `Mem`, `Slb`, and `Qsb` bars alongside live domain/ring/IOMMU
//! telemetry summaries — `#![no_std]` + `alloc`, zero external dependencies.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use cairn_abi::{CapId, PAGE_SIZE, TrustTier, cpu_role};

use crate::commands::format_human_size;
use crate::highlight::{
    BOLD_CYAN, BOLD_GREEN, BOLD_MAGENTA, BOLD_RED, BOLD_WHITE, CYAN, DIM_GRAY, GREEN, MAGENTA, RED,
    RESET, YELLOW,
};
use crate::{
    ShellCpuStat, ShellDomainEntry, ShellHost, ShellSysInfo, ShellSystemTelemetry, cpu_role_tag,
    domain_state_name, iommu_kind_name, trust_tier_name,
};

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

/// Render Cairn's `htop`-style header (2-column per-CPU meters + `Mem`/`Slb`/`Qsb`
/// bars + live summary counters) into `out`.
///
/// When `prev` is `Some`, per-CPU percentages and `SQPOLL` ops/s rates are computed
/// from deltas between `prev` and `cur`; on the first frame (`prev == None`),
/// cumulative counters are used.
pub fn render_htop_header(
    cur: &ShellSystemTelemetry,
    prev: Option<&ShellSystemTelemetry>,
    visible_domains: usize,
    out: &mut String,
) {
    render_htop_header_sized(cur, prev, visible_domains, DEFAULT_TERM_COLS, out);
}

/// Render Cairn's `htop`-style header dynamically scaled to `term_cols` columns
/// (`>= 80`), matching your live terminal window width over serial.
pub fn render_htop_header_sized(
    cur: &ShellSystemTelemetry,
    prev: Option<&ShellSystemTelemetry>,
    visible_domains: usize,
    term_cols: usize,
    out: &mut String,
) {
    let cols = term_cols.clamp(DEFAULT_TERM_COLS, 240);
    // Each of the 2 columns has width `(cols - 2) / 2` (39 at 80 cols).
    let col_w = (cols - 2) / 2;
    // `XX[` (3) + bar + ` 100.0% SQPOLL]` (15) = 18 overhead chars -> 21 bar cells at 80 cols.
    let cpu_bar_w = col_w.saturating_sub(18).max(10);
    // `Mem[` (4) + inner + `]` (1) = 5 overhead chars -> 34 inner cells at 80 cols.
    let res_inner_w = col_w.saturating_sub(5).max(24);

    // 1. 2-column per-CPU utilization meters (classic htop left/right column split).
    let online_cpus: Vec<&ShellCpuStat> = cur.cpus.iter().filter(|c| c.online).collect();
    if !online_cpus.is_empty() {
        let half = online_cpus.len().div_ceil(2);
        for row in 0..half {
            render_cpu_meter(online_cpus[row], prev, cpu_bar_w, out);
            if let Some(right_cpu) = online_cpus.get(row + half) {
                out.push_str("  ");
                render_cpu_meter(right_cpu, prev, cpu_bar_w, out);
            }
            out.push('\n');
        }
    }

    // 2. Resource bars on the left + live Cairn telemetry summary on the right.
    let total_bytes = cur.total_frames.saturating_mul(PAGE_SIZE as u64);
    let used_frames = cur.total_frames.saturating_sub(cur.free_frames);
    let used_bytes = used_frames.saturating_mul(PAGE_SIZE as u64);
    let slab_frames = cur.slab_frames.min(used_frames);
    let domain_frames = used_frames.saturating_sub(slab_frames);
    let slab_bytes = cur.slab_frames.saturating_mul(PAGE_SIZE as u64);
    let quar_bytes = cur.qsbr_quarantined.saturating_mul(PAGE_SIZE as u64);

    // Line 1: Mem[...]  Domains: <visible> visible, <vcores> VCores; <running> running
    let mem_label = format!(
        "{}/{}",
        format_human_size(used_bytes),
        format_human_size(total_bytes)
    );
    render_two_segment_bar(
        "Mem",
        BOLD_CYAN,
        domain_frames,
        GREEN,
        slab_frames,
        YELLOW,
        cur.total_frames,
        &mem_label,
        res_inner_w,
        out,
    );
    let _ = writeln!(
        out,
        "  {BOLD_CYAN}Domains:{RESET} {BOLD_WHITE}{visible_domains}{RESET} visible, {BOLD_WHITE}{}{RESET} VCores; {BOLD_GREEN}{}{RESET} running",
        cur.active_vcores, cur.running_vcores
    );

    // Line 2: Slb[...]  Rings: <active> | SQPOLL: <ops> (<ops/s>) | Traps: <traps>
    let slb_label = format!(
        "{}/{}",
        format_human_size(slab_bytes),
        format_human_size(total_bytes)
    );
    let ops_per_sec = compute_ops_per_sec(cur, prev);
    render_slab_bar(cur, &slb_label, res_inner_w, out);
    let _ = writeln!(
        out,
        "  {BOLD_CYAN}Rings:{RESET} {BOLD_WHITE}{}{RESET} | {BOLD_CYAN}SQPOLL:{RESET} {BOLD_WHITE}{}{RESET} ({BOLD_GREEN}{ops_per_sec}/s{RESET}) | {BOLD_CYAN}Traps:{RESET} {BOLD_WHITE}{}{RESET}",
        cur.active_rings, cur.sqpoll_total_ops, cur.trap_total_count
    );

    // Line 3: Qsb[...]  IOMMU: <name> (<doms> doms) | Uptime: HH:MM:SS
    let qsb_label = format!("{} ep={}", format_human_size(quar_bytes), cur.qsbr_epoch);
    render_two_segment_bar(
        "Qsb",
        BOLD_MAGENTA,
        cur.qsbr_quarantined,
        MAGENTA,
        0,
        MAGENTA,
        cur.total_frames,
        &qsb_label,
        res_inner_w,
        out,
    );
    let _ = writeln!(
        out,
        "  {BOLD_CYAN}IOMMU:{RESET} {BOLD_GREEN}{}{RESET} ({} doms) | {BOLD_CYAN}Uptime:{RESET} {BOLD_WHITE}{}{RESET}",
        iommu_kind_name(cur.iommu_kind),
        cur.iommu_domains,
        format_hms(cur.uptime_ns)
    );
}

fn render_cpu_meter(
    cpu: &ShellCpuStat,
    prev: Option<&ShellSystemTelemetry>,
    cpu_bar_w: usize,
    out: &mut String,
) {
    let (user, kern, sqpoll, idle) = match prev
        .and_then(|p| p.cpus.iter().find(|pc| pc.cpu_id == cpu.cpu_id))
    {
        Some(pc) => (
            cpu.user_ticks.saturating_sub(pc.user_ticks),
            cpu.kernel_ticks.saturating_sub(pc.kernel_ticks),
            cpu.sqpoll_ticks.saturating_sub(pc.sqpoll_ticks),
            cpu.idle_ticks.saturating_sub(pc.idle_ticks),
        ),
        None => (
            cpu.user_ticks,
            cpu.kernel_ticks,
            cpu.sqpoll_ticks,
            cpu.idle_ticks,
        ),
    };

    let busy = user.saturating_add(kern).saturating_add(sqpoll);
    let total = busy.saturating_add(idle);

    let tenths = if total > 0 {
        (((busy as u128) * 1000) / (total as u128)).min(1000) as u64
    } else {
        0
    };
    let pct_whole = tenths / 10;
    let pct_frac = tenths % 10;

    let (u_cells, k_cells, s_cells) = allocate_3_bars(user, kern, sqpoll, total, cpu_bar_w);
    let empty_cells = cpu_bar_w.saturating_sub(u_cells + k_cells + s_cells);

    let role = cpu_role_tag(cpu.role);
    let role_color = cpu_role_color(cpu.role);

    let _ = write!(out, "{BOLD_CYAN}{:>2}{RESET}[", cpu.cpu_id);
    write_bar_segment(out, GREEN, '|', u_cells);
    write_bar_segment(out, RED, '|', k_cells);
    write_bar_segment(out, CYAN, '|', s_cells);
    for _ in 0..empty_cells {
        out.push(' ');
    }
    let _ = write!(
        out,
        " {DIM_GRAY}{pct_whole:>3}.{pct_frac}%{RESET} {role_color}{role:<6}{RESET}]"
    );
}

fn render_slab_bar(
    cur: &ShellSystemTelemetry,
    label: &str,
    res_inner_w: usize,
    out: &mut String,
) {
    let _ = write!(out, "{BOLD_CYAN}Slb{RESET}[");
    let bar_w = res_inner_w.saturating_sub(label.len() + 1);
    if bar_w > 0 {
        let mut cyan_cells = if cur.total_frames > 0 && cur.slab_frames > 0 {
            let scaled = (((cur.slab_frames as u128) * (bar_w as u128)
                + (cur.total_frames as u128 / 2))
                / (cur.total_frames as u128))
                .min(bar_w as u128) as usize;
            scaled.max(1)
        } else {
            0
        };
        let yellow_cells = if cur.iommu_domains > 0 {
            let desired = (cur.iommu_domains as usize).min(2);
            if cyan_cells + desired > bar_w {
                cyan_cells = bar_w.saturating_sub(desired);
            }
            desired.min(bar_w.saturating_sub(cyan_cells))
        } else {
            0
        };
        let empty = bar_w.saturating_sub(cyan_cells + yellow_cells);
        write_bar_segment(out, CYAN, '|', cyan_cells);
        write_bar_segment(out, YELLOW, '|', yellow_cells);
        for _ in 0..empty {
            out.push(' ');
        }
        out.push(' ');
    }
    let _ = write!(out, "{DIM_GRAY}{label}{RESET}]");
}

#[allow(clippy::too_many_arguments)]
fn render_two_segment_bar(
    name: &str,
    name_color: &str,
    first_val: u64,
    first_color: &str,
    second_val: u64,
    second_color: &str,
    total: u64,
    label: &str,
    res_inner_w: usize,
    out: &mut String,
) {
    let _ = write!(out, "{name_color}{name}{RESET}[");
    let bar_w = res_inner_w.saturating_sub(label.len() + 1);
    if bar_w > 0 {
        let (c1, c2, _) = allocate_3_bars(first_val, second_val, 0, total, bar_w);
        let empty = bar_w.saturating_sub(c1 + c2);
        write_bar_segment(out, first_color, '|', c1);
        write_bar_segment(out, second_color, '|', c2);
        for _ in 0..empty {
            out.push(' ');
        }
        out.push(' ');
    }
    let _ = write!(out, "{DIM_GRAY}{label}{RESET}]");
}

fn write_bar_segment(out: &mut String, color: &str, ch: char, count: usize) {
    if count == 0 {
        return;
    }
    out.push_str(color);
    for _ in 0..count {
        out.push(ch);
    }
    out.push_str(RESET);
}

fn cpu_role_color(role: u32) -> &'static str {
    match role {
        cpu_role::SYSTEM => BOLD_CYAN,
        cpu_role::USER => GREEN,
        cpu_role::UNTRUSTED => YELLOW,
        cpu_role::SQPOLL => CYAN,
        cpu_role::KERNEL => RED,
        _ => DIM_GRAY,
    }
}

fn compute_ops_per_sec(cur: &ShellSystemTelemetry, prev: Option<&ShellSystemTelemetry>) -> u64 {
    match prev {
        Some(p) => {
            let dt_ns = cur.uptime_ns.saturating_sub(p.uptime_ns);
            let dops = cur.sqpoll_total_ops.saturating_sub(p.sqpoll_total_ops);
            if dt_ns > 0 {
                (((dops as u128) * 1_000_000_000) / (dt_ns as u128)) as u64
            } else {
                0
            }
        }
        None => {
            if cur.uptime_ns > 0 {
                (((cur.sqpoll_total_ops as u128) * 1_000_000_000) / (cur.uptime_ns as u128)) as u64
            } else {
                0
            }
        }
    }
}

fn allocate_3_bars(a: u64, b: u64, c: u64, total: u64, width: usize) -> (usize, usize, usize) {
    if total == 0 || width == 0 {
        return (0, 0, 0);
    }
    let busy = a.saturating_add(b).saturating_add(c).min(total);
    if busy == 0 {
        return (0, 0, 0);
    }
    let filled = (((busy as u128) * (width as u128) + (total as u128 / 2)) / (total as u128))
        .min(width as u128) as usize;
    let filled = filled.max(1);

    let mut ca = (((a as u128) * (filled as u128)) / (busy as u128)) as usize;
    let mut cb = (((b as u128) * (filled as u128)) / (busy as u128)) as usize;
    let mut cc = (((c as u128) * (filled as u128)) / (busy as u128)) as usize;

    let mut rem = filled.saturating_sub(ca + cb + cc);
    if rem > 0 && a > 0 && ca == 0 {
        ca = 1;
        rem -= 1;
    }
    if rem > 0 && b > 0 && cb == 0 {
        cb = 1;
        rem -= 1;
    }
    if rem > 0 && c > 0 && cc == 0 {
        cc = 1;
        rem -= 1;
    }
    if rem > 0 {
        if a >= b && a >= c {
            ca += rem;
        } else if b >= a && b >= c {
            cb += rem;
        } else {
            cc += rem;
        }
    }
    (ca, cb, cc)
}

// =============================================================================
// Interactive `btop` / `htop` Dashboard Engine (`TopState`)
// =============================================================================

/// Unicode block sparkline ramp (8 levels, from flat to full height).
const SPARK_CHARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

/// Allowed interactive refresh intervals in milliseconds (stepped via `-` / `+`).
const REFRESH_STEPS_MS: [u64; 5] = [100, 250, 500, 1000, 2000];

/// Sort column for the interactive `top` domain table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopSort {
    Sqes,
    Memory,
    Traps,
    Id,
    Name,
}

impl TopSort {
    /// Short display label shown in the Domains panel title.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Sqes => "SQEs",
            Self::Memory => "MEM",
            Self::Traps => "TRAPS",
            Self::Id => "ID",
            Self::Name => "NAME",
        }
    }

    /// Cycle to the next sort column (`s` key).
    pub const fn next(self) -> Self {
        match self {
            Self::Sqes => Self::Memory,
            Self::Memory => Self::Traps,
            Self::Traps => Self::Id,
            Self::Id => Self::Name,
            Self::Name => Self::Sqes,
        }
    }
}

/// High-level action produced by [`TopState::handle_byte`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TopAction {
    /// Keep running; `redraw = true` requests an immediate repaint.
    Continue { redraw: bool },
    /// Exit the interactive monitor cleanly.
    Exit,
    /// User confirmed revoking a selected domain capability via `K` -> `y`.
    Revoke { cap_id: CapId, alias: String },
}

/// Stateful controller for Cairn's `btop`/`htop`-style live system monitor.
///
/// Tracks rolling CPU & SQPOLL sparkline histories, selection/scrolling, sort column
/// and direction, tree view, live substring filtering, pause state, refresh cadence,
/// domain inspector drawer, and safe revoke confirmation.
pub struct TopState {
    pub term_cols: usize,
    pub term_rows: usize,
    prev_telem: Option<ShellSystemTelemetry>,
    last_telem: Option<ShellSystemTelemetry>,
    cpu_history: VecDeque<u16>,
    sqpoll_history: VecDeque<u64>,
    pub selected_idx: usize,
    scroll_offset: usize,
    pub sort: TopSort,
    pub sort_desc: bool,
    pub tree_mode: bool,
    pub paused: bool,
    pub show_inspector: bool,
    pub show_help: bool,
    pub filter_mode: bool,
    pub filter_text: String,
    pub confirm_revoke: Option<(CapId, String)>,
    pub status_notice: Option<String>,
    refresh_idx: usize,
    first_frame: bool,
    esc_state: u8,
    csi_param: u8,
}

impl TopState {
    /// Create a fresh monitor state sized to `(term_cols, term_rows)`.
    pub fn new(term_cols: usize, term_rows: usize) -> Self {
        Self {
            term_cols: term_cols.clamp(DEFAULT_TERM_COLS, 240),
            term_rows: term_rows.clamp(DEFAULT_TERM_ROWS, 120),
            prev_telem: None,
            last_telem: None,
            cpu_history: VecDeque::with_capacity(64),
            sqpoll_history: VecDeque::with_capacity(32),
            selected_idx: 0,
            scroll_offset: 0,
            sort: TopSort::Sqes,
            sort_desc: true,
            tree_mode: false,
            paused: false,
            show_inspector: false,
            show_help: false,
            filter_mode: false,
            filter_text: String::new(),
            confirm_revoke: None,
            status_notice: None,
            refresh_idx: 2, // 500 ms default
            first_frame: true,
            esc_state: 0,
            csi_param: 0,
        }
    }

    /// Current refresh interval in milliseconds.
    #[inline]
    pub const fn refresh_ms(&self) -> u64 {
        REFRESH_STEPS_MS[self.refresh_idx]
    }

    /// True if at least one `SystemTelemetry` snapshot has been recorded.
    #[inline]
    pub const fn has_telemetry(&self) -> bool {
        self.last_telem.is_some()
    }

    /// Record a freshly sampled telemetry snapshot (updating delta rates and sparklines).
    /// When `self.paused` is true, keeps the frozen snapshot intact.
    pub fn push_telemetry(&mut self, telem: Option<ShellSystemTelemetry>) {
        if self.paused && self.last_telem.is_some() {
            return;
        }
        let Some(cur) = telem else {
            return;
        };
        let avg_tenths = compute_avg_cpu_tenths(&cur, self.last_telem.as_ref());
        let ops_per_sec = compute_ops_per_sec(&cur, self.last_telem.as_ref());

        if self.cpu_history.len() >= 64 {
            self.cpu_history.pop_front();
        }
        self.cpu_history.push_back(avg_tenths);

        if self.sqpoll_history.len() >= 32 {
            self.sqpoll_history.pop_front();
        }
        self.sqpoll_history.push_back(ops_per_sec);

        self.prev_telem = self.last_telem.take();
        self.last_telem = Some(cur);
    }

    /// Return the filtered and sorted list of visible domains (with optional tree depth).
    pub fn visible_domains<'a>(
        &self,
        domains: &'a [ShellDomainEntry],
    ) -> Vec<(usize, &'a ShellDomainEntry)> {
        let needle = self.filter_text.to_ascii_lowercase();
        let mut items: Vec<&'a ShellDomainEntry> = domains
            .iter()
            .filter(|d| {
                if needle.is_empty() {
                    return true;
                }
                d.alias.to_ascii_lowercase().contains(&needle)
                    || trust_tier_name(d.trust_tier)
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || domain_state_name(d.state)
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .collect();

        let cmp_domains = |a: &&ShellDomainEntry, b: &&ShellDomainEntry| {
            let ord = match self.sort {
                TopSort::Sqes => a.sqes_processed.cmp(&b.sqes_processed),
                TopSort::Memory => a.quota_used.cmp(&b.quota_used),
                TopSort::Traps => a.ring_enters.cmp(&b.ring_enters),
                TopSort::Id => a.domain_id.cmp(&b.domain_id),
                TopSort::Name => a.alias.cmp(&b.alias),
            };
            let ord = if self.sort_desc { ord.reverse() } else { ord };
            ord.then_with(|| a.domain_id.cmp(&b.domain_id))
        };

        if self.tree_mode {
            // Place root supervisor (`init` / cap 0) at depth 0, children sorted at depth 1.
            let mut roots: Vec<&'a ShellDomainEntry> = Vec::new();
            let mut children: Vec<&'a ShellDomainEntry> = Vec::new();
            for d in items {
                if d.cap_id == 0 || d.alias == "init" {
                    roots.push(d);
                } else {
                    children.push(d);
                }
            }
            children.sort_by(cmp_domains);
            let mut out = Vec::with_capacity(roots.len() + children.len());
            for r in roots {
                out.push((0usize, r));
            }
            for c in children {
                out.push((1usize, c));
            }
            out
        } else {
            items.sort_by(cmp_domains);
            items.into_iter().map(|d| (0usize, d)).collect()
        }
    }

    /// Process a single raw input byte (supporting VT100 arrows, filter typing, and hotkeys).
    pub fn handle_byte(&mut self, b: u8, domains: &[ShellDomainEntry]) -> TopAction {
        // 1. Always allow Ctrl+C to exit immediately.
        if b == 0x03 {
            return TopAction::Exit;
        }

        // 2. Active revoke confirmation prompt (`y`/`Y` confirms, anything else cancels).
        if let Some((cap_id, alias)) = self.confirm_revoke.take() {
            if matches!(b, b'y' | b'Y') {
                return TopAction::Revoke { cap_id, alias };
            }
            self.status_notice = Some(String::from("Revoke cancelled"));
            return TopAction::Continue { redraw: true };
        }

        // 3. VT100 escape sequence parser (`ESC [ A/B/H/F/5~/6~`).
        match self.esc_state {
            1 => {
                if b == b'[' {
                    self.esc_state = 2;
                    self.csi_param = 0;
                    return TopAction::Continue { redraw: false };
                }
                self.esc_state = 0;
                if self.filter_mode {
                    self.filter_mode = false;
                    return TopAction::Continue { redraw: true };
                }
            }
            2 => {
                if b.is_ascii_digit() {
                    self.csi_param = self.csi_param.saturating_mul(10).saturating_add(b - b'0');
                    return TopAction::Continue { redraw: false };
                }
                let param = self.csi_param;
                self.esc_state = 0;
                self.csi_param = 0;
                let visible_len = self.visible_domains(domains).len();
                match b {
                    b'A' => {
                        self.selected_idx = self.selected_idx.saturating_sub(1);
                        return TopAction::Continue { redraw: true };
                    }
                    b'B' => {
                        if visible_len > 0 {
                            self.selected_idx = (self.selected_idx + 1).min(visible_len - 1);
                        }
                        return TopAction::Continue { redraw: true };
                    }
                    b'H' => {
                        self.selected_idx = 0;
                        return TopAction::Continue { redraw: true };
                    }
                    b'F' => {
                        if visible_len > 0 {
                            self.selected_idx = visible_len - 1;
                        }
                        return TopAction::Continue { redraw: true };
                    }
                    b'~' => match param {
                        5 => {
                            self.selected_idx = self.selected_idx.saturating_sub(5);
                            return TopAction::Continue { redraw: true };
                        }
                        6 => {
                            if visible_len > 0 {
                                self.selected_idx = (self.selected_idx + 5).min(visible_len - 1);
                            }
                            return TopAction::Continue { redraw: true };
                        }
                        _ => return TopAction::Continue { redraw: false },
                    },
                    _ => return TopAction::Continue { redraw: false },
                }
            }
            _ => {}
        }

        if b == 0x1B {
            if self.filter_mode {
                self.filter_mode = false;
                return TopAction::Continue { redraw: true };
            }
            self.esc_state = 1;
            return TopAction::Continue { redraw: false };
        }

        // 4. Filter text-input mode.
        if self.filter_mode {
            match b {
                b'\r' | b'\n' => {
                    self.filter_mode = false;
                }
                0x7F | 0x08 => {
                    self.filter_text.pop();
                    self.selected_idx = 0;
                }
                0x15 => {
                    // Ctrl+U clears filter.
                    self.filter_text.clear();
                    self.selected_idx = 0;
                }
                0x20..=0x7E => {
                    if self.filter_text.len() < 32 {
                        self.filter_text.push(b as char);
                        self.selected_idx = 0;
                    }
                }
                _ => return TopAction::Continue { redraw: false },
            }
            return TopAction::Continue { redraw: true };
        }

        // Clear any stale transient notice on normal keypress.
        self.status_notice = None;
        let visible = self.visible_domains(domains);
        let visible_len = visible.len();

        match b {
            b'q' | b'Q' => TopAction::Exit,
            b'j' => {
                if visible_len > 0 {
                    self.selected_idx = (self.selected_idx + 1).min(visible_len - 1);
                }
                TopAction::Continue { redraw: true }
            }
            b'k' => {
                self.selected_idx = self.selected_idx.saturating_sub(1);
                TopAction::Continue { redraw: true }
            }
            b'g' => {
                self.selected_idx = 0;
                TopAction::Continue { redraw: true }
            }
            b'G' => {
                if visible_len > 0 {
                    self.selected_idx = visible_len - 1;
                }
                TopAction::Continue { redraw: true }
            }
            b'\r' | b'\n' | b'i' => {
                self.show_inspector = !self.show_inspector;
                TopAction::Continue { redraw: true }
            }
            b's' => {
                self.sort = self.sort.next();
                TopAction::Continue { redraw: true }
            }
            b'1' => {
                self.sort = TopSort::Sqes;
                TopAction::Continue { redraw: true }
            }
            b'2' => {
                self.sort = TopSort::Memory;
                TopAction::Continue { redraw: true }
            }
            b'3' => {
                self.sort = TopSort::Traps;
                TopAction::Continue { redraw: true }
            }
            b'4' => {
                self.sort = TopSort::Id;
                TopAction::Continue { redraw: true }
            }
            b'5' => {
                self.sort = TopSort::Name;
                TopAction::Continue { redraw: true }
            }
            b'r' => {
                self.sort_desc = !self.sort_desc;
                TopAction::Continue { redraw: true }
            }
            b't' => {
                self.tree_mode = !self.tree_mode;
                TopAction::Continue { redraw: true }
            }
            b'/' | b'f' => {
                self.filter_mode = true;
                TopAction::Continue { redraw: true }
            }
            b'c' => {
                if !self.filter_text.is_empty() {
                    self.filter_text.clear();
                    self.selected_idx = 0;
                }
                TopAction::Continue { redraw: true }
            }
            b'p' | b' ' => {
                self.paused = !self.paused;
                TopAction::Continue { redraw: true }
            }
            b'+' | b'=' => {
                if self.refresh_idx > 0 {
                    self.refresh_idx -= 1;
                }
                TopAction::Continue { redraw: true }
            }
            b'-' | b'_' => {
                if self.refresh_idx + 1 < REFRESH_STEPS_MS.len() {
                    self.refresh_idx += 1;
                }
                TopAction::Continue { redraw: true }
            }
            b'K' => {
                if let Some(&(_, dom)) = visible.get(self.selected_idx) {
                    if dom.cap_id == 0 || dom.alias == "init" {
                        self.status_notice = Some(String::from("Cannot revoke root supervisor 'init'"));
                    } else {
                        self.confirm_revoke = Some((CapId(dom.cap_id), dom.alias.clone()));
                    }
                }
                TopAction::Continue { redraw: true }
            }
            b'?' | b'h' => {
                self.show_help = !self.show_help;
                TopAction::Continue { redraw: true }
            }
            _ => TopAction::Continue { redraw: false },
        }
    }

    /// Render the complete flicker-free `btop`/`htop` dashboard frame into `out`.
    pub fn render(
        &mut self,
        fallback_info: Option<&ShellSysInfo>,
        fallback_uptime_ns: u64,
        domains: &[ShellDomainEntry],
        out: &mut String,
    ) {
        out.clear();
        if self.first_frame {
            out.push_str("\x1b[?25l\x1b[2J\x1b[H");
            self.first_frame = false;
        } else {
            out.push_str("\x1b[?25l\x1b[H");
        }

        let cols = self.term_cols.clamp(DEFAULT_TERM_COLS, 240);
        let inner_w = cols.saturating_sub(2);
        let mut lines_emitted = 0usize;

        if let Some(cur) = self.last_telem.as_ref() {
            let prev = self.prev_telem.as_ref();
            let avg_tenths = self
                .cpu_history
                .back()
                .copied()
                .unwrap_or_else(|| compute_avg_cpu_tenths(cur, prev));
            let avg_w = avg_tenths / 10;
            let avg_f = avg_tenths % 10;

            // 1. CPU Panel with per-core meters + live sparklines.
            let pause_badge = if self.paused { " [PAUSED]" } else { "" };
            let cpu_title = format!(
                " CPU {avg_w}.{avg_f}% avg │ {} cores │ {}ms{pause_badge} ",
                cur.online_cpus,
                self.refresh_ms()
            );
            write_box_top(out, &cpu_title, BOLD_CYAN, cols);
            lines_emitted += 1;

            let online_cpus: Vec<&ShellCpuStat> = cur.cpus.iter().filter(|c| c.online).collect();
            let col_w = inner_w.saturating_sub(4) / 2;
            let cpu_bar_w = col_w.saturating_sub(18).max(8);

            if !online_cpus.is_empty() {
                let half = online_cpus.len().div_ceil(2);
                for row in 0..half {
                    let mut line = String::with_capacity(cols + 96);
                    render_btop_cpu_meter(online_cpus[row], prev, cpu_bar_w, &mut line);
                    if let Some(right_cpu) = online_cpus.get(row + half) {
                        line.push_str("  ");
                        render_btop_cpu_meter(right_cpu, prev, cpu_bar_w, &mut line);
                    }
                    write_box_row(out, &line, inner_w);
                    lines_emitted += 1;
                }
            }

            // Sparkline history row (CPU Load + SQPOLL ops/s + Uptime).
            let uptime_str = format_hms(cur.uptime_ns);
            let sq_spark_w = if inner_w >= 96 { 18 } else { 10 };
            let cpu_spark_w = inner_w
                .saturating_sub(sq_spark_w + uptime_str.len() + 26)
                .clamp(12, 48);
            let mut spark_line = String::with_capacity(cols + 128);
            let _ = write!(spark_line, "{BOLD_CYAN}Load{RESET} ");
            render_cpu_sparkline(&self.cpu_history, cpu_spark_w, &mut spark_line);
            let _ = write!(spark_line, "  {CYAN}SQPOLL{RESET} ");
            render_rate_sparkline(&self.sqpoll_history, sq_spark_w, CYAN, &mut spark_line);
            let _ = write!(
                spark_line,
                "  {DIM_GRAY}Up{RESET} {BOLD_WHITE}{uptime_str}{RESET}"
            );
            write_box_row(out, &spark_line, inner_w);
            lines_emitted += 1;

            write_box_bottom(out, cols);
            lines_emitted += 1;

            // 2. Memory, BufferSlabs, QSBR & Kernel Telemetry Panel.
            let total_bytes = cur.total_frames.saturating_mul(PAGE_SIZE as u64);
            let used_frames = cur.total_frames.saturating_sub(cur.free_frames);
            let used_bytes = used_frames.saturating_mul(PAGE_SIZE as u64);
            let slab_frames = cur.slab_frames.min(used_frames);
            let domain_frames = used_frames.saturating_sub(slab_frames);
            let slab_bytes = cur.slab_frames.saturating_mul(PAGE_SIZE as u64);
            let quar_bytes = cur.qsbr_quarantined.saturating_mul(PAGE_SIZE as u64);
            let mem_pct = if cur.total_frames > 0 {
                ((used_frames as u128) * 100 / (cur.total_frames as u128)) as u64
            } else {
                0
            };

            let mem_title = format!(
                " Memory & Kernel ({mem_pct}% used │ {} IOMMU) ",
                iommu_kind_name(cur.iommu_kind)
            );
            write_box_top(out, &mem_title, BOLD_GREEN, cols);
            lines_emitted += 1;

            let res_inner_w = (inner_w / 2).saturating_sub(7).clamp(24, 52);

            let mem_label = format!(
                "{}/{}",
                format_human_size(used_bytes),
                format_human_size(total_bytes)
            );
            let mut r1 = String::with_capacity(cols + 96);
            render_two_segment_bar(
                "Mem",
                BOLD_CYAN,
                domain_frames,
                GREEN,
                slab_frames,
                YELLOW,
                cur.total_frames,
                &mem_label,
                res_inner_w,
                &mut r1,
            );
            let _ = write!(
                r1,
                "  {BOLD_CYAN}Domains:{RESET} {BOLD_WHITE}{}{RESET} visible, {BOLD_WHITE}{}{RESET} VCores ({BOLD_GREEN}{}{RESET} run)",
                domains.len(),
                cur.active_vcores,
                cur.running_vcores
            );
            write_box_row(out, &r1, inner_w);
            lines_emitted += 1;

            let slb_label = format!(
                "{}/{}",
                format_human_size(slab_bytes),
                format_human_size(total_bytes)
            );
            let ops_per_sec = compute_ops_per_sec(cur, prev);
            let traps_per_sec = compute_traps_per_sec(cur, prev);
            let mut r2 = String::with_capacity(cols + 96);
            render_slab_bar(cur, &slb_label, res_inner_w, &mut r2);
            let _ = write!(
                r2,
                "  {BOLD_CYAN}Rings:{RESET} {BOLD_WHITE}{}{RESET} │ {BOLD_CYAN}SQPOLL:{RESET} {BOLD_WHITE}{}{RESET} ({BOLD_GREEN}{ops_per_sec}/s{RESET}) │ {BOLD_CYAN}Traps:{RESET} {BOLD_WHITE}{}{RESET} ({traps_per_sec}/s)",
                cur.active_rings, cur.sqpoll_total_ops, cur.trap_total_count
            );
            write_box_row(out, &r2, inner_w);
            lines_emitted += 1;

            let qsb_label = format!("{} ep={}", format_human_size(quar_bytes), cur.qsbr_epoch);
            let mut r3 = String::with_capacity(cols + 96);
            render_two_segment_bar(
                "Qsb",
                BOLD_MAGENTA,
                cur.qsbr_quarantined,
                MAGENTA,
                0,
                MAGENTA,
                cur.total_frames,
                &qsb_label,
                res_inner_w,
                &mut r3,
            );
            let _ = write!(
                r3,
                "  {BOLD_CYAN}IOMMU:{RESET} {BOLD_GREEN}{}{RESET} ({} doms) │ {BOLD_CYAN}Uptime:{RESET} {BOLD_WHITE}{uptime_str}{RESET}",
                iommu_kind_name(cur.iommu_kind),
                cur.iommu_domains,
            );
            write_box_row(out, &r3, inner_w);
            lines_emitted += 1;

            write_box_bottom(out, cols);
            lines_emitted += 1;
        } else if let Some(info) = fallback_info {
            let total_bytes = info.total_frames * PAGE_SIZE as u64;
            let free_bytes = info.free_frames * PAGE_SIZE as u64;
            let used_bytes = total_bytes.saturating_sub(free_bytes);
            let title = format!(" cairn top — {} ", info.arch_name);
            write_box_top(out, &title, BOLD_CYAN, cols);
            let line = format!(
                "{BOLD_CYAN}CPUs:{RESET} {} │ {BOLD_CYAN}RAM:{RESET} {}/{} │ {BOLD_CYAN}SQPOLL:{RESET} {} │ {BOLD_CYAN}IOMMU:{RESET} {BOLD_GREEN}{}{RESET} │ up {}",
                info.online_cpus,
                format_human_size(used_bytes),
                format_human_size(total_bytes),
                info.sqpoll_serviced,
                iommu_kind_name(info.iommu_kind),
                format_hms(fallback_uptime_ns)
            );
            write_box_row(out, &line, inner_w);
            write_box_bottom(out, cols);
            lines_emitted += 3;
        }

        // 3. Interactive Domains Panel (if domains list is provided).
        let visible = self.visible_domains(domains);
        if !visible.is_empty() && self.selected_idx >= visible.len() {
            self.selected_idx = visible.len() - 1;
        } else if visible.is_empty() {
            self.selected_idx = 0;
        }

        if !domains.is_empty() {
            let inspector_lines = if self.show_inspector && !visible.is_empty() {
                4
            } else {
                0
            };
            let help_lines = if self.show_help { 5 } else { 0 };
            let footer_lines = 1; // hotkey/status bar
            let chrome_lines = lines_emitted + 3 + inspector_lines + help_lines + footer_lines;
            let max_rows = self.term_rows.saturating_sub(chrome_lines).max(3);

            if self.selected_idx < self.scroll_offset {
                self.scroll_offset = self.selected_idx;
            } else if self.selected_idx >= self.scroll_offset + max_rows {
                self.scroll_offset = self.selected_idx + 1 - max_rows;
            }

            let arrow = if self.sort_desc { "▼" } else { "▲" };
            let tree_badge = if self.tree_mode { " │ TREE" } else { "" };
            let filter_badge = if self.filter_mode {
                format!(" │ /{}█", self.filter_text)
            } else if !self.filter_text.is_empty() {
                format!(" │ filter: {}", self.filter_text)
            } else {
                String::new()
            };
            let dom_title = format!(
                " Domains [{}/{}] (sort: {} {arrow}{tree_badge}{filter_badge}) ",
                visible.len(),
                domains.len(),
                self.sort.label()
            );
            write_box_top(out, &dom_title, BOLD_WHITE, cols);

            let hdr = format!(
                " {BOLD_WHITE}{:<5} {:<4} {:<14} {:<9} {:<7} {:>8} {:>7} {:>6} {:<15}{RESET}",
                "CAP", "ID", "ALIAS", "TIER", "STATE", "SQES", "TRAPS", "FAULTS", "QUOTA"
            );
            write_box_row(out, &hdr, inner_w);

            if visible.is_empty() {
                write_box_row(
                    out,
                    &format!("  {DIM_GRAY}(no domains match filter){RESET}"),
                    inner_w,
                );
            } else {
                let end = (self.scroll_offset + max_rows).min(visible.len());
                for (vis_idx, &(depth, d)) in visible[self.scroll_offset..end].iter().enumerate() {
                    let global_idx = self.scroll_offset + vis_idx;
                    let is_sel = global_idx == self.selected_idx;
                    let prefix = if depth > 0 {
                        if global_idx + 1 == visible.len() {
                            "└─"
                        } else {
                            "├─"
                        }
                    } else {
                        ""
                    };
                    let alias_disp = format!("{prefix}{}", d.alias);
                    let cap_s = format!("@{}", d.cap_id);
                    let id_s = format!("#{}", d.domain_id);
                    let tier_s = trust_tier_name(d.trust_tier);
                    let state_s = domain_state_name(d.state);
                    let faults = d.faults_inline.saturating_add(d.faults_pager);
                    let quota_s = format!(
                        "{}/{}",
                        format_human_size(d.quota_used),
                        format_human_size(d.quota_limit)
                    );
                    let tap_s = if d.tap_active { " [TAP]" } else { "" };

                    let state_color = match state_s {
                        "RUN" => BOLD_GREEN,
                        "PARK" => CYAN,
                        "FAULT" | "DEAD" => BOLD_RED,
                        _ => YELLOW,
                    };
                    let tier_color = match d.trust_tier {
                        TrustTier::Kernel | TrustTier::System => BOLD_CYAN,
                        TrustTier::User => GREEN,
                        TrustTier::Untrusted => YELLOW,
                    };

                    let row_str = if is_sel {
                        format!(
                            "\x1b[7m▶{:<5} {:<4} {:<14} {:<9} {:<7} {:>8} {:>7} {:>6} {:<15}{tap_s}\x1b[0m",
                            cap_s, id_s, alias_disp, tier_s, state_s, d.sqes_processed,
                            d.ring_enters, faults, quota_s
                        )
                    } else {
                        format!(
                            " {BOLD_CYAN}{:<5}{RESET} {DIM_GRAY}{:<4}{RESET} {BOLD_WHITE}{:<14}{RESET} {tier_color}{:<9}{RESET} {state_color}{:<7}{RESET} {:>8} {:>7} {:>6} {DIM_GRAY}{:<15}{RESET}{BOLD_MAGENTA}{tap_s}{RESET}",
                            cap_s, id_s, alias_disp, tier_s, state_s, d.sqes_processed,
                            d.ring_enters, faults, quota_s
                        )
                    };
                    write_box_row(out, &row_str, inner_w);
                }
            }
            write_box_bottom(out, cols);

            // 4. Optional Domain Inspector Drawer (`Enter` or `i`).
            if self.show_inspector
                && let Some(&(_, d)) = visible.get(self.selected_idx)
            {
                let insp_title = format!(" Inspect: {} (@{}, #{}) ", d.alias, d.cap_id, d.domain_id);
                write_box_top(out, &insp_title, BOLD_MAGENTA, cols);
                let l1 = format!(
                    "{BOLD_CYAN}Tier:{RESET} {} │ {BOLD_CYAN}State:{RESET} {} │ {BOLD_CYAN}SQEs:{RESET} {} │ {BOLD_CYAN}RingEnters:{RESET} {} │ {BOLD_CYAN}Faults:{RESET} {} inline / {} pager │ {BOLD_CYAN}Tap:{RESET} {}",
                    trust_tier_name(d.trust_tier),
                    domain_state_name(d.state),
                    d.sqes_processed,
                    d.ring_enters,
                    d.faults_inline,
                    d.faults_pager,
                    if d.tap_active { "ACTIVE" } else { "off" }
                );
                write_box_row(out, &l1, inner_w);

                let q_pct = if d.quota_limit > 0 {
                    ((d.quota_used as u128) * 100 / (d.quota_limit as u128)).min(100) as u64
                } else {
                    0
                };
                let q_label = format!(
                    "{}/{} ({q_pct}%)",
                    format_human_size(d.quota_used),
                    format_human_size(d.quota_limit)
                );
                let mut l2 = String::with_capacity(cols + 64);
                render_two_segment_bar(
                    "Quota",
                    BOLD_CYAN,
                    d.quota_used,
                    if q_pct >= 85 {
                        RED
                    } else if q_pct >= 60 {
                        YELLOW
                    } else {
                        GREEN
                    },
                    0,
                    GREEN,
                    d.quota_limit.max(1),
                    &q_label,
                    inner_w.saturating_sub(12).clamp(24, 72),
                    &mut l2,
                );
                write_box_row(out, &l2, inner_w);
                write_box_bottom(out, cols);
            }
        }

        // 5. Optional Inline Keybindings Help Panel (`?` or `h`).
        if self.show_help {
            write_box_top(out, " Keybindings ", YELLOW, cols);
            write_box_row(
                out,
                "↑/↓ j/k: select   PgUp/PgDn g/G: jump   Enter/i: inspect domain   t: tree view",
                inner_w,
            );
            write_box_row(
                out,
                "s: cycle sort   1-5: SQEs/MEM/TRAPS/ID/NAME   r: reverse sort   /: filter (c clear)",
                inner_w,
            );
            write_box_row(
                out,
                "p/Space: pause   +/-: faster/slower refresh   K: revoke domain   ?/h: help   q: quit",
                inner_w,
            );
            write_box_bottom(out, cols);
        }

        // 6. Bottom Status / Action Bar.
        if let Some((cap_id, ref alias)) = self.confirm_revoke {
            let _ = write!(
                out,
                "{BOLD_RED}Revoke domain '{alias}' (@{})? Press [y] to confirm or any key to cancel{RESET}\x1b[K",
                cap_id.raw()
            );
        } else if self.filter_mode {
            let _ = write!(
                out,
                "{BOLD_CYAN}Filter:{RESET} {}█  {DIM_GRAY}(Enter/Esc finish, Ctrl+U clear){RESET}\x1b[K",
                self.filter_text
            );
        } else if let Some(ref notice) = self.status_notice {
            let _ = write!(out, "{YELLOW}{notice}{RESET}\x1b[K");
        } else if domains.is_empty() {
            let _ = write!(
                out,
                "{DIM_GRAY}p Pause  ± Rate ({}ms)  ? Help  q Quit ({cols}×{}){RESET}\x1b[K",
                self.refresh_ms(),
                self.term_rows
            );
        } else {
            let _ = write!(
                out,
                "{DIM_GRAY}↑↓/jk Sel  Enter Insp  s Sort  r Rev  t Tree  / Filt  p Pause  ± {}ms  K Kill  ? Help  q Quit{RESET}\x1b[K",
                self.refresh_ms()
            );
        }
        // Clear any leftover rows from taller previous frames (flicker-free!).
        out.push_str("\x1b[J");
    }
}

fn write_box_top(out: &mut String, title: &str, color: &str, total_cols: usize) {
    let title_chars = title.chars().count();
    let inner = total_cols.saturating_sub(2);
    let _ = write!(out, "{DIM_GRAY}╭─{RESET}{color}{title}{RESET}{DIM_GRAY}");
    let dashes = inner.saturating_sub(title_chars + 1);
    for _ in 0..dashes {
        out.push('─');
    }
    out.push_str("╮");
    out.push_str(RESET);
    out.push_str("\x1b[K\n");
}

fn write_box_bottom(out: &mut String, total_cols: usize) {
    out.push_str(DIM_GRAY);
    out.push('╰');
    for _ in 0..total_cols.saturating_sub(2) {
        out.push('─');
    }
    out.push('╯');
    out.push_str(RESET);
    out.push_str("\x1b[K\n");
}

fn write_box_row(out: &mut String, content: &str, inner_w: usize) {
    let _ = write!(out, "{DIM_GRAY}│{RESET} ");
    let vis = visible_len_ansi(content);
    let max_vis = inner_w.saturating_sub(2);
    if vis <= max_vis {
        out.push_str(content);
        for _ in 0..(max_vis - vis) {
            out.push(' ');
        }
    } else {
        write_truncated_ansi(out, content, max_vis);
        out.push_str(RESET);
    }
    let _ = write!(out, " {DIM_GRAY}│{RESET}\x1b[K\n");
}

fn visible_len_ansi(s: &str) -> usize {
    let mut len = 0usize;
    let mut in_esc = false;
    for ch in s.chars() {
        if in_esc {
            if ch.is_ascii_alphabetic() {
                in_esc = false;
            }
        } else if ch == '\x1b' {
            in_esc = true;
        } else {
            len += 1;
        }
    }
    len
}

fn write_truncated_ansi(out: &mut String, s: &str, max_vis: usize) {
    let mut vis = 0usize;
    let mut in_esc = false;
    for ch in s.chars() {
        if in_esc {
            out.push(ch);
            if ch.is_ascii_alphabetic() {
                in_esc = false;
            }
        } else if ch == '\x1b' {
            in_esc = true;
            out.push(ch);
        } else {
            if vis >= max_vis {
                break;
            }
            out.push(ch);
            vis += 1;
        }
    }
}

fn compute_avg_cpu_tenths(cur: &ShellSystemTelemetry, prev: Option<&ShellSystemTelemetry>) -> u16 {
    let mut sum: u64 = 0;
    let mut count: u64 = 0;
    for cpu in cur.cpus.iter().filter(|c| c.online) {
        let (u, k, s, idle) = match prev
            .and_then(|p| p.cpus.iter().find(|pc| pc.cpu_id == cpu.cpu_id))
        {
            Some(pc) => (
                cpu.user_ticks.saturating_sub(pc.user_ticks),
                cpu.kernel_ticks.saturating_sub(pc.kernel_ticks),
                cpu.sqpoll_ticks.saturating_sub(pc.sqpoll_ticks),
                cpu.idle_ticks.saturating_sub(pc.idle_ticks),
            ),
            None => (
                cpu.user_ticks,
                cpu.kernel_ticks,
                cpu.sqpoll_ticks,
                cpu.idle_ticks,
            ),
        };
        let busy = u.saturating_add(k).saturating_add(s);
        let total = busy.saturating_add(idle);
        let tenths = if total > 0 {
            (((busy as u128) * 1000) / (total as u128)).min(1000) as u64
        } else {
            0
        };
        sum += tenths;
        count += 1;
    }
    if count == 0 {
        0
    } else {
        (sum / count).min(1000) as u16
    }
}

fn compute_traps_per_sec(cur: &ShellSystemTelemetry, prev: Option<&ShellSystemTelemetry>) -> u64 {
    match prev {
        Some(p) => {
            let dt_ns = cur.uptime_ns.saturating_sub(p.uptime_ns);
            let dtraps = cur.trap_total_count.saturating_sub(p.trap_total_count);
            if dt_ns > 0 {
                (((dtraps as u128) * 1_000_000_000) / (dt_ns as u128)) as u64
            } else {
                0
            }
        }
        None => {
            if cur.uptime_ns > 0 {
                (((cur.trap_total_count as u128) * 1_000_000_000) / (cur.uptime_ns as u128)) as u64
            } else {
                0
            }
        }
    }
}

fn render_btop_cpu_meter(
    cpu: &ShellCpuStat,
    prev: Option<&ShellSystemTelemetry>,
    cpu_bar_w: usize,
    out: &mut String,
) {
    let (user, kern, sqpoll, idle) = match prev
        .and_then(|p| p.cpus.iter().find(|pc| pc.cpu_id == cpu.cpu_id))
    {
        Some(pc) => (
            cpu.user_ticks.saturating_sub(pc.user_ticks),
            cpu.kernel_ticks.saturating_sub(pc.kernel_ticks),
            cpu.sqpoll_ticks.saturating_sub(pc.sqpoll_ticks),
            cpu.idle_ticks.saturating_sub(pc.idle_ticks),
        ),
        None => (
            cpu.user_ticks,
            cpu.kernel_ticks,
            cpu.sqpoll_ticks,
            cpu.idle_ticks,
        ),
    };

    let busy = user.saturating_add(kern).saturating_add(sqpoll);
    let total = busy.saturating_add(idle);
    let tenths = if total > 0 {
        (((busy as u128) * 1000) / (total as u128)).min(1000) as u64
    } else {
        0
    };
    let pct_whole = tenths / 10;
    let pct_frac = tenths % 10;

    let (u_cells, k_cells, s_cells) = allocate_3_bars(user, kern, sqpoll, total, cpu_bar_w);
    let empty_cells = cpu_bar_w.saturating_sub(u_cells + k_cells + s_cells);

    let role = cpu_role_tag(cpu.role);
    let role_color = cpu_role_color(cpu.role);
    let pct_color = if pct_whole >= 80 {
        BOLD_RED
    } else if pct_whole >= 45 {
        YELLOW
    } else {
        BOLD_WHITE
    };

    let _ = write!(out, "{BOLD_CYAN}{:>2}{RESET}[", cpu.cpu_id);
    write_bar_segment(out, GREEN, '█', u_cells);
    write_bar_segment(out, RED, '█', k_cells);
    write_bar_segment(out, CYAN, '█', s_cells);
    write_bar_segment(out, DIM_GRAY, '░', empty_cells);
    let _ = write!(
        out,
        " {pct_color}{pct_whole:>3}.{pct_frac}%{RESET} {role_color}{role:<6}{RESET}]"
    );
}

fn render_cpu_sparkline(history: &VecDeque<u16>, width: usize, out: &mut String) {
    let pad = width.saturating_sub(history.len());
    if pad > 0 {
        out.push_str(DIM_GRAY);
        for _ in 0..pad {
            out.push('▁');
        }
        out.push_str(RESET);
    }
    let skip = history.len().saturating_sub(width);
    for &tenths in history.iter().skip(skip) {
        let level = (((tenths as usize) * 7) / 1000).min(7);
        let color = if tenths >= 800 {
            RED
        } else if tenths >= 450 {
            YELLOW
        } else {
            GREEN
        };
        out.push_str(color);
        out.push(SPARK_CHARS[level]);
    }
    out.push_str(RESET);
}

fn render_rate_sparkline(history: &VecDeque<u64>, width: usize, color: &str, out: &mut String) {
    let pad = width.saturating_sub(history.len());
    if pad > 0 {
        out.push_str(DIM_GRAY);
        for _ in 0..pad {
            out.push('▁');
        }
        out.push_str(RESET);
    }
    let skip = history.len().saturating_sub(width);
    let max_val = history.iter().skip(skip).copied().max().unwrap_or(1).max(1);
    out.push_str(color);
    for &v in history.iter().skip(skip) {
        let level = if v == 0 {
            0
        } else {
            (((v as u128) * 7) / (max_val as u128)).clamp(1, 7) as usize
        };
        out.push(SPARK_CHARS[level]);
    }
    out.push_str(RESET);
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use cairn_abi::iommu_kind;

    fn sample_telemetry() -> ShellSystemTelemetry {
        ShellSystemTelemetry {
            online_cpus: 4,
            iommu_kind: iommu_kind::ARM_SMMUV3,
            iommu_domains: 2,
            active_rings: 6,
            active_domains: 4,
            active_vcores: 5,
            running_vcores: 3,
            total_frames: 65_536, // 256 MiB
            free_frames: 49_152,  // 64 MiB used
            slab_frames: 4_096,   // 16 MiB slab
            qsbr_epoch: 42,
            qsbr_quarantined: 64, // 256 KiB quarantined
            sqpoll_total_ops: 5_000,
            trap_total_count: 120,
            uptime_ns: 3_661_000_000_000, // 01:01:01
            cpus: vec![
                ShellCpuStat {
                    cpu_id: 0,
                    online: true,
                    role: cpu_role::SYSTEM,
                    current_domain_id: 1,
                    user_ticks: 200,
                    kernel_ticks: 100,
                    sqpoll_ticks: 50,
                    idle_ticks: 650,
                },
                ShellCpuStat {
                    cpu_id: 1,
                    online: true,
                    role: cpu_role::SQPOLL,
                    current_domain_id: 0,
                    user_ticks: 0,
                    kernel_ticks: 50,
                    sqpoll_ticks: 450,
                    idle_ticks: 500,
                },
                ShellCpuStat {
                    cpu_id: 2,
                    online: true,
                    role: cpu_role::USER,
                    current_domain_id: 2,
                    user_ticks: 120,
                    kernel_ticks: 0,
                    sqpoll_ticks: 0,
                    idle_ticks: 880,
                },
                ShellCpuStat {
                    cpu_id: 3,
                    online: true,
                    role: cpu_role::IDLE,
                    current_domain_id: 0,
                    user_ticks: 0,
                    kernel_ticks: 0,
                    sqpoll_ticks: 0,
                    idle_ticks: 1000,
                },
            ],
        }
    }

    #[test]
    fn renders_per_cpu_green_red_cyan_bars_and_resource_bars() {
        let cur = sample_telemetry();
        let mut out = String::new();
        render_htop_header(&cur, None, 4, &mut out);

        // Two-column CPU layout: CPU 0 & CPU 2 on row 0, CPU 1 & CPU 3 on row 1.
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 5);
        assert!(lines[0].contains(" 0\x1b[0m["));
        assert!(lines[0].contains(" 2\x1b[0m["));
        assert!(lines[0].contains("35.0%"));
        assert!(lines[0].contains("Sys"));
        assert!(lines[0].contains("12.0%"));
        assert!(lines[0].contains("User"));

        // CPU 0 has user (green), kernel (red), and SQPOLL (cyan) bar segments.
        assert!(lines[0].contains("\x1b[32m|"));
        assert!(lines[0].contains("\x1b[31m|"));
        assert!(lines[0].contains("\x1b[36m|"));

        // CPU 1 has SQPOLL role + 50.0% utilization; CPU 3 is Idle 0.0%.
        assert!(lines[1].contains("50.0%"));
        assert!(lines[1].contains("SQPOLL"));
        assert!(lines[1].contains("0.0%"));
        assert!(lines[1].contains("Idle"));

        // Mem bar + Domains summary.
        assert!(lines[2].contains("Mem"));
        assert!(lines[2].contains("64M/256M"));
        assert!(lines[2].contains("\x1b[32m|")); // green domain RAM
        assert!(lines[2].contains("\x1b[33m|")); // yellow slab frames
        assert!(lines[2].contains("Domains:"));
        assert!(lines[2].contains("4"));
        assert!(lines[2].contains("visible"));
        assert!(lines[2].contains("5"));
        assert!(lines[2].contains("VCores"));
        assert!(lines[2].contains("3"));
        assert!(lines[2].contains("running"));

        // Slb bar + Rings/SQPOLL/Traps summary.
        assert!(lines[3].contains("Slb"));
        assert!(lines[3].contains("16M/256M"));
        assert!(lines[3].contains("\x1b[36m|")); // cyan BufferSlab
        assert!(lines[3].contains("\x1b[33m|")); // yellow IOMMU
        assert!(lines[3].contains("Rings:"));
        assert!(lines[3].contains("6"));
        assert!(lines[3].contains("SQPOLL:"));
        assert!(lines[3].contains("5000"));
        assert!(lines[3].contains("Traps:"));
        assert!(lines[3].contains("120"));

        // Qsb bar + IOMMU & Uptime HH:MM:SS summary.
        assert!(lines[4].contains("Qsb"));
        assert!(lines[4].contains("256K ep=42"));
        assert!(lines[4].contains("\x1b[35m|")); // magenta QSBR quarantined
        assert!(lines[4].contains("ARM SMMUv3"));
        assert!(lines[4].contains("2 doms"));
        assert!(lines[4].contains("01:01:01"));
    }

    #[test]
    fn computes_delta_cpu_percentages_and_sqpoll_ops_per_sec() {
        let prev = sample_telemetry();
        let mut cur = prev.clone();
        // Advance 500ms: +1000 SQPOLL ops => 2000/s.
        cur.uptime_ns += 500_000_000;
        cur.sqpoll_total_ops += 1_000;
        // CPU 0: +75 user, +25 kernel, +0 sqpoll, +100 idle => 50.0% delta (vs 35.0% cumulative).
        cur.cpus[0].user_ticks += 75;
        cur.cpus[0].kernel_ticks += 25;
        cur.cpus[0].idle_ticks += 100;
        // CPU 1: +0 busy, +200 idle => 0.0% delta (vs 50.0% cumulative).
        cur.cpus[1].idle_ticks += 200;
        // CPU 2: +100 sqpoll, +0 idle => 100.0% delta.
        cur.cpus[2].role = cpu_role::UNTRUSTED;
        cur.cpus[2].sqpoll_ticks += 100;

        let mut out = String::new();
        render_htop_header(&cur, Some(&prev), 2, &mut out);

        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].contains("50.0%"));
        assert!(lines[0].contains("100.0%"));
        assert!(lines[0].contains("Untrst"));
        assert!(lines[1].contains("0.0%"));
        assert!(lines[3].contains("6000"));
        assert!(lines[3].contains("2000/s"));
    }

    #[test]
    fn formats_uptime_hms_and_handles_empty_telemetry_safely() {
        assert_eq!(format_hms(0), "00:00:00");
        assert_eq!(format_hms(59_999_999_999), "00:00:59");
        assert_eq!(format_hms(3_661_000_000_000), "01:01:01");
        assert_eq!(format_hms(360_000_000_000_000), "100:00:00");

        let empty = ShellSystemTelemetry {
            online_cpus: 0,
            iommu_kind: iommu_kind::IDENTITY_FALLBACK,
            iommu_domains: 0,
            active_rings: 0,
            active_domains: 0,
            active_vcores: 0,
            running_vcores: 0,
            total_frames: 0,
            free_frames: 0,
            slab_frames: 0,
            qsbr_epoch: 0,
            qsbr_quarantined: 0,
            sqpoll_total_ops: 0,
            trap_total_count: 0,
            uptime_ns: 0,
            cpus: Vec::new(),
        };
        let mut out = String::new();
        render_htop_header(&empty, None, 0, &mut out);
        assert!(out.contains("Mem"));
        assert!(out.contains("Slb"));
        assert!(out.contains("Qsb"));
        assert!(out.contains("00:00:00"));
    }

    #[test]
    fn btop_state_handles_sorting_filtering_tree_inspector_pause_and_revoke() {
        let mut st = TopState::new(110, 32);
        let t1 = sample_telemetry();
        let mut t2 = t1.clone();
        t2.uptime_ns += 500_000_000;
        t2.sqpoll_total_ops += 1_500;
        t2.trap_total_count += 50;
        st.push_telemetry(Some(t1));
        st.push_telemetry(Some(t2));

        let domains = vec![
            ShellDomainEntry {
                alias: "init".into(),
                cap_id: 0,
                domain_id: 1,
                trust_tier: TrustTier::System,
                state: 1,
                ring_enters: 500,
                sqes_processed: 1200,
                faults_inline: 4,
                faults_pager: 0,
                quota_used: 2 * 1024 * 1024,
                quota_limit: 64 * 1024 * 1024,
                tap_active: false,
            },
            ShellDomainEntry {
                alias: "broker-svc".into(),
                cap_id: 6,
                domain_id: 3,
                trust_tier: TrustTier::System,
                state: 2,
                ring_enters: 40,
                sqes_processed: 80,
                faults_inline: 1,
                faults_pager: 0,
                quota_used: 512 * 1024,
                quota_limit: 4 * 1024 * 1024,
                tap_active: true,
            },
        ];

        let mut frame = String::new();
        st.render(None, 0, &domains, &mut frame);
        assert!(frame.contains("╭─"));
        assert!(frame.contains("Load"));
        assert!(frame.contains("SQPOLL"));
        assert!(frame.contains("init"));
        assert!(frame.contains("broker-svc"));
        assert!(frame.contains("[TAP]"));

        // Move selection down to broker-svc, open inspector, toggle tree + sort + pause + rate.
        assert_eq!(
            st.handle_byte(b'j', &domains),
            TopAction::Continue { redraw: true }
        );
        assert_eq!(st.selected_idx, 1);
        st.handle_byte(b'i', &domains);
        assert!(st.show_inspector);
        st.handle_byte(b't', &domains);
        assert!(st.tree_mode);
        st.handle_byte(b's', &domains);
        assert_eq!(st.sort, TopSort::Memory);
        st.handle_byte(b'+', &domains);
        assert_eq!(st.refresh_ms(), 250);
        st.handle_byte(b'p', &domains);
        assert!(st.paused);

        st.render(None, 0, &domains, &mut frame);
        assert!(frame.contains("[PAUSED]"));
        assert!(frame.contains("Inspect: broker-svc"));
        assert!(frame.contains("└─broker-svc"));

        // Live filter narrows domains to broker-svc only.
        st.handle_byte(b'/', &domains);
        for &ch in b"brok" {
            st.handle_byte(ch, &domains);
        }
        st.handle_byte(b'\r', &domains);
        assert_eq!(st.visible_domains(&domains).len(), 1);
        assert_eq!(st.visible_domains(&domains)[0].1.alias, "broker-svc");

        // Revoke confirmation flow: `K` -> `y` emits TopAction::Revoke.
        st.handle_byte(b'K', &domains);
        assert!(st.confirm_revoke.is_some());
        assert_eq!(
            st.handle_byte(b'y', &domains),
            TopAction::Revoke {
                cap_id: CapId(6),
                alias: "broker-svc".into(),
            }
        );

        // `q` exits cleanly.
        assert_eq!(st.handle_byte(b'q', &domains), TopAction::Exit);
    }
}
