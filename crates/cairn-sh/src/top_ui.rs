//! `htop`-style live system telemetry header renderer for Cairn OS `top`.
//!
//! Renders 2-column per-CPU utilization bars (user/kernel/`SQPOLL` + role tags)
//! and Cairn-native `Mem`, `Slb`, and `Qsb` bars alongside live domain/ring/IOMMU
//! telemetry summaries — `#![no_std]` + `alloc`, zero external dependencies.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use cairn_abi::{PAGE_SIZE, cpu_role};

use crate::commands::format_human_size;
use crate::highlight::{
    BOLD_CYAN, BOLD_GREEN, BOLD_MAGENTA, BOLD_WHITE, CYAN, DIM_GRAY, GREEN, MAGENTA, RED, RESET,
    YELLOW,
};
use crate::{ShellCpuStat, ShellHost, ShellSystemTelemetry, cpu_role_tag, iommu_kind_name};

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
}
