//! `htop`-style header renderer and shared CPU / resource bar helpers.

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
use crate::{ShellCpuStat, ShellSystemTelemetry, cpu_role_tag, iommu_kind_name};

use super::{DEFAULT_TERM_COLS, format_hms};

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

pub(super) fn render_slab_bar(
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
pub(super) fn render_two_segment_bar(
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

pub(super) fn write_bar_segment(out: &mut String, color: &str, ch: char, count: usize) {
    if count == 0 {
        return;
    }
    out.push_str(color);
    for _ in 0..count {
        out.push(ch);
    }
    out.push_str(RESET);
}

pub(super) fn cpu_role_color(role: u32) -> &'static str {
    match role {
        cpu_role::SYSTEM => BOLD_CYAN,
        cpu_role::USER => GREEN,
        cpu_role::UNTRUSTED => YELLOW,
        cpu_role::SQPOLL => CYAN,
        cpu_role::KERNEL => RED,
        _ => DIM_GRAY,
    }
}

pub(super) fn compute_ops_per_sec(
    cur: &ShellSystemTelemetry,
    prev: Option<&ShellSystemTelemetry>,
) -> u64 {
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

pub(super) fn allocate_3_bars(
    a: u64,
    b: u64,
    c: u64,
    total: u64,
    width: usize,
) -> (usize, usize, usize) {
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
