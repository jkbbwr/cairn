#![no_std]
#![no_main]

//! Cairn OS standalone system monitor (`top.elf`).
//!
//! Snapshots Ring-0's live `SystemTelemetryPage` via `cairn::std::sys::telemetry()` and
//! renders Cairn's `htop`-style per-CPU and `Mem`/`Slb`/`Qsb` resource header.

use cairn::prelude::*;
use cairn::std::{env, io, sys, time};
use cairn_sh::top_ui::render_htop_header_sized;
use cairn_sh::{ShellCpuStat, ShellSystemTelemetry};

const REFRESH_INTERVAL_NS: u64 = 500_000_000;
const POLL_SLICE_NS: u64 = 25_000_000;
const MAX_POLL_SLICES: usize = 20;

const USAGE: &str = "usage: top [--once | -1 | -n]";
const FOOTER: &str =
    "Standalone top.elf — refreshing every 500ms (press 'q' or Ctrl+C to exit)\n";

fn to_shell_telemetry(t: &sys::SystemTelemetry) -> ShellSystemTelemetry {
    ShellSystemTelemetry {
        online_cpus: t.online_cpus,
        iommu_kind: t.iommu_kind,
        iommu_domains: t.iommu_domains,
        active_rings: t.active_rings,
        active_domains: t.active_domains,
        active_vcores: t.active_vcores,
        running_vcores: t.running_vcores,
        total_frames: t.total_frames,
        free_frames: t.free_frames,
        slab_frames: t.slab_frames,
        qsbr_epoch: t.qsbr_epoch,
        qsbr_quarantined: t.qsbr_quarantined,
        sqpoll_total_ops: t.sqpoll_total_ops,
        trap_total_count: t.trap_total_count,
        uptime_ns: t.uptime_ns,
        cpus: t
            .cpus
            .iter()
            .map(|c| ShellCpuStat {
                cpu_id: c.cpu_id,
                online: c.online,
                role: c.role,
                current_domain_id: c.current_domain_id,
                user_ticks: c.user_ticks,
                kernel_ticks: c.kernel_ticks,
                sqpoll_ticks: c.sqpoll_ticks,
                idle_ticks: c.idle_ticks,
            })
            .collect(),
    }
}

fn poll_exit_key() -> bool {
    let mut buf = [0u8; 32];
    match io::read_stdin(&mut buf) {
        Ok(n) if n > 0 => buf[..n]
            .iter()
            .any(|&b| matches!(b, b'q' | b'Q' | 0x03)),
        _ => false,
    }
}

#[cairn::main(heap = "1M")]
fn main() -> Result<()> {
    let mut single_shot = false;
    for arg in env::args() {
        match arg.as_str() {
            "--once" | "-1" | "-n" => single_shot = true,
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ => {}
        }
    }

    if single_shot {
        let cur = to_shell_telemetry(&sys::telemetry()?);
        let mut raw = String::with_capacity(1024);
        render_htop_header_sized(
            &cur,
            None,
            cur.active_domains as usize,
            io::DEFAULT_TERM_COLS,
            &mut raw,
        );
        io::write_raw(io::to_crlf(&raw).as_bytes())?;
        return Ok(());
    }

    let probe = io::probe_terminal_size();
    let term_cols = probe.cols;

    let mut prev: Option<ShellSystemTelemetry> = None;
    loop {
        let cur = to_shell_telemetry(&sys::telemetry()?);
        let mut raw = String::with_capacity(1024);
        raw.push_str("\x1b[2J\x1b[H");
        render_htop_header_sized(
            &cur,
            prev.as_ref(),
            cur.active_domains as usize,
            term_cols,
            &mut raw,
        );
        raw.push_str(FOOTER);

        if io::write_raw(io::to_crlf(&raw).as_bytes()).is_err() {
            break;
        }
        if probe.exit_requested {
            break;
        }
        prev = Some(cur);

        let start = time::now_ns();
        let end = start.saturating_add(REFRESH_INTERVAL_NS);
        let mut should_exit = false;

        for _ in 0..MAX_POLL_SLICES {
            if poll_exit_key() {
                should_exit = true;
                break;
            }
            let now = time::now_ns();
            if start > 0 && now >= end {
                break;
            }
            let remaining = if start > 0 {
                end.saturating_sub(now).min(POLL_SLICE_NS)
            } else {
                POLL_SLICE_NS
            };
            time::sleep_ns(remaining.max(1));
        }

        if should_exit {
            break;
        }
    }

    Ok(())
}
