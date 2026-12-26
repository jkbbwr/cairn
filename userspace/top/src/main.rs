#![no_std]
#![no_main]

//! Cairn OS standalone `btop`/`htop`-style system monitor (`top.elf`).
//!
//! Snapshots Ring-0's live `SystemTelemetryPage` via `cairn::std::sys::telemetry()` and
//! renders rounded Unicode panels, per-CPU load bars, live CPU/SQPOLL sparklines, pause,
//! refresh rate stepping, and keybindings help via [`cairn_sh::TopState`].

use cairn::prelude::*;
use cairn::std::{config, env, io, sys, time};
use cairn_sh::{ShellCpuStat, ShellSystemTelemetry, TopAction, TopState};

const POLL_SLICE_MS: u64 = 25;
const USAGE: &str = "usage: top [--once | -1 | -n]";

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
        let mut state = TopState::new(io::DEFAULT_TERM_COLS, io::DEFAULT_TERM_ROWS);
        state.push_telemetry(Some(to_shell_telemetry(&sys::telemetry()?)));
        let mut raw = String::with_capacity(2048);
        state.render(None, 0, &[], &mut raw);
        raw.push_str("\x1b[?25h\n");
        io::write_raw(io::to_crlf(&raw).as_bytes())?;
        return Ok(());
    }

    let probe = io::probe_terminal_size();
    let mut state = TopState::new(probe.cols, probe.rows);
    if let Some(ms) = config::get_int("top.refresh_ms") {
        // Step toward configured refresh cadence (`+` faster, `-` slower).
        while ms < state.refresh_ms() as i64 && state.refresh_ms() > 100 {
            state.handle_byte(b'+', &[]);
        }
        while ms > state.refresh_ms() as i64 && state.refresh_ms() < 2000 {
            state.handle_byte(b'-', &[]);
        }
    }
    let mut raw = String::with_capacity(probe.cols * probe.rows + 1024);
    let mut in_buf = [0u8; 32];

    loop {
        if !state.paused {
            state.push_telemetry(Some(to_shell_telemetry(&sys::telemetry()?)));
        }
        state.render(None, 0, &[], &mut raw);

        if io::write_raw(io::to_crlf(&raw).as_bytes()).is_err() {
            break;
        }
        if probe.exit_requested {
            break;
        }

        let start = time::now_ns();
        let interval_ns = state.refresh_ms().saturating_mul(1_000_000);
        let end = start.saturating_add(interval_ns);
        let max_slices = (state.refresh_ms() / POLL_SLICE_MS).max(1) as usize;
        let mut should_exit = false;
        let mut immediate_redraw = false;

        for _ in 0..max_slices {
            if let Ok(n) = io::read_stdin(&mut in_buf)
                && n > 0
            {
                for &b in &in_buf[..n] {
                    match state.handle_byte(b, &[]) {
                        TopAction::Exit => {
                            should_exit = true;
                            break;
                        }
                        TopAction::Continue { redraw } => {
                            immediate_redraw |= redraw;
                        }
                        TopAction::Revoke { .. } => {}
                    }
                }
                if should_exit || immediate_redraw {
                    break;
                }
            }
            let now = time::now_ns();
            if start > 0 && now >= end {
                break;
            }
            let remaining_ms = if start > 0 {
                (end.saturating_sub(now) / 1_000_000).clamp(1, POLL_SLICE_MS)
            } else {
                POLL_SLICE_MS
            };
            time::sleep_ms(remaining_ms);
        }

        if should_exit {
            break;
        }
    }

    let _ = io::write_raw(b"\x1b[?25h\r\n");
    Ok(())
}
