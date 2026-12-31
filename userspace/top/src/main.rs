#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![cfg_attr(test, allow(dead_code, unused_imports))]

//! Cairn OS standalone `btop`/`htop`-style TUI system monitor (`top`).
//!
//! Snapshots Ring-0's live `SystemTelemetryPage` via `cairn::std::sys::telemetry()` and
//! renders rounded Unicode panels, per-CPU load bars, live CPU/SQPOLL sparklines, pause,
//! refresh rate stepping, and keybindings help via [`cairn_sh::TopState`].

use cairn::prelude::*;
use cairn::std::{env, io, sys, time};
use cairn_sh::{ShellCpuStat, ShellDomainEntry, ShellSystemTelemetry, TopAction, TopState};

const POLL_SLICE_MS: u64 = 25;
const USAGE: &str = "usage: top [--once | -1 | -n]";

fn fetch_shell_domains() -> Vec<ShellDomainEntry> {
    sys::domains()
        .unwrap_or_default()
        .into_iter()
        .map(|d| ShellDomainEntry {
            alias: d.alias,
            cap_id: d.cap_id.raw(),
            domain_id: d.domain_id,
            trust_tier: d.trust_tier,
            state: d.state,
            ring_enters: d.ring_enters,
            sqes_processed: d.sqes_processed,
            faults_inline: d.faults_inline,
            faults_pager: d.faults_pager,
            quota_used: d.quota_used,
            quota_limit: d.quota_limit,
            tap_active: d.tap_active,
        })
        .collect()
}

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

#[cfg(not(test))]
#[cairn::main]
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
        let domains = fetch_shell_domains();
        let mut raw = String::with_capacity(2048);
        state.render(None, 0, &domains, &mut raw);
        raw.push_str("\x1b[?25h\n");
        io::write_raw(io::to_crlf(&raw).as_bytes())?;
        return Ok(());
    }

    let probe = io::probe_terminal_size();
    let mut state = TopState::new(probe.cols, probe.rows);
    if let Some(ms) = env::var::<u64>("REFRESH_MS") {
        // Step toward configured refresh cadence (`+` faster, `-` slower).
        while ms < state.refresh_ms() && state.refresh_ms() > 100 {
            state.handle_byte(b'+', &[]);
        }
        while ms > state.refresh_ms() && state.refresh_ms() < 2000 {
            state.handle_byte(b'-', &[]);
        }
    }
    let _ = io::write_raw(b"\x1b[?1049h");
    let mut raw = String::with_capacity(probe.cols * probe.rows + 1024);
    let mut in_buf = [0u8; 64];
    let mut cpr_seq = [0u8; 32];
    let mut cpr_len: usize = 0;
    let mut in_cpr_esc = false;
    let mut frame_count: u32 = 0;

    loop {
        if !state.paused {
            state.push_telemetry(Some(to_shell_telemetry(&sys::telemetry()?)));
        }
        let domains = fetch_shell_domains();
        state.render(None, 0, &domains, &mut raw);

        // Periodically query terminal geometry asynchronously so moving/resizing/maximizing
        // the SAK console or terminal window reflows `top` live without flicker.
        frame_count = frame_count.wrapping_add(1);
        if env::is_interactive() && (frame_count & 1) == 0 {
            raw.push_str("\x1b[s\x1b[999;999H\x1b[6n\x1b[u");
        }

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
                    // Intercept asynchronous VT100 CPR replies (`\x1b[<rows>;<cols>R`) for live
                    // resize while forwarding every other ESC/CSI sequence (arrows, PgUp/PgDn)
                    // directly to `TopState::handle_byte`.
                    if in_cpr_esc {
                        if cpr_len == 0 && b == b'[' {
                            cpr_seq[0] = b;
                            cpr_len = 1;
                            continue;
                        } else if cpr_len > 0 && (b.is_ascii_digit() || b == b';') {
                            if cpr_len < cpr_seq.len() {
                                cpr_seq[cpr_len] = b;
                                cpr_len += 1;
                                continue;
                            }
                        } else if cpr_len > 1 && b == b'R' {
                            if let Some((rows, cols)) = io::parse_cpr_response(&cpr_seq[1..cpr_len])
                                && state.resize(cols, rows)
                            {
                                immediate_redraw = true;
                            }
                            in_cpr_esc = false;
                            cpr_len = 0;
                            continue;
                        }
                        // Not a CPR reply: replay buffered ESC + CSI prefix into `TopState`.
                        in_cpr_esc = false;
                        let mut replay = [0u8; 34];
                        replay[0] = 0x1B;
                        replay[1..1 + cpr_len].copy_from_slice(&cpr_seq[..cpr_len]);
                        replay[1 + cpr_len] = b;
                        let rlen = 2 + cpr_len;
                        cpr_len = 0;
                        for &rb in &replay[..rlen] {
                            match state.handle_byte(rb, &domains) {
                                TopAction::Exit => {
                                    should_exit = true;
                                    break;
                                }
                                TopAction::Continue { redraw } => {
                                    immediate_redraw |= redraw;
                                }
                                TopAction::Revoke { cap_id, alias } => {
                                    match sys::revoke_domain(cap_id) {
                                        Ok(n) => {
                                            state.status_notice = Some(format!(
                                                "Revoked '{alias}' (@{}) — {n} CDT node(s) torn down",
                                                cap_id.raw()
                                            ));
                                        }
                                        Err(e) => {
                                            state.status_notice =
                                                Some(format!("Revoke '{alias}' failed: {e}"));
                                        }
                                    }
                                    immediate_redraw = true;
                                }
                            }
                        }
                        if should_exit {
                            break;
                        }
                        continue;
                    }
                    if b == 0x1B {
                        in_cpr_esc = true;
                        cpr_len = 0;
                        continue;
                    }
                    match state.handle_byte(b, &domains) {
                        TopAction::Exit => {
                            should_exit = true;
                            break;
                        }
                        TopAction::Continue { redraw } => {
                            immediate_redraw |= redraw;
                        }
                        TopAction::Revoke { cap_id, alias } => {
                            match sys::revoke_domain(cap_id) {
                                Ok(n) => {
                                    state.status_notice = Some(format!(
                                        "Revoked '{alias}' (@{}) — {n} CDT node(s) torn down",
                                        cap_id.raw()
                                    ));
                                }
                                Err(e) => {
                                    state.status_notice =
                                        Some(format!("Revoke '{alias}' failed: {e}"));
                                }
                            }
                            immediate_redraw = true;
                        }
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

    let _ = io::write_raw(b"\x1b[?1049l\x1b[?25h\r\n");
    Ok(())
}
