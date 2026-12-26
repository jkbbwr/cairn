#![no_std]
#![no_main]

//! Cairn OS standalone system monitor (`top.elf`, protocol `cairn.proc.v1`).
//!
//! Maps Ring-0's read-only [`SystemTelemetryPage`] via `OP_SYS_TELEMETRY_MAP` and renders
//! Cairn's `htop`-style per-CPU and `Mem`/`Slb`/`Qsb` resource header via
//! [`cairn_sh::top_ui::render_htop_header`], communicating with its supervisor exclusively
//! over [`ProcClient`].

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;

use cairn_abi::{MAX_TELEMETRY_CPUS, SystemTelemetryPage};
use cairn_rt::{Sqe, SystemRing, UserBootstrap, enter_flags, opcode, ring_enter};
use cairn_sh::top_ui::render_htop_header;
use cairn_sh::{ShellCpuStat, ShellSystemTelemetry};
use cairn_std::DemandZeroHeap;
use cairn_svc::ProcClient;

/// Demand-zero virtual heap base (1 MiB, faulted lazily by Ring-0).
const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 1024 * 1024;

/// Fixed read-only virtual address where Ring-0 maps `SystemTelemetryPage`.
const SYS_TELEM_VA: u64 = 0x0000_0000_0421_0000;

/// `OP_SYS_INFO` query selector returning `(boot_mode, iommu_kind, monotonic_ns)`.
const SYS_INFO_CLOCK_QUERY: u64 = 3;

/// Interactive refresh cadence (500 ms) polled in 25 ms slices for responsive exit.
const REFRESH_INTERVAL_NS: u64 = 500_000_000;
const POLL_SLICE_NS: u64 = 25_000_000;
const MAX_POLL_SLICES: usize = 20;

const USAGE: &str = "usage: top [--once | -1 | -n]\r\n";
const FOOTER: &str =
    "Standalone top.elf — refreshing every 500ms (press 'q' or Ctrl+C to exit)\n";

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

#[inline]
fn alloc_ud(next_ud: &mut u64) -> u64 {
    let ud = *next_ud;
    *next_ud = ud.wrapping_add(1);
    if *next_ud == 0 {
        *next_ud = 1;
    }
    ud
}

fn park_forever() -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

fn exit_and_park(proc: &mut ProcClient, sys: &mut SystemRing, code: i64) -> ! {
    let _ = proc.exit(sys, code);
    park_forever();
}

fn monotonic_ns(sys: &mut SystemRing, next_ud: &mut u64) -> u64 {
    let ud = alloc_ud(next_ud);
    match sys.submit_sync(Sqe {
        opcode: opcode::OP_SYS_INFO,
        user_data: ud,
        args: [SYS_INFO_CLOCK_QUERY, 0, 0, 0],
        ..Sqe::default()
    }) {
        Ok(cqe) if cqe.result >= 0 => cqe.aux64,
        _ => 0,
    }
}

fn snapshot_telemetry(page: &SystemTelemetryPage) -> ShellSystemTelemetry {
    let online_cpus = page.online_cpus.load(Ordering::Acquire);
    let cpu_count = (online_cpus as usize).clamp(1, MAX_TELEMETRY_CPUS);
    let mut cpus = Vec::with_capacity(cpu_count);
    for i in 0..cpu_count {
        let c = &page.cpus[i];
        cpus.push(ShellCpuStat {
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
    ShellSystemTelemetry {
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
    }
}

/// Converts bare `\n` line endings to `\r\n` for clean serial/VT100 terminal rendering.
fn to_crlf(input: &str) -> String {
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

fn poll_exit_key(proc: &mut ProcClient, sys: &mut SystemRing) -> bool {
    let mut buf = [0u8; 32];
    match proc.read_stdin(sys, &mut buf) {
        Ok(n) if n > 0 => buf[..n]
            .iter()
            .any(|&b| b == b'q' || b == b'Q' || b == 0x03),
        _ => false,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };

    let Some(mut proc) = (unsafe { ProcClient::from_bootstrap(&boot) }) else {
        park_forever();
    };

    if HEAP
        .init_via_system_ring(&mut sys, HEAP_BASE_VA, HEAP_SIZE_BYTES, 1)
        .is_err()
    {
        let _ = proc.write_str(&mut sys, "top: demand-zero heap init failed\r\n");
        exit_and_park(&mut proc, &mut sys, 1);
    }

    let mut next_ud: u64 = 2;

    // Parse CLI flags (tolerating optional argv[0] program name).
    let mut single_shot = false;
    let argc = proc.argc();
    for i in 0..argc {
        if let Some(arg) = proc.arg(i) {
            match arg {
                "--once" | "-1" | "-n" => single_shot = true,
                "--help" | "-h" => {
                    let _ = proc.write_str(&mut sys, USAGE);
                    exit_and_park(&mut proc, &mut sys, 0);
                }
                _ => {}
            }
        }
    }

    // Map Ring-0's read-only SystemTelemetryPage at fixed VA 0x0421_0000.
    let map_res = sys.submit_sync(Sqe {
        opcode: opcode::OP_SYS_TELEMETRY_MAP,
        user_data: alloc_ud(&mut next_ud),
        args: [SYS_TELEM_VA, 0, 0, 0],
        ..Sqe::default()
    });
    let page: &'static SystemTelemetryPage = match map_res {
        Ok(cqe) if cqe.result >= 0 => unsafe { &*(SYS_TELEM_VA as *const SystemTelemetryPage) },
        _ => {
            let _ = proc.write_str(&mut sys, "top: OP_SYS_TELEMETRY_MAP failed\r\n");
            exit_and_park(&mut proc, &mut sys, 1);
        }
    };

    if single_shot {
        let cur = snapshot_telemetry(page);
        let mut raw = String::with_capacity(1024);
        render_htop_header(&cur, None, cur.active_domains as usize, &mut raw);
        let formatted = to_crlf(&raw);
        let _ = proc.write_stdout(&mut sys, formatted.as_bytes());
        exit_and_park(&mut proc, &mut sys, 0);
    }

    let mut prev: Option<ShellSystemTelemetry> = None;
    loop {
        let cur = snapshot_telemetry(page);
        let mut raw = String::with_capacity(1024);
        raw.push_str("\x1b[2J\x1b[H");
        render_htop_header(&cur, prev.as_ref(), cur.active_domains as usize, &mut raw);
        raw.push_str(FOOTER);

        let formatted = to_crlf(&raw);
        if proc.write_stdout(&mut sys, formatted.as_bytes()).is_err() {
            break;
        }
        prev = Some(cur);

        let start = monotonic_ns(&mut sys, &mut next_ud);
        let end = start.saturating_add(REFRESH_INTERVAL_NS);
        let mut should_exit = false;

        for _ in 0..MAX_POLL_SLICES {
            if poll_exit_key(&mut proc, &mut sys) {
                should_exit = true;
                break;
            }
            let now = monotonic_ns(&mut sys, &mut next_ud);
            if now >= end && start > 0 {
                break;
            }
            let slice_deadline = if start > 0 {
                now.saturating_add(POLL_SLICE_NS).min(end).max(1)
            } else {
                now.saturating_add(POLL_SLICE_NS).max(1)
            };
            let _ = ring_enter(enter_flags::WAIT, 1, slice_deadline);
            let _ = sys.drain_cq(|_| {});
        }

        if should_exit {
            break;
        }
    }

    exit_and_park(&mut proc, &mut sys, 0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    park_forever();
}
