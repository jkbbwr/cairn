use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use cairn_abi::{CapId, TrustTier, cpu_role, iommu_kind};

use crate::{ShellCpuStat, ShellDomainEntry, ShellSystemTelemetry};

use super::*;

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

fn strip_ansi_vis_len(s: &str) -> usize {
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

#[test]
fn btop_fits_compact_sak_dimensions_without_wrapping_or_overflow() {
    let domains: Vec<ShellDomainEntry> = (0..18)
        .map(|i| ShellDomainEntry {
            alias: alloc::format!("svc-{i}"),
            cap_id: i as u32,
            domain_id: (i + 1) as u32,
            trust_tier: TrustTier::System,
            state: 2,
            ring_enters: 100 * i as u64,
            sqes_processed: 500 * i as u64,
            faults_inline: 1,
            faults_pager: 0,
            quota_used: 512 * 1024,
            quota_limit: 16 * 1024 * 1024,
            tap_active: false,
        })
        .collect();

    for &(cols, rows) in &[(74usize, 22usize), (80, 24), (94, 28)] {
        let mut st = TopState::new(cols, rows);
        st.push_telemetry(Some(sample_telemetry()));
        let mut frame = String::new();
        st.render(None, 0, &domains, &mut frame);

        let lines: Vec<&str> = frame.split('\n').collect();
        assert!(
            lines.len() <= rows,
            "{cols}x{rows}: emitted {} lines (> {rows})",
            lines.len()
        );
        for (idx, line) in lines.iter().enumerate() {
            let vis = strip_ansi_vis_len(line);
            assert!(
                vis <= cols,
                "{cols}x{rows} line {idx} overflowed: vis={vis} > {cols} ({line:?})"
            );
        }
        assert!(frame.contains("QUOTA"), "{cols}x{rows}: missing QUOTA column");
    }

    // Dynamic resize updates dimensions and marks first_frame for clean repaint.
    let mut st = TopState::new(74, 22);
    assert!(st.resize(120, 36));
    assert_eq!((st.term_cols, st.term_rows), (120, 36));
    assert!(!st.resize(120, 36));
}
