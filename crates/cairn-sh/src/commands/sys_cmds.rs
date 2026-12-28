//! System telemetry, capability inspection, supervision, lifecycle, and hardware commands.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;

use cairn_abi::{CapId, PAGE_SIZE, TrustTier};

use crate::boottree::{parse_boot_tree, render_supervision_tree};
use crate::highlight::{
    BOLD_CYAN, BOLD_GREEN, BOLD_RED, BOLD_WHITE, CYAN, DIM_GRAY, RESET, YELLOW,
};
use crate::{
    ShellDomainEntry, ShellHost, ShellLifecycleEvent, cap_kind_name, domain_state_name,
    errno_name, flight_event_name, format_cap_rights, iommu_kind_name, trust_tier_name,
};

use super::{
    JobStatus, KNOWN_COMMANDS, ShellState, format_hex_dump, format_human_size, format_uptime,
    parse_human_size, parse_u64_auto,
};

/// Compute default child memory quota proportional to host physical RAM
/// (`clamp(total_ram / 16, 16 MiB, 512 MiB)`).
fn default_spawn_quota_bytes<H: ShellHost>(host: &mut H) -> u64 {
    let ram = host.sys_info().total_frames.saturating_mul(PAGE_SIZE as u64);
    (ram / 16).clamp(16 * 1024 * 1024, 512 * 1024 * 1024)
}

pub(super) fn cmd_rand<H: ShellHost>(host: &mut H, args: &[String]) {
    let count = args
        .first()
        .and_then(|s| parse_u64_auto(s).ok())
        .map(|v| (v as usize).clamp(1, 256))
        .unwrap_or(16);
    let mut buf = alloc::vec![0u8; count];
    match host.random_bytes(&mut buf) {
        Ok(n) => {
            let mut out = String::with_capacity(n * 2 + 32);
            out.push_str(BOLD_CYAN);
            for &b in &buf[..n] {
                let _ = write!(out, "{b:02x}");
            }
            let _ = writeln!(out, "{RESET} {DIM_GRAY}({n} bytes){RESET}");
            host.write_str(&out);
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}rand:{RESET} hardware entropy unavailable ({} / {e})\n",
                errno_name(e)
            ));
        }
    }
}

pub(super) fn cmd_uptime<H: ShellHost>(host: &mut H) {
    let ns = host.monotonic_ns();
    let msg = format!("uptime: {}\n", format_uptime(ns));
    host.write_str(&msg);
}

pub(super) fn cmd_sysinfo<H: ShellHost>(host: &mut H) {
    let info = host.sys_info();
    let ns = host.monotonic_ns();
    let total_bytes = info.total_frames * PAGE_SIZE as u64;
    let free_bytes = info.free_frames * PAGE_SIZE as u64;
    let used_bytes = total_bytes.saturating_sub(free_bytes);

    let mut out = String::new();
    let _ = writeln!(out, "{BOLD_WHITE}Cairn OS System Information{RESET}");
    let _ = writeln!(out, "  {BOLD_CYAN}Architecture:{RESET}  {}", info.arch_name);
    let _ = writeln!(out, "  {BOLD_CYAN}Online CPUs:{RESET}   {}", info.online_cpus);
    let _ = writeln!(
        out,
        "  {BOLD_CYAN}Physical RAM:{RESET}  {} used / {} total ({} free, {}/{} frames)",
        format_human_size(used_bytes),
        format_human_size(total_bytes),
        format_human_size(free_bytes),
        info.free_frames,
        info.total_frames
    );
    let _ = writeln!(
        out,
        "  {BOLD_CYAN}SQPOLL CQs:{RESET}    {} serviced",
        info.sqpoll_serviced
    );
    let _ = writeln!(
        out,
        "  {BOLD_CYAN}IOMMU Backend:{RESET} {BOLD_GREEN}{}{RESET} (kind={})",
        iommu_kind_name(info.iommu_kind),
        info.iommu_kind
    );
    let _ = writeln!(out, "  {BOLD_CYAN}Uptime:{RESET}        {}", format_uptime(ns));
    host.write_str(&out);
}

pub(super) fn cmd_ps<H: ShellHost>(host: &mut H) {
    let domains = host.list_domains();
    let mut out = String::new();
    format_domain_table(&domains, &mut out);
    host.write_str(&out);
}

pub(super) fn cmd_sv<H: ShellHost>(host: &mut H, args: &[String]) {
    match args.first().map(String::as_str) {
        None | Some("status") => {
            let live = host.list_domains();
            let mut out = String::new();
            match host.boot_tree_source() {
                Some(src) => match parse_boot_tree(&src) {
                    Ok(roots) => {
                        render_supervision_tree(&roots, &live, &mut out);
                        host.write_str(&out);
                    }
                    Err(e) => {
                        host.write_str(&format!(
                            "{BOLD_RED}sv:{RESET} failed to parse boot.tree: {e}\n"
                        ));
                    }
                },
                None => {
                    render_supervision_tree(&[], &live, &mut out);
                    host.write_str(&out);
                }
            }
        }
        Some("manifest") => match host.boot_tree_source() {
            Some(src) => {
                let mut out = String::new();
                for (i, line) in src.lines().enumerate() {
                    let _ = writeln!(out, "{DIM_GRAY}{:>3} │{RESET} {line}", i + 1);
                }
                host.write_str(&out);
            }
            None => {
                host.write_str(&format!(
                    "{DIM_GRAY}(no boot.tree manifest provided by host){RESET}\n"
                ));
            }
        },
        _ => {
            host.write_str("usage: sv [status|manifest]\n");
        }
    }
}

pub(super) fn cmd_logs<H: ShellHost>(host: &mut H, args: &[String]) {
    let service = args.first().map(String::as_str).unwrap_or("kmsg");
    let max_lines = match args.get(1) {
        None => 20usize,
        Some(s) => match parse_u64_auto(s) {
            Ok(v) if v >= 1 => v as usize,
            _ => {
                host.write_str(&format!(
                    "{BOLD_RED}logs:{RESET} invalid line count '{s}' (usage: logs [service] [lines])\n"
                ));
                return;
            }
        },
    };

    match host.read_service_logs(service, max_lines) {
        Ok(lines) => {
            if lines.is_empty() {
                host.write_str(&format!(
                    "{DIM_GRAY}(no log entries for '{service}'){RESET}\n"
                ));
                return;
            }
            let mut out = String::new();
            for line in &lines {
                out.push_str(line);
                if !line.ends_with('\n') {
                    out.push('\n');
                }
            }
            host.write_str(&out);
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}logs:{RESET} '{service}' failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

fn format_domain_table(domains: &[ShellDomainEntry], out: &mut String) {
    let _ = writeln!(
        out,
        "{BOLD_WHITE}{:<12} {:<6} {:>4} {:<10} {:<8} {:>11} {:>8} {:>11} {:<15}{RESET}",
        "ALIAS", "CAP", "DOM", "TIER", "STATE", "RING_ENTERS", "SQES", "FAULTS(I/P)", "QUOTA"
    );
    if domains.is_empty() {
        let _ = writeln!(out, "  {DIM_GRAY}(no reachable domains in local CSpace){RESET}");
        return;
    }
    for d in domains {
        let cap_str = format!("@{}", d.cap_id);
        let state_str = domain_state_name(d.state);
        let state_color = match d.state {
            0 => BOLD_GREEN,
            1 => BOLD_CYAN,
            2 => BOLD_RED,
            _ => DIM_GRAY,
        };
        let faults_str = format!("{}/{}", d.faults_inline, d.faults_pager);
        let quota_str = format!(
            "{}/{}",
            format_human_size(d.quota_used),
            format_human_size(d.quota_limit)
        );
        let tap_badge = if d.tap_active {
            format!(" {YELLOW}[TAP]{RESET}")
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "{BOLD_CYAN}{:<12}{RESET} {:<6} {:>4} {:<10} {}{:<8}{RESET} {:>11} {:>8} {:>11} {:<15}{}",
            d.alias,
            cap_str,
            d.domain_id,
            trust_tier_name(d.trust_tier),
            state_color,
            state_str,
            d.ring_enters,
            d.sqes_processed,
            faults_str,
            quota_str,
            tap_badge
        );
    }
}

pub(super) fn cmd_caps<H: ShellHost>(host: &mut H, args: &[String]) {
    let domains = host.list_domains();
    let (label, cap_id) = match resolve_cap_target(args.first().map(String::as_str), &domains) {
        Ok(v) => v,
        Err(msg) => {
            host.write_str(&format!("{BOLD_RED}caps:{RESET} {msg}\n"));
            return;
        }
    };

    match host.inspect_caps(cap_id) {
        Ok(entries) => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "{BOLD_WHITE}CSpace for {BOLD_CYAN}{label}{RESET} (@{}) — {} slot(s):{RESET}",
                cap_id.raw(),
                entries.len()
            );
            let _ = writeln!(
                out,
                "{BOLD_WHITE}{:<6} {:<13} {:<13} {:>6} {:>7} {:<10}{RESET}",
                "SLOT", "KIND", "RIGHTS", "CDT", "OBJ_ID", "STATUS"
            );
            for e in &entries {
                let slot_str = format!("@{}", e.slot);
                let rights_str = format_cap_rights(e.rights);
                let (status_color, status_text) = if e.revoking {
                    (YELLOW, "REVOKING")
                } else {
                    (BOLD_GREEN, "ACTIVE")
                };
                let _ = writeln!(
                    out,
                    "{BOLD_CYAN}{:<6}{RESET} {:<13} {:<13} {:>6} {:>7} {}{:<10}{RESET}",
                    slot_str,
                    cap_kind_name(e.kind_tag),
                    rights_str,
                    e.cdt_node,
                    e.object_id,
                    status_color,
                    status_text
                );
            }
            host.write_str(&out);
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}caps:{RESET} inspect {label} (@{}) failed: {} ({e})\n",
                cap_id.raw(),
                errno_name(e)
            ));
        }
    }
}

pub(super) fn cmd_trace<H: ShellHost>(host: &mut H, args: &[String]) {
    let domains = host.list_domains();
    let (label, cap_id) = match resolve_cap_target(args.first().map(String::as_str), &domains) {
        Ok(v) => v,
        Err(msg) => {
            host.write_str(&format!("{BOLD_RED}trace:{RESET} {msg}\n"));
            return;
        }
    };

    match host.read_flight_records(cap_id) {
        Ok((records, write_seq)) => {
            let mut out = String::new();
            let _ = writeln!(
                out,
                "{BOLD_WHITE}Flight recorder for {BOLD_CYAN}{label}{RESET} (@{}) — total write_seq: {write_seq} (showing {}):{RESET}",
                cap_id.raw(),
                records.len()
            );
            let _ = writeln!(
                out,
                "{BOLD_WHITE}{:>12}  {:<13} {:>4} {:>10} {:>18} {:>18}{RESET}",
                "TIME(ms)", "EVENT", "DOM", "AUX32", "ARG0", "ARG1"
            );
            if records.is_empty() {
                let _ = writeln!(out, "  {DIM_GRAY}(no flight records yet){RESET}");
            } else {
                for rec in &records {
                    let ms = rec.timestamp_ns / 1_000_000;
                    let us = (rec.timestamp_ns % 1_000_000) / 1_000;
                    let ts = format!("{ms}.{us:03}");
                    let _ = writeln!(
                        out,
                        "{:>12}  {BOLD_CYAN}{:<13}{RESET} {:>4} {:#010x} {:#018x} {:#018x}",
                        ts,
                        flight_event_name(rec.event_kind),
                        rec.domain_id,
                        rec.aux32,
                        rec.arg0,
                        rec.arg1
                    );
                }
            }
            host.write_str(&out);
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}trace:{RESET} read flight recorder for {label} (@{}) failed: {} ({e})\n",
                cap_id.raw(),
                errno_name(e)
            ));
        }
    }
}

pub(super) fn cmd_tap<H: ShellHost>(host: &mut H, args: &[String]) {
    let endpoint_cap = match args.first() {
        None => {
            host.write_str(&format!(
                "{BOLD_RED}tap:{RESET} usage: tap @<endpoint_cap>\n"
            ));
            return;
        }
        Some(s) => {
            let trimmed = s.strip_prefix('@').unwrap_or(s.as_str());
            match parse_u64_auto(trimmed) {
                Ok(v) if v <= u32::MAX as u64 => CapId(v as u32),
                _ => {
                    host.write_str(&format!("{BOLD_RED}tap:{RESET} invalid endpoint cap '{s}'\n"));
                    return;
                }
            }
        }
    };

    match host.tap_snapshot(endpoint_cap) {
        Ok(snap) => {
            let up_sq_pending = snap.upstream_sq_tail.wrapping_sub(snap.upstream_sq_head);
            let up_cq_pending = snap.upstream_cq_tail.wrapping_sub(snap.upstream_cq_head);
            let dn_sq_pending = snap.downstream_sq_tail.wrapping_sub(snap.downstream_sq_head);
            let dn_cq_pending = snap.downstream_cq_tail.wrapping_sub(snap.downstream_cq_head);

            let mut out = String::new();
            let _ = writeln!(
                out,
                "{BOLD_WHITE}OP_RING_TAP Snapshot — Endpoint {BOLD_CYAN}@{}{RESET}",
                snap.endpoint_cap.raw()
            );
            let _ = writeln!(
                out,
                "  {BOLD_CYAN}Upstream:  {RESET} SQ head={} tail={} (pending={})  CQ head={} tail={} (pending={})",
                snap.upstream_sq_head,
                snap.upstream_sq_tail,
                up_sq_pending,
                snap.upstream_cq_head,
                snap.upstream_cq_tail,
                up_cq_pending
            );
            let _ = writeln!(
                out,
                "  {BOLD_CYAN}Downstream:{RESET} SQ head={} tail={} (pending={})  CQ head={} tail={} (pending={})",
                snap.downstream_sq_head,
                snap.downstream_sq_tail,
                dn_sq_pending,
                snap.downstream_cq_head,
                snap.downstream_cq_tail,
                dn_cq_pending
            );
            let _ = writeln!(
                out,
                "  {BOLD_CYAN}RO BufferSlab Preview ({} bytes):{RESET}",
                snap.slab_preview.len()
            );
            if snap.slab_preview.is_empty() {
                let _ = writeln!(out, "    {DIM_GRAY}(empty slab preview){RESET}");
            } else {
                format_hex_dump(&snap.slab_preview, 0, &mut out);
            }
            host.write_str(&out);
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}tap:{RESET} snapshot for endpoint @{} failed: {} ({e})\n",
                endpoint_cap.raw(),
                errno_name(e)
            ));
        }
    }
}

pub(super) fn cmd_iommu<H: ShellHost>(host: &mut H) {
    let info = host.sys_info();
    let devs = host.pci_devices();
    let virtio_cnt = devs.iter().filter(|d| d.has_virtio_caps).count();
    let hw_isolated = info.iommu_kind != cairn_abi::iommu_kind::IDENTITY_FALLBACK;

    let mut out = String::new();
    let _ = writeln!(out, "{BOLD_WHITE}Hardware IOMMU & DMA Isolation Status{RESET}");
    let _ = writeln!(
        out,
        "  {BOLD_CYAN}Active Backend:{RESET}  {BOLD_GREEN}{}{RESET} (kind={})",
        iommu_kind_name(info.iommu_kind),
        info.iommu_kind
    );
    let _ = writeln!(
        out,
        "  {BOLD_CYAN}DMA Translation:{RESET} {}",
        if hw_isolated {
            format!("{BOLD_GREEN}Hardware-enforced IOVA isolation{RESET}")
        } else {
            format!("{YELLOW}Identity-mapped fallback (no hardware IOMMU){RESET}")
        }
    );
    let _ = writeln!(
        out,
        "  {BOLD_CYAN}PCIe Devices:{RESET}    {} total ({} VirtIO-modern)",
        devs.len(),
        virtio_cnt
    );
    if let Ok((sectors, blk_iommu, fs_summary)) = host.blk_info() {
        let _ = writeln!(
            out,
            "  {BOLD_CYAN}Block Driver:{RESET}    {} ({} sectors, IOMMU: {})",
            fs_summary,
            sectors,
            iommu_kind_name(blk_iommu)
        );
    }
    host.write_str(&out);
}

pub(super) fn cmd_programs<H: ShellHost>(host: &mut H) {
    struct ProgramRow {
        name: String,
        layer: String,
        source: &'static str,
        size: u64,
        from_store: bool,
    }

    let mut user_programs: Vec<ProgramRow> = Vec::new();
    let mut system_services: Vec<ProgramRow> = Vec::new();

    // 1. Standalone programs and services bundled in initrd (display clean extensionless names).
    for (name, size) in host.list_initrd() {
        if name == "boot.tree" {
            continue;
        }
        let clean = name.strip_suffix(".elf").unwrap_or(&name);
        let layer = host.program_abi_layer(&name);
        let row = ProgramRow {
            name: String::from(clean),
            layer: String::from(layer),
            source: "initrd",
            size: size as u64,
            from_store: false,
        };
        if clean.ends_with("-svc") {
            system_services.push(row);
        } else {
            user_programs.push(row);
        }
    }

    // 2. User-installed `#bin` programs stored in cairn-store.
    if let Ok(objs) = host.store_query(&[("tag", "bin")]) {
        for obj in objs {
            let clean = obj.name.strip_suffix(".elf").unwrap_or(&obj.name);
            let layer = obj
                .tags
                .iter()
                .find(|(k, _)| k == "layer")
                .map(|(_, v)| v.as_str())
                .unwrap_or("native");
            let row = ProgramRow {
                name: String::from(clean),
                layer: String::from(layer),
                source: "store #bin",
                size: obj.size,
                from_store: true,
            };
            if clean.ends_with("-svc") {
                system_services.push(row);
            } else {
                user_programs.push(row);
            }
        }
    }

    user_programs.sort_by(|a, b| a.name.cmp(&b.name));
    system_services.sort_by(|a, b| a.name.cmp(&b.name));

    let mut out = String::new();
    let total = user_programs.len() + system_services.len();

    if total == 0 {
        let _ = writeln!(
            out,
            "{BOLD_WHITE}User Programs:{RESET}\n  {DIM_GRAY}(no standalone programs installed){RESET}"
        );
    } else {
        let _ = writeln!(out, "{BOLD_WHITE}User Programs:{RESET}");
        if user_programs.is_empty() {
            let _ = writeln!(out, "  {DIM_GRAY}(none){RESET}");
        } else {
            let _ = writeln!(
                out,
                "{DIM_GRAY}{:<20} {:<11} {:<12} {:>8}{RESET}",
                "PROGRAM", "LAYER", "SOURCE", "SIZE"
            );
            for row in &user_programs {
                let name_color = if row.from_store { BOLD_CYAN } else { BOLD_GREEN };
                let layer_color = if row.layer == "native" {
                    BOLD_GREEN
                } else {
                    YELLOW
                };
                let _ = writeln!(
                    out,
                    "{name_color}{:<20}{RESET} {layer_color}{:<11}{RESET} {:<12} {:>8}",
                    row.name,
                    row.layer,
                    row.source,
                    format_human_size(row.size)
                );
            }
        }

        if !system_services.is_empty() {
            let _ = writeln!(out, "\n{BOLD_WHITE}System Services:{RESET}");
            let _ = writeln!(
                out,
                "{DIM_GRAY}{:<20} {:<11} {:<12} {:>8}{RESET}",
                "SERVICE", "LAYER", "SOURCE", "SIZE"
            );
            for row in &system_services {
                let name_color = if row.from_store { BOLD_CYAN } else { CYAN };
                let layer_color = if row.layer == "native" {
                    BOLD_GREEN
                } else {
                    YELLOW
                };
                let _ = writeln!(
                    out,
                    "{name_color}{:<20}{RESET} {layer_color}{:<11}{RESET} {:<12} {:>8}",
                    row.name,
                    row.layer,
                    row.source,
                    format_human_size(row.size)
                );
            }
        }

        let _ = writeln!(
            out,
            "{DIM_GRAY}{} user program(s), {} system service(s) — invoke programs directly by name (no '.elf' needed){RESET}",
            user_programs.len(),
            system_services.len()
        );
    }

    let _ = write!(out, "\n{BOLD_WHITE}Shell Built-ins:{RESET}\n  ");
    for (i, cmd) in KNOWN_COMMANDS.iter().enumerate() {
        if i > 0 {
            if i % 10 == 0 {
                out.push_str("\n  ");
            } else {
                out.push_str("  ");
            }
        }
        let _ = write!(out, "{CYAN}{cmd}{RESET}");
    }
    out.push('\n');
    host.write_str(&out);
}

pub(super) fn cmd_initrd<H: ShellHost>(host: &mut H) {
    let bins = host.list_initrd();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{BOLD_WHITE}{:<28} {:>10}  {:<10}{RESET}",
        "BINARY", "BYTES", "SIZE"
    );
    let mut total_bytes: u64 = 0;
    for (name, size) in &bins {
        total_bytes += *size as u64;
        let _ = writeln!(
            out,
            "{BOLD_CYAN}{:<28}{RESET} {:>10}  {:<10}",
            name,
            size,
            format_human_size(*size as u64)
        );
    }
    let _ = writeln!(
        out,
        "{DIM_GRAY}{} file(s), {} total{RESET}",
        bins.len(),
        format_human_size(total_bytes)
    );
    host.write_str(&out);
}

pub(super) fn cmd_spawn<H: ShellHost>(
    host: &mut H,
    args: &[String],
    launch_env: &[(&str, &str)],
) {
    let _ = spawn_domain_cmd(host, args, launch_env);
}

pub(super) fn spawn_domain_cmd<H: ShellHost>(
    host: &mut H,
    args: &[String],
    launch_env: &[(&str, &str)],
) -> Option<(String, CapId, u32)> {
    if args.is_empty() {
        host.write_str(
            "usage: spawn <elf> [--tier system|user|untrusted] [--quota 4M] [--as <alias>]\n",
        );
        return None;
    }

    let mut elf_name: Option<&str> = None;
    let mut tier = TrustTier::User;
    let mut quota_bytes = default_spawn_quota_bytes(host);
    let mut alias: Option<&str> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--tier" => {
                let Some(val) = args.get(i + 1) else {
                    host.write_str(&format!("{BOLD_RED}spawn:{RESET} --tier requires a value\n"));
                    return None;
                };
                tier = match val.as_str() {
                    "system" => TrustTier::System,
                    "user" => TrustTier::User,
                    "untrusted" => TrustTier::Untrusted,
                    other => {
                        host.write_str(&format!(
                            "{BOLD_RED}spawn:{RESET} invalid tier '{other}' (expected system|user|untrusted)\n"
                        ));
                        return None;
                    }
                };
                i += 2;
            }
            "--quota" => {
                let Some(val) = args.get(i + 1) else {
                    host.write_str(&format!("{BOLD_RED}spawn:{RESET} --quota requires a value\n"));
                    return None;
                };
                match parse_human_size(val) {
                    Ok(bytes) if bytes > 0 => quota_bytes = bytes,
                    _ => {
                        host.write_str(&format!(
                            "{BOLD_RED}spawn:{RESET} invalid quota '{val}' (e.g. 512K, 4M, 0x400000)\n"
                        ));
                        return None;
                    }
                }
                i += 2;
            }
            "--as" => {
                let Some(val) = args.get(i + 1) else {
                    host.write_str(&format!("{BOLD_RED}spawn:{RESET} --as requires an alias\n"));
                    return None;
                };
                alias = Some(val.as_str());
                i += 2;
            }
            flag if flag.starts_with('-') => {
                host.write_str(&format!("{BOLD_RED}spawn:{RESET} unknown flag '{flag}'\n"));
                return None;
            }
            pos => {
                if elf_name.is_some() {
                    host.write_str(&format!(
                        "{BOLD_RED}spawn:{RESET} unexpected extra argument '{pos}'\n"
                    ));
                    return None;
                }
                elf_name = Some(pos);
                i += 1;
            }
        }
    }

    let Some(elf) = elf_name else {
        host.write_str(&format!("{BOLD_RED}spawn:{RESET} missing ELF filename\n"));
        return None;
    };

    match host.spawn_from_initrd_with_env(elf, alias, tier, quota_bytes, launch_env) {
        Ok((assigned_alias, cap_id, domain_id)) => {
            let msg = format!(
                "{BOLD_GREEN}spawned{RESET} {BOLD_CYAN}{assigned_alias}{RESET} (@{}, dom={domain_id}) from '{elf}' [tier={}, quota={}]\n",
                cap_id.raw(),
                trust_tier_name(tier),
                format_human_size(quota_bytes)
            );
            host.write_str(&msg);
            Some((assigned_alias, cap_id, domain_id))
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}spawn:{RESET} failed to spawn '{elf}': {} ({e})\n",
                errno_name(e)
            ));
            None
        }
    }
}

fn refresh_job_statuses<H: ShellHost>(host: &mut H, state: &mut ShellState) {
    let domains = host.list_domains();
    for job in &mut state.jobs {
        if job.status != JobStatus::Running {
            continue;
        }
        if let Some(dom_id) = job.domain_id {
            if let Some(d) = domains.iter().find(|d| d.domain_id == dom_id) {
                match d.state {
                    2 => job.status = JobStatus::Done(-1),
                    3 => job.status = JobStatus::Done(0),
                    _ => {}
                }
            }
        }
    }
}

pub(super) fn cmd_jobs<H: ShellHost>(host: &mut H, state: &mut ShellState) {
    refresh_job_statuses(host, state);
    if state.jobs.is_empty() {
        host.write_str(&format!("{DIM_GRAY}(no jobs){RESET}\n"));
        return;
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{BOLD_WHITE}{:<6} {:<11} {:<14} {}{RESET}",
        "JOB", "STATUS", "DOMAIN", "COMMAND"
    );
    for job in &state.jobs {
        let id_col = format!("[{}]", job.id);
        let (status_color, status_text) = match job.status {
            JobStatus::Running => (BOLD_GREEN, String::from("Running")),
            JobStatus::Done(0) => (DIM_GRAY, String::from("Done(0)")),
            JobStatus::Done(code) => (YELLOW, format!("Done({code})")),
            JobStatus::Killed => (BOLD_RED, String::from("Killed")),
        };
        let dom_col = match (job.domain_id, job.cap_id) {
            (Some(d), Some(c)) => format!("dom={d} (@{c})"),
            (Some(d), None) => format!("dom={d}"),
            (None, Some(c)) => format!("@{c}"),
            (None, None) => String::from("-"),
        };
        let _ = writeln!(
            out,
            "{BOLD_CYAN}{:<6}{RESET} {status_color}{:<11}{RESET} {:<14} {}",
            id_col, status_text, dom_col, job.command
        );
    }
    host.write_str(&out);
}

fn parse_job_spec(raw: &str) -> Option<usize> {
    let digits = raw.strip_prefix('%').unwrap_or(raw);
    digits.parse::<usize>().ok().filter(|&id| id > 0)
}

pub(super) fn cmd_fg<H: ShellHost>(host: &mut H, state: &mut ShellState, args: &[String]) -> i64 {
    refresh_job_statuses(host, state);
    let job_idx = match args.first().map(String::as_str) {
        None => state
            .jobs
            .iter()
            .rposition(|j| j.status == JobStatus::Running)
            .or_else(|| state.jobs.len().checked_sub(1)),
        Some(spec) => match parse_job_spec(spec) {
            Some(id) => state.jobs.iter().position(|j| j.id == id),
            None => {
                host.write_err(&format!(
                    "{BOLD_RED}fg:{RESET} invalid job spec '{spec}' (usage: fg [%id])\n"
                ));
                return 1;
            }
        },
    };

    let Some(idx) = job_idx else {
        if let Some(spec) = args.first() {
            host.write_err(&format!("{BOLD_RED}fg:{RESET} no such job '{spec}'\n"));
        } else {
            host.write_str(&format!("{DIM_GRAY}fg: no active jobs{RESET}\n"));
        }
        return 1;
    };

    let status = state.jobs[idx].status;
    let job_id = state.jobs[idx].id;
    let job_cmd = state.jobs[idx].command.clone();
    let dom_id = state.jobs[idx].domain_id;
    let cap_id = state.jobs[idx].cap_id;

    match status {
        JobStatus::Running => {
            let dom_info = match (dom_id, cap_id) {
                (Some(d), Some(c)) => format!(" (dom={d}, @{c})"),
                (Some(d), None) => format!(" (dom={d})"),
                _ => String::new(),
            };
            if let Some(cap) = cap_id {
                match host.wait_domain(CapId(cap)) {
                    Ok(code) => {
                        state.jobs[idx].status = JobStatus::Done(i64::from(code));
                        host.write_str(&format!(
                            "{BOLD_GREEN}fg:{RESET} [{job_id}] {job_cmd}{dom_info} (exit {code})\n"
                        ));
                        return i64::from(code);
                    }
                    Err(e) if e == cairn_abi::errno::ERR_NOSYS => {
                        host.write_str(&format!(
                            "{BOLD_GREEN}fg:{RESET} [{job_id}] {job_cmd}{dom_info}\n"
                        ));
                        return 0;
                    }
                    Err(e) => {
                        host.write_err(&format!(
                            "{BOLD_RED}fg:{RESET} wait [{job_id}] failed: {} ({e})\n",
                            errno_name(e)
                        ));
                        return 1;
                    }
                }
            }
            host.write_str(&format!(
                "{BOLD_GREEN}fg:{RESET} [{job_id}] {job_cmd}{dom_info}\n"
            ));
            0
        }
        JobStatus::Done(code) => {
            host.write_str(&format!(
                "{DIM_GRAY}fg: [{job_id}] {job_cmd} already finished (exit {code}){RESET}\n"
            ));
            code
        }
        JobStatus::Killed => {
            host.write_str(&format!(
                "{DIM_GRAY}fg: [{job_id}] {job_cmd} already killed{RESET}\n"
            ));
            1
        }
    }
}

/// Default graceful stop drain window in milliseconds when omitted on `stop <target>`.
const DEFAULT_STOP_GRACE_MS: u32 = 3000;
/// Default hot-swap upgrade drain window in milliseconds when omitted on `upgrade <target>`.
const DEFAULT_UPGRADE_GRACE_MS: u32 = 5000;

fn resolve_lifecycle_target<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    target: &str,
) -> Result<(String, CapId), String> {
    if let Some(id_str) = target.strip_prefix('%') {
        let job_id: usize = id_str
            .parse()
            .map_err(|_| format!("invalid job id '{target}'"))?;
        let job = state
            .jobs
            .iter()
            .find(|j| j.id == job_id)
            .ok_or_else(|| format!("job %{job_id} not found"))?;
        if job.status != JobStatus::Running {
            return Err(format!("job [{job_id}] is not running"));
        }
        if let Some(cap) = job.cap_id {
            return Ok((format!("[{job_id}] {}", job.command), CapId(cap)));
        }
        if let Some(dom_id) = job.domain_id {
            let domains = host.list_domains();
            if let Some(d) = domains.iter().find(|d| d.domain_id == dom_id) {
                return Ok((d.alias.clone(), CapId(d.cap_id)));
            }
        }
        return Err(format!("job [{job_id}] has no domain capability handle"));
    }

    let domains = host.list_domains();
    if let Ok(dom_id) = target.parse::<u32>() {
        if let Some(d) = domains.iter().find(|d| d.domain_id == dom_id) {
            return Ok((d.alias.clone(), CapId(d.cap_id)));
        }
        if let Some(job) = state
            .jobs
            .iter()
            .find(|j| j.domain_id == Some(dom_id) && j.status == JobStatus::Running)
            && let Some(cap) = job.cap_id
        {
            return Ok((format!("domain {dom_id}"), CapId(cap)));
        }
        return Err(format!("unknown domain id '{dom_id}'"));
    }

    resolve_cap_target(Some(target), &domains)
}

fn send_lifecycle_cmd<H: ShellHost>(
    host: &mut H,
    state: &ShellState,
    cmd_name: &str,
    target: &str,
    event: ShellLifecycleEvent,
    detail: &str,
) -> i64 {
    let (label, cap_id) = match resolve_lifecycle_target(host, state, target) {
        Ok(v) => v,
        Err(msg) => {
            host.write_err(&format!("{BOLD_RED}{cmd_name}:{RESET} {msg}\n"));
            return 1;
        }
    };

    match host.send_lifecycle_event(cap_id, event) {
        Ok(seq) => {
            host.write_str(&format!(
                "{BOLD_GREEN}{cmd_name}:{RESET} sent {detail} (seq={seq}) to {BOLD_CYAN}{label}{RESET} (@{})\n",
                cap_id.raw()
            ));
            0
        }
        Err(e) if e == cairn_abi::errno::ERR_NOSYS => {
            host.write_err(&format!(
                "{BOLD_RED}{cmd_name}:{RESET} {label} (@{}) has no lifecycle mailbox (use 'kill' for hard capability revocation)\n",
                cap_id.raw()
            ));
            1
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}{cmd_name}:{RESET} {label} (@{}) failed: {} ({e})\n",
                cap_id.raw(),
                errno_name(e)
            ));
            1
        }
    }
}

pub(super) fn cmd_stop<H: ShellHost>(host: &mut H, state: &mut ShellState, args: &[String]) -> i64 {
    refresh_job_statuses(host, state);
    let Some(target) = args.first().map(String::as_str) else {
        host.write_str("usage: stop <%job_id | domain_id | alias | @cap> [grace_ms]\n");
        return 1;
    };
    let grace_ms = match args.get(1) {
        None => DEFAULT_STOP_GRACE_MS,
        Some(raw) => match parse_u64_auto(raw) {
            Ok(v) if v <= u32::MAX as u64 => v as u32,
            _ => {
                host.write_err(&format!("{BOLD_RED}stop:{RESET} invalid grace_ms '{raw}'\n"));
                return 1;
            }
        },
    };
    let detail = format!("Stop (grace={grace_ms}ms)");
    send_lifecycle_cmd(
        host,
        state,
        "stop",
        target,
        ShellLifecycleEvent::Stop { grace_ms },
        &detail,
    )
}

pub(super) fn cmd_reload<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    args: &[String],
) -> i64 {
    refresh_job_statuses(host, state);
    let Some(target) = args.first().map(String::as_str) else {
        host.write_str("usage: reload <%job_id | domain_id | alias | @cap> [generation]\n");
        return 1;
    };
    let generation = match args.get(1) {
        None => 1u64,
        Some(raw) => match parse_u64_auto(raw) {
            Ok(v) => v,
            Err(_) => {
                host.write_err(&format!("{BOLD_RED}reload:{RESET} invalid generation '{raw}'\n"));
                return 1;
            }
        },
    };
    let detail = format!("Reload (gen={generation})");
    send_lifecycle_cmd(
        host,
        state,
        "reload",
        target,
        ShellLifecycleEvent::Reload { generation },
        &detail,
    )
}

pub(super) fn cmd_upgrade<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    args: &[String],
) -> i64 {
    refresh_job_statuses(host, state);
    let Some(target) = args.first().map(String::as_str) else {
        host.write_str(
            "usage: upgrade <%job_id | domain_id | alias | @cap> [generation] [grace_ms]\n",
        );
        return 1;
    };
    let generation = match args.get(1) {
        None => 1u64,
        Some(raw) => match parse_u64_auto(raw) {
            Ok(v) => v,
            Err(_) => {
                host.write_err(&format!("{BOLD_RED}upgrade:{RESET} invalid generation '{raw}'\n"));
                return 1;
            }
        },
    };
    let grace_ms = match args.get(2) {
        None => DEFAULT_UPGRADE_GRACE_MS,
        Some(raw) => match parse_u64_auto(raw) {
            Ok(v) if v <= u32::MAX as u64 => v as u32,
            _ => {
                host.write_err(&format!("{BOLD_RED}upgrade:{RESET} invalid grace_ms '{raw}'\n"));
                return 1;
            }
        },
    };
    let detail = format!("Upgrade (gen={generation}, grace={grace_ms}ms)");
    send_lifecycle_cmd(
        host,
        state,
        "upgrade",
        target,
        ShellLifecycleEvent::Upgrade {
            generation,
            grace_ms,
        },
        &detail,
    )
}

pub(super) fn cmd_kill<H: ShellHost>(host: &mut H, state: &mut ShellState, args: &[String]) -> i64 {
    let Some(target) = args.first().map(String::as_str) else {
        host.write_str("usage: kill <%job_id | domain_id | alias | @cap>\n");
        return 1;
    };

    // 1. `%<job_id>` — kill a tracked shell job.
    if let Some(id_str) = target.strip_prefix('%') {
        let Ok(job_id) = id_str.parse::<usize>() else {
            host.write_str(&format!(
                "{BOLD_RED}kill:{RESET} invalid job id '{target}'\n"
            ));
            return 1;
        };
        let Some(idx) = state.jobs.iter().position(|j| j.id == job_id) else {
            host.write_str(&format!("{BOLD_RED}kill:{RESET} job %{job_id} not found\n"));
            return 1;
        };
        if state.jobs[idx].status != JobStatus::Running {
            host.write_str(&format!(
                "{YELLOW}kill:{RESET} job [{}] is not running\n",
                job_id
            ));
            return 1;
        }
        let dom_opt = state.jobs[idx].domain_id;
        let cap_opt = state.jobs[idx].cap_id;
        let cmd_str = state.jobs[idx].command.clone();

        let res = match (dom_opt, cap_opt) {
            (Some(dom), Some(cap)) => match host.revoke_domain(dom) {
                Err(cairn_abi::errno::ERR_BADCAP) => host.revoke_cap(CapId(cap)),
                other => other,
            },
            (Some(dom), None) => host.revoke_domain(dom),
            (None, Some(cap)) => host.revoke_cap(CapId(cap)),
            (None, None) => Ok(0),
        };

        return match res {
            Ok(nodes) => {
                state.jobs[idx].status = JobStatus::Killed;
                host.write_str(&format!(
                    "{BOLD_GREEN}killed{RESET} {BOLD_CYAN}[{job_id}]{RESET} {cmd_str} ({nodes} CDT node(s) torn down)\n"
                ));
                0
            }
            Err(e) => {
                host.write_str(&format!(
                    "{BOLD_RED}kill:{RESET} [{job_id}] failed: {} ({e})\n",
                    errno_name(e)
                ));
                1
            }
        };
    }

    // 2. Numeric `<domain_id>` — invoke `host.revoke_domain(domain_id)` directly.
    if let Ok(dom_id) = target.parse::<u32>() {
        let fallback_cap = state
            .jobs
            .iter()
            .find(|j| j.domain_id == Some(dom_id) && j.status == JobStatus::Running)
            .and_then(|j| j.cap_id);
        let res = match host.revoke_domain(dom_id) {
            Err(cairn_abi::errno::ERR_BADCAP) => match fallback_cap {
                Some(cap) => host.revoke_cap(CapId(cap)),
                None => Err(cairn_abi::errno::ERR_BADCAP),
            },
            other => other,
        };
        return match res {
            Ok(nodes) => {
                for job in &mut state.jobs {
                    if job.domain_id == Some(dom_id) && job.status == JobStatus::Running {
                        job.status = JobStatus::Killed;
                    }
                }
                host.write_str(&format!(
                    "{BOLD_GREEN}killed{RESET} domain {BOLD_CYAN}{dom_id}{RESET} ({nodes} CDT node(s) torn down)\n"
                ));
                0
            }
            Err(e) => {
                host.write_str(&format!(
                    "{BOLD_RED}kill:{RESET} domain {dom_id} failed: {} ({e})\n",
                    errno_name(e)
                ));
                1
            }
        };
    }

    // 3. Domain alias or `@cap` handle.
    let domains = host.list_domains();
    let (label, cap_id) = match resolve_cap_target(Some(target), &domains) {
        Ok(v) => v,
        Err(msg) => {
            host.write_str(&format!("{BOLD_RED}kill:{RESET} {msg}\n"));
            return 1;
        }
    };
    let dom_match = domains
        .iter()
        .find(|d| d.cap_id == cap_id.raw())
        .map(|d| d.domain_id);
    let res = match dom_match {
        Some(dom_id) => host.revoke_domain(dom_id),
        None => host.revoke_cap(cap_id),
    };
    match res {
        Ok(nodes) => {
            for job in &mut state.jobs {
                let matches = job.cap_id == Some(cap_id.raw())
                    || (dom_match.is_some() && job.domain_id == dom_match);
                if matches && job.status == JobStatus::Running {
                    job.status = JobStatus::Killed;
                }
            }
            host.write_str(&format!(
                "{BOLD_GREEN}killed{RESET} {BOLD_CYAN}{label}{RESET} (@{}): {nodes} CDT node(s) torn down\n",
                cap_id.raw()
            ));
            0
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}kill:{RESET} {label} (@{}) denied: {} ({e})\n",
                cap_id.raw(),
                errno_name(e)
            ));
            1
        }
    }
}

pub(super) fn cmd_revoke<H: ShellHost>(host: &mut H, args: &[String]) {
    let Some(target) = args.first().map(String::as_str) else {
        host.write_str("usage: revoke <alias|@cap>\n");
        return;
    };
    let domains = host.list_domains();
    let (label, cap_id) = match resolve_cap_target(Some(target), &domains) {
        Ok(v) => v,
        Err(msg) => {
            host.write_str(&format!("{BOLD_RED}revoke:{RESET} {msg}\n"));
            return;
        }
    };

    match host.revoke_cap(cap_id) {
        Ok(count) => {
            host.write_str(&format!(
                "{BOLD_GREEN}revoked{RESET} {BOLD_CYAN}{label}{RESET} (@{}): {count} CDT node(s) torn down\n",
                cap_id.raw()
            ));
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}revoke:{RESET} {label} (@{}) denied: {} ({e})\n",
                cap_id.raw(),
                errno_name(e)
            ));
        }
    }
}

pub(super) fn cmd_reboot<H: ShellHost>(host: &mut H) -> ! {
    host.write_str("cairn: rebooting...\n");
    host.reboot();
}

pub(super) fn cmd_test<H: ShellHost>(host: &mut H) -> i64 {
    host.write_str("Running Cairn integration self-test suite...\n");
    let (passed, failed, skipped) = host.run_self_tests();
    let status_color = if failed == 0 { BOLD_GREEN } else { BOLD_RED };
    let msg = format!(
        "{status_color}Self-test results:{RESET} {BOLD_GREEN}{passed} passed{RESET}, {status_color}{failed} failed{RESET}, {YELLOW}{skipped} skipped{RESET}\n"
    );
    host.write_str(&msg);
    if failed == 0 { 0 } else { 1 }
}

/// Resolve an optional domain alias or `@<slot>` capability handle against local domains.
fn resolve_cap_target(
    arg: Option<&str>,
    domains: &[ShellDomainEntry],
) -> Result<(String, CapId), String> {
    let Some(raw) = arg else {
        if let Some(d) = domains.iter().find(|d| d.alias == "init") {
            return Ok((d.alias.clone(), CapId(d.cap_id)));
        }
        return Ok(("init".to_string(), CapId::SELF_DOMAIN));
    };

    if let Some(num_str) = raw.strip_prefix('@') {
        let slot: u32 = num_str
            .parse()
            .map_err(|_| format!("invalid capability handle '{raw}'"))?;
        let label = domains
            .iter()
            .find(|d| d.cap_id == slot)
            .map(|d| d.alias.clone())
            .unwrap_or_else(|| raw.to_string());
        return Ok((label, CapId(slot)));
    }

    if let Some(d) = domains.iter().find(|d| d.alias == raw) {
        return Ok((d.alias.clone(), CapId(d.cap_id)));
    }

    Err(format!(
        "unknown domain alias '{raw}' (use '@<slot>' or run 'ps' to list local aliases)"
    ))
}
