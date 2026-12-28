//! Core system service inspection & management commands:
//! - `audit` (`log-svc` SHA-256 hash-chained audit trail)
//! - `time` (`time-svc` SNTP offset/slew/TZ)
//! - `session` (`session-svc` capability sessions & default space)
//! - `dev` (`dev-svc` PCI/USB topology, hotplug events & power/thermal state)
//! - `crash` (`crash-svc` post-mortem relative-PC crash dumps)

use alloc::format;
use alloc::string::String;
use core::fmt::Write;

use cairn_abi::errno;
use cairn_svc::spec;

use crate::highlight::{BOLD_CYAN, BOLD_GREEN, BOLD_RED, BOLD_WHITE, DIM_GRAY, RESET};
use crate::{ShellHost, ShellPrivilege, errno_name};

use super::store_cmds::{is_valid_space, merge_tags};
use super::{ShellState, parse_u64_auto, write_admin_required};

fn is_help_flag(s: &str) -> bool {
    matches!(s, "--help" | "-h")
}

fn write_service_result<H: ShellHost>(
    host: &mut H,
    cmd: &str,
    sub: &str,
    res: Result<String, i64>,
) -> i64 {
    match res {
        Ok(mut text) => {
            if text.is_empty() {
                host.write_str(&format!("{DIM_GRAY}({cmd} {sub}: no output){RESET}\n"));
            } else {
                if !text.ends_with('\n') {
                    text.push('\n');
                }
                host.write_str(&text);
            }
            0
        }
        Err(e) if e == errno::ERR_PERM => {
            write_admin_required(host, cmd);
            1
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}{cmd} {sub}:{RESET} failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

// --- `audit [verify|tail [N]|rotate]` (`log-svc`) ---

pub(super) fn cmd_audit<H: ShellHost>(
    host: &mut H,
    privilege: ShellPrivilege,
    args: &[String],
) -> i64 {
    if args.iter().any(|a| is_help_flag(a)) {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{BOLD_WHITE}audit{RESET} — inspect and verify `log-svc` SHA-256 hash-chained audit trail\n"
        );
        let _ = writeln!(out, "  {BOLD_CYAN}Usage:{RESET}");
        let _ = writeln!(out, "    audit [verify]          Verify full SHA-256 audit hash chain (default)");
        let _ = writeln!(out, "    audit tail [lines]      Show most recent audit records (default: 20)");
        let _ = writeln!(out, "    audit rotate            Rotate active audit segment (Admin Console)");
        host.write_str(&out);
        return 0;
    }

    match args.first().map(String::as_str) {
        None | Some("verify") => {
            if args.len() > 1 {
                host.write_err("usage: audit verify\n");
                return 1;
            }
            let res = host.audit_verify();
            write_service_result(host, "audit", "verify", res)
        }
        Some("tail") => {
            if args.len() > 2 {
                host.write_err("usage: audit tail [lines]\n");
                return 1;
            }
            let limit = match args.get(1) {
                None => 20usize,
                Some(raw) => match parse_u64_auto(raw) {
                    Ok(v) if v >= 1 => (v as usize).min(500),
                    _ => {
                        host.write_err(&format!(
                            "{BOLD_RED}audit tail:{RESET} invalid line count '{raw}' (expected 1..=500)\n"
                        ));
                        return 1;
                    }
                },
            };
            let res = host.audit_tail(limit);
            write_service_result(host, "audit", "tail", res)
        }
        Some("rotate") => {
            if args.len() > 1 {
                host.write_err("usage: audit rotate\n");
                return 1;
            }
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "audit rotate");
                return 1;
            }
            let res = host.audit_rotate();
            write_service_result(host, "audit", "rotate", res)
        }
        Some(other) => {
            host.write_err(&format!(
                "{BOLD_RED}audit:{RESET} unknown subcommand '{other}' (usage: audit [verify|tail [lines]|rotate])\n"
            ));
            1
        }
    }
}

// --- `time [status|tz <name> <offset_secs>]` (`time-svc`) ---

pub(super) fn cmd_time<H: ShellHost>(
    host: &mut H,
    privilege: ShellPrivilege,
    args: &[String],
) -> i64 {
    if args.iter().any(|a| is_help_flag(a)) {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{BOLD_WHITE}time{RESET} — inspect `time-svc` clock discipline, slew rate, and timezone\n"
        );
        let _ = writeln!(out, "  {BOLD_CYAN}Usage:{RESET}");
        let _ = writeln!(out, "    time [status]                 Show clock offset, slew, and active TZ (default)");
        let _ = writeln!(out, "    time tz <name> <offset_secs>  Configure timezone (Admin Console; e.g. time tz UTC 0, time tz PST -28800)");
        host.write_str(&out);
        return 0;
    }

    match args.first().map(String::as_str) {
        None | Some("status") => {
            if args.len() > 1 {
                host.write_err("usage: time [status]\n");
                return 1;
            }
            let res = host.time_status();
            write_service_result(host, "time", "status", res)
        }
        Some("tz") => {
            if args.len() != 3 {
                host.write_err("usage: time tz <name> <offset_secs>\n");
                return 1;
            }
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "time tz");
                return 1;
            }
            let tz_name = args[1].as_str();
            if tz_name.is_empty()
                || tz_name.len() > 16
                || !tz_name
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'/' && b != b'\\')
            {
                host.write_err(&format!(
                    "{BOLD_RED}time tz:{RESET} invalid timezone name '{tz_name}'\n"
                ));
                return 1;
            }
            let offset_secs: i32 = match args[2].parse::<i32>() {
                Ok(v) if (-50_400..=50_400).contains(&v) => v,
                _ => {
                    host.write_err(&format!(
                        "{BOLD_RED}time tz:{RESET} invalid UTC offset '{}' (expected -50400..=50400 seconds)\n",
                        args[2]
                    ));
                    return 1;
                }
            };
            let res = host.time_set_tz(tz_name, offset_secs);
            write_service_result(host, "time", "tz", res)
        }
        Some(other) => {
            host.write_err(&format!(
                "{BOLD_RED}time:{RESET} unknown subcommand '{other}' (usage: time [status|tz <name> <offset_secs>])\n"
            ));
            1
        }
    }
}

// --- `session [list|who|lock|space <name>]` (`session-svc`) ---

pub(super) fn cmd_session<H: ShellHost>(
    host: &mut H,
    state: &mut ShellState,
    args: &[String],
) -> i64 {
    if args.iter().any(|a| is_help_flag(a)) {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{BOLD_WHITE}session{RESET} — inspect and manage `session-svc` capability sessions\n"
        );
        let _ = writeln!(out, "  {BOLD_CYAN}Usage:{RESET}");
        let _ = writeln!(out, "    session [who]          Show current principal and active session (default)");
        let _ = writeln!(out, "    session list           List active capability sessions");
        let _ = writeln!(out, "    session lock           Lock the current capability session");
        let _ = writeln!(out, "    session space <name>   Set default session space and sync shell scope");
        host.write_str(&out);
        return 0;
    }

    match args.first().map(String::as_str) {
        None | Some("who") => {
            if args.len() > 1 {
                host.write_err("usage: session [who]\n");
                return 1;
            }
            let res = host.session_who();
            write_service_result(host, "session", "who", res)
        }
        Some("list") => {
            if args.len() > 1 {
                host.write_err("usage: session list\n");
                return 1;
            }
            let res = host.session_list();
            write_service_result(host, "session", "list", res)
        }
        Some("lock") => {
            if args.len() > 1 {
                host.write_err("usage: session lock\n");
                return 1;
            }
            let res = host.session_lock();
            write_service_result(host, "session", "lock", res)
        }
        Some("space") => {
            if args.len() != 2 {
                host.write_err("usage: session space <name>\n");
                return 1;
            }
            let space = args[1].as_str();
            if !is_valid_space(space) {
                host.write_err(&format!(
                    "{BOLD_RED}session space:{RESET} invalid space identifier '{space}' (expected [a-z0-9][a-z0-9_.-]*)\n"
                ));
                return 1;
            }
            match host.session_set_space(space) {
                Ok(mut msg) => {
                    let update = [(String::from("space"), String::from(space))];
                    state.scope = merge_tags(&state.scope, &update);
                    if msg.is_empty() {
                        host.write_str(&format!(
                            "{BOLD_GREEN}session space:{RESET} active space set to {BOLD_CYAN}{space}{RESET}\n"
                        ));
                    } else {
                        if !msg.ends_with('\n') {
                            msg.push('\n');
                        }
                        host.write_str(&msg);
                    }
                    0
                }
                Err(e) if e == errno::ERR_PERM => {
                    write_admin_required(host, "session space");
                    1
                }
                Err(e) => {
                    host.write_err(&format!(
                        "{BOLD_RED}session space:{RESET} failed: {} ({e})\n",
                        errno_name(e)
                    ));
                    1
                }
            }
        }
        Some(other) => {
            host.write_err(&format!(
                "{BOLD_RED}session:{RESET} unknown subcommand '{other}' (usage: session [list|who|lock|space <name>])\n"
            ));
            1
        }
    }
}

// --- `dev [list|events|power]` (`dev-svc`) ---

pub(super) fn cmd_dev<H: ShellHost>(host: &mut H, args: &[String]) -> i64 {
    if args.iter().any(|a| is_help_flag(a)) {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{BOLD_WHITE}dev{RESET} — inspect `dev-svc` PCI/USB topology, hotplug events, and power/thermal state\n"
        );
        let _ = writeln!(out, "  {BOLD_CYAN}Usage:{RESET}");
        let _ = writeln!(out, "    dev [list]    List PCI/USB/VirtIO device topology & bindings (default)");
        let _ = writeln!(out, "    dev events    Show recent monotonic hotplug attach/detach events");
        let _ = writeln!(out, "    dev power     Show AC/battery/thermal/power state");
        host.write_str(&out);
        return 0;
    }

    match args.first().map(String::as_str) {
        None | Some("list") => {
            if args.len() > 1 {
                host.write_err("usage: dev [list]\n");
                return 1;
            }
            let res = host.dev_list();
            write_service_result(host, "dev", "list", res)
        }
        Some("events") => {
            if args.len() > 1 {
                host.write_err("usage: dev events\n");
                return 1;
            }
            let res = host.dev_events();
            write_service_result(host, "dev", "events", res)
        }
        Some("power") => {
            if args.len() > 1 {
                host.write_err("usage: dev power\n");
                return 1;
            }
            let res = host.dev_power();
            write_service_result(host, "dev", "power", res)
        }
        Some(other) => {
            host.write_err(&format!(
                "{BOLD_RED}dev:{RESET} unknown subcommand '{other}' (usage: dev [list|events|power])\n"
            ));
            1
        }
    }
}

// --- `crash [list|show <id>|clear]` (`crash-svc`) ---

pub(super) fn cmd_crash<H: ShellHost>(
    host: &mut H,
    privilege: ShellPrivilege,
    args: &[String],
) -> i64 {
    if args.iter().any(|a| is_help_flag(a)) {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{BOLD_WHITE}crash{RESET} — list and inspect relative-PC post-mortem crash dumps from `crash-svc`\n"
        );
        let _ = writeln!(out, "  {BOLD_CYAN}Usage:{RESET}");
        let _ = writeln!(out, "    crash [list]       List captured crash dumps (default)");
        let _ = writeln!(out, "    crash show <id>    Show detailed relative-PC backtrace & flight tail");
        let _ = writeln!(out, "    crash clear        Clear stored crash dumps (Admin Console)");
        host.write_str(&out);
        return 0;
    }

    match args.first().map(String::as_str) {
        None | Some("list") => {
            if args.len() > 1 {
                host.write_err("usage: crash [list]\n");
                return 1;
            }
            let res = host.crash_list();
            write_service_result(host, "crash", "list", res)
        }
        Some("show") => {
            if args.len() != 2 {
                host.write_err("usage: crash show <id>\n");
                return 1;
            }
            let raw_id = args[1].strip_prefix('#').unwrap_or(args[1].as_str());
            let Ok(id) = parse_u64_auto(raw_id) else {
                host.write_err(&format!(
                    "{BOLD_RED}crash show:{RESET} invalid crash id '{}'\n",
                    args[1]
                ));
                return 1;
            };
            let res = host.crash_show(id);
            write_service_result(host, "crash", "show", res)
        }
        Some("clear") => {
            if args.len() > 1 {
                host.write_err("usage: crash clear\n");
                return 1;
            }
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "crash clear");
                return 1;
            }
            let res = host.crash_clear();
            write_service_result(host, "crash", "clear", res)
        }
        Some(other) => {
            host.write_err(&format!(
                "{BOLD_RED}crash:{RESET} unknown subcommand '{other}' (usage: crash [list|show <id>|clear])\n"
            ));
            1
        }
    }
}

// --- `audio [info|vol|mute|unmute|tone|chord|chime|melody|play|record|streams]` (`audio-svc`) ---

pub(super) fn cmd_audio<H: ShellHost>(host: &mut H, args: &[String]) -> i64 {
    if args.iter().any(|a| is_help_flag(a)) {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{BOLD_WHITE}audio{RESET} — Intel HDA + software mixer audio service (`audio-svc`)\n"
        );
        let _ = writeln!(out, "  {BOLD_CYAN}Usage:{RESET}");
        let _ = writeln!(out, "    audio [info]               Show HDA hardware, IOMMU, volume, LPIB & counters");
        let _ = writeln!(out, "    audio vol <0..100>         Set master mixer volume");
        let _ = writeln!(out, "    audio mute | unmute        Mute or unmute master output");
        let _ = writeln!(out, "    audio tone [hz] [ms]       Play a sine tone (default: 440 Hz, 400 ms)");
        let _ = writeln!(out, "    audio chord [ms]           Play a C-major triad chord (default: 600 ms)");
        let _ = writeln!(out, "    audio chime | melody       Play built-in chime or arpeggio melody");
        let _ = writeln!(out, "    audio play <path|obj>      Play a WAV file from filesystem or cairn-store");
        let _ = writeln!(out, "    audio record <ms> <out>    Record mic input to a WAV file/store object");
        let _ = writeln!(out, "    audio streams              List active playback & capture streams");
        host.write_str(&out);
        return 0;
    }

    let joined = args.join(" ");
    let sub = args.first().map(String::as_str).unwrap_or("info");
    let res = host.audio_cmd(&joined);
    write_service_result(host, "audio", sub, res)
}

// --- `describe [<svc> [<op>] | protocol [proto] | caps [topic]]` ---

fn extract_proto_from_live_desc(live: &str) -> Option<&'static spec::ProtocolSpec> {
    for tok in live.split(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '[' | ']')) {
        if let Some(val) = tok
            .strip_prefix("protocol=")
            .or_else(|| tok.strip_prefix("proto="))
            .or_else(|| tok.strip_prefix("service="))
        {
            if let Some(p) = spec::find_protocol(val) {
                return Some(p);
            }
        } else if tok.starts_with("cairn.")
            && let Some(p) = spec::find_protocol(tok)
        {
            return Some(p);
        }
    }
    None
}

fn write_describe_help<H: ShellHost>(host: &mut H) {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{BOLD_WHITE}describe{RESET} — live service introspection & `man`-style Cairn protocol/capability reference\n"
    );
    let _ = writeln!(out, "  {BOLD_CYAN}Usage:{RESET}");
    let _ = writeln!(out, "    describe                      List live services + quick-reference hints");
    let _ = writeln!(out, "    describe <svc|@cap>           Show live metadata + protocol opcode table");
    let _ = writeln!(out, "    describe <svc> <op|0xNNNN>    Show man-style SQE/CQE reference for one opcode");
    let _ = writeln!(out, "    describe protocol [proto]     List all Cairn protocols or show full spec");
    let _ = writeln!(out, "    describe caps [topic]         Explain capability rights & TrustTier DAG rules");
    host.write_str(&out);
}

pub(super) fn cmd_describe<H: ShellHost>(host: &mut H, args: &[String]) -> i64 {
    if args.iter().any(|a| is_help_flag(a)) {
        write_describe_help(host);
        return 0;
    }

    match args.first().map(String::as_str) {
        None => {
            let domains = host.list_domains();
            let mut out = String::new();
            if domains.is_empty() {
                let _ = writeln!(out, "{DIM_GRAY}(no live domains visible in current scope){RESET}");
            } else {
                let _ = writeln!(
                    out,
                    "{BOLD_WHITE}LIVE SERVICES & DOMAINS{RESET} ({})",
                    domains.len()
                );
                let _ = writeln!(
                    out,
                    "  {BOLD_CYAN}{:<14} {:<6} {:<6} {:<10} {:<20}{RESET}",
                    "ALIAS", "CAP", "DOM", "TIER", "PROTOCOL"
                );
                for d in &domains {
                    let proto_id = spec::find_protocol(&d.alias)
                        .map(|p| p.protocol_id)
                        .unwrap_or("-");
                    let _ = writeln!(
                        out,
                        "  {:<14} @{:<5} {:<6} {:<10?} {:<20}",
                        d.alias, d.cap_id, d.domain_id, d.trust_tier, proto_id
                    );
                }
            }
            let _ = writeln!(out);
            let _ = writeln!(
                out,
                "{DIM_GRAY}usage: describe <svc> | describe <svc> <op> | describe protocol [proto] | describe caps [topic]{RESET}"
            );
            host.write_str(&out);
            0
        }
        Some("protocol" | "protocols" | "proto") => match (args.get(1), args.get(2)) {
            (None, _) => {
                host.write_str(&spec::format_protocol_list());
                0
            }
            (Some(proto_q), None) => match spec::find_protocol(proto_q) {
                Some(proto) => {
                    host.write_str(&spec::format_protocol_summary(proto));
                    0
                }
                None => {
                    host.write_err(&format!(
                        "{BOLD_RED}describe protocol:{RESET} unknown protocol '{proto_q}' (run `describe protocol` to list all)\n"
                    ));
                    1
                }
            },
            (Some(proto_q), Some(op_q)) => {
                let Some(proto) = spec::find_protocol(proto_q) else {
                    host.write_err(&format!(
                        "{BOLD_RED}describe protocol:{RESET} unknown protocol '{proto_q}'\n"
                    ));
                    return 1;
                };
                match spec::find_op(proto, op_q) {
                    Some(op) => {
                        host.write_str(&spec::format_op_manpage(proto, op));
                        0
                    }
                    None => {
                        host.write_err(&format!(
                            "{BOLD_RED}describe:{RESET} unknown opcode '{op_q}' in {} (run `describe {}` to list ops)\n",
                            proto.protocol_id, proto.short_name
                        ));
                        1
                    }
                }
            }
        },
        Some("caps" | "cap") => {
            let topic = args.get(1).map(String::as_str);
            match spec::format_caps_guide(topic) {
                Some(guide) => {
                    host.write_str(&guide);
                    0
                }
                None => {
                    let q = topic.unwrap_or("");
                    host.write_err(&format!(
                        "{BOLD_RED}describe caps:{RESET} unknown capability topic '{q}' (available: trust_tier, kernel, domain_priv, audio, fs, session, usb)\n"
                    ));
                    1
                }
            }
        }
        Some(target) => {
            if let Some(op_q) = args.get(1) {
                let proto = spec::find_protocol(target).or_else(|| {
                    host.describe_service(target)
                        .ok()
                        .and_then(|live| extract_proto_from_live_desc(&live))
                });
                let Some(proto) = proto else {
                    host.write_err(&format!(
                        "{BOLD_RED}describe:{RESET} unknown service or protocol '{target}' (run `describe protocol` to list all)\n"
                    ));
                    return 1;
                };
                match spec::find_op(proto, op_q) {
                    Some(op) => {
                        host.write_str(&spec::format_op_manpage(proto, op));
                        0
                    }
                    None => {
                        host.write_err(&format!(
                            "{BOLD_RED}describe:{RESET} unknown opcode '{op_q}' in {} (run `describe {}` to list ops)\n",
                            proto.protocol_id, proto.short_name
                        ));
                        1
                    }
                }
            } else {
                let live_res = host.describe_service(target);
                let direct_proto = spec::find_protocol(target);
                match live_res {
                    Ok(mut live) => {
                        if !live.ends_with('\n') {
                            live.push('\n');
                        }
                        let proto = direct_proto.or_else(|| extract_proto_from_live_desc(&live));
                        let mut out = String::new();
                        let _ = writeln!(out, "{BOLD_WHITE}LIVE SERVICE{RESET} ({BOLD_CYAN}{target}{RESET})");
                        out.push_str(&live);
                        if let Some(p) = proto {
                            out.push('\n');
                            let _ = spec::fmt_protocol_summary(p, &mut out);
                        }
                        host.write_str(&out);
                        0
                    }
                    Err(e) => {
                        if let Some(p) = direct_proto {
                            let mut out = String::new();
                            let _ = writeln!(
                                out,
                                "{DIM_GRAY}(offline spec — '{target}' is not currently running){RESET}\n"
                            );
                            let _ = spec::fmt_protocol_summary(p, &mut out);
                            host.write_str(&out);
                            0
                        } else {
                            host.write_str(&format!(
                                "{BOLD_RED}describe:{RESET} '{target}' failed: {} ({e})\n",
                                errno_name(e)
                            ));
                            1
                        }
                    }
                }
            }
        }
    }
}
