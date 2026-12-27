//! Networking (`net`, `dns`, `ping`, `http`), service self-description (`describe`), and RTC `date`.

use alloc::format;
use alloc::string::String;
use core::fmt::Write;

use cairn_abi::errno;

use crate::highlight::{BOLD_CYAN, BOLD_GREEN, BOLD_RED, BOLD_WHITE, DIM_GRAY, RESET, YELLOW};
use crate::{ShellHost, ShellPrivilege, errno_name, iommu_kind_name};

use super::{
    as_printable_utf8, format_hex_dump, format_uptime, parse_u64_auto, write_admin_required,
};

fn format_unix_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant civil-from-days algorithm (UTC).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{sec:02} UTC")
}

const FALLBACK_SNTP_HOST: &str = "pool.ntp.org";
const FALLBACK_PING_IP: [u8; 4] = [10, 0, 2, 2];
const FALLBACK_PING_COUNT: u16 = 3;

struct ShellNetDefaults {
    sntp_host: String,
    default_ping_ip: [u8; 4],
    default_ping_count: u16,
}

impl Default for ShellNetDefaults {
    fn default() -> Self {
        Self {
            sntp_host: String::from(FALLBACK_SNTP_HOST),
            default_ping_ip: FALLBACK_PING_IP,
            default_ping_count: FALLBACK_PING_COUNT,
        }
    }
}

/// Loads declarative `net.conf` defaults from `cairn-store`, falling back cleanly to sane
/// built-in defaults only if `net.conf` is absent or omits individual keys.
fn load_shell_net_defaults<H: ShellHost>(host: &mut H) -> ShellNetDefaults {
    let mut cfg = ShellNetDefaults::default();
    let Ok(bytes) = host.store_get("net.conf") else {
        return cfg;
    };
    let Ok(text) = core::str::from_utf8(&bytes) else {
        return cfg;
    };
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let effective = match trimmed.find(" #").or_else(|| trimmed.find("\t#")) {
            Some(pos) => trimmed[..pos].trim_end(),
            None => trimmed,
        };
        let Some((k, v)) = effective.split_once('=') else {
            continue;
        };
        let k = k.trim();
        let v = v.trim();
        match k {
            "sntp_host" if !v.is_empty() => cfg.sntp_host = String::from(v),
            "default_ping_ip" => {
                if let Ok(ip) = parse_ipv4(v) {
                    cfg.default_ping_ip = ip;
                }
            }
            "default_ping_count" => {
                if let Ok(n) = v.parse::<u16>()
                    && n >= 1
                {
                    cfg.default_ping_count = n;
                }
            }
            _ => {}
        }
    }
    cfg
}

pub(super) fn cmd_date<H: ShellHost>(host: &mut H, args: &[String]) {
    if args.is_empty() {
        match host.wall_clock_unix_secs() {
            Some(secs) if secs > 0 => {
                host.write_str(&format!(
                    "{BOLD_WHITE}{}{RESET} {DIM_GRAY}(unix={secs}){RESET}\n",
                    format_unix_utc(secs)
                ));
            }
            _ => {
                let up = format_uptime(host.monotonic_ns());
                host.write_str(&format!(
                    "{YELLOW}date:{RESET} hardware RTC unavailable (uptime {up})\n"
                ));
            }
        }
        return;
    }

    if args[0] == "--sync" && args.len() <= 2 {
        let conf_sntp = if args.len() < 2 {
            Some(load_shell_net_defaults(host).sntp_host)
        } else {
            None
        };
        let ntp_host = args
            .get(1)
            .map(String::as_str)
            .or(conf_sntp.as_deref())
            .unwrap_or(FALLBACK_SNTP_HOST);
        let ip = match resolve_host_or_ipv4(host, ntp_host) {
            Ok(addr) => addr,
            Err(msg) => {
                host.write_str(&format!("{BOLD_RED}date --sync:{RESET} {msg}\n"));
                return;
            }
        };
        let ip_str = format_ipv4(ip);
        match host.net_sntp_sync(ip) {
            Ok(secs) => {
                host.write_str(&format!(
                    "{BOLD_GREEN}synced{RESET} via SNTP {BOLD_CYAN}{ntp_host}{RESET} ({ip_str}): {BOLD_WHITE}{}{RESET} {DIM_GRAY}(unix={secs}){RESET}\n",
                    format_unix_utc(secs)
                ));
            }
            Err(e) => {
                host.write_str(&format!(
                    "{BOLD_RED}date --sync:{RESET} SNTP query to {ntp_host} ({ip_str}) failed: {} ({e})\n",
                    errno_name(e)
                ));
            }
        }
        return;
    }

    host.write_str("usage: date [--sync [ntp_host]]\n");
}

pub(super) fn cmd_net<H: ShellHost>(host: &mut H) {
    match host.net_info() {
        Ok(info) => {
            let mut out = String::new();
            let _ = writeln!(out, "{BOLD_WHITE}Network Interface Status{RESET}");
            let _ = writeln!(
                out,
                "  {BOLD_CYAN}MAC Address:{RESET}  {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                info.mac[0], info.mac[1], info.mac[2], info.mac[3], info.mac[4], info.mac[5]
            );
            let _ = writeln!(
                out,
                "  {BOLD_CYAN}IPv4 Address:{RESET} {}",
                format_ipv4(info.ip)
            );
            let _ = writeln!(
                out,
                "  {BOLD_CYAN}Netmask:{RESET}      {}",
                format_ipv4(info.mask)
            );
            let _ = writeln!(
                out,
                "  {BOLD_CYAN}Gateway:{RESET}      {}",
                format_ipv4(info.gateway)
            );
            let _ = writeln!(
                out,
                "  {BOLD_CYAN}IOMMU:{RESET}        {BOLD_GREEN}{}{RESET} (kind={})",
                iommu_kind_name(info.iommu_kind),
                info.iommu_kind
            );
            host.write_str(&out);
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}net:{RESET} error {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

fn resolve_host_or_ipv4<H: ShellHost>(host: &mut H, s: &str) -> Result<[u8; 4], String> {
    if let Ok(ip) = parse_ipv4(s) {
        return Ok(ip);
    }
    host.net_dns_resolve(s)
        .map_err(|e| format!("DNS lookup failed for '{s}': {} ({e})", errno_name(e)))
}

fn write_dns_svc_result<H: ShellHost>(
    host: &mut H,
    sub: &str,
    res: Result<String, i64>,
) -> i64 {
    match res {
        Ok(mut text) => {
            if text.is_empty() {
                host.write_str(&format!("{DIM_GRAY}(dns {sub}: ok){RESET}\n"));
            } else {
                if !text.ends_with('\n') {
                    text.push('\n');
                }
                host.write_str(&text);
            }
            0
        }
        Err(e) if e == errno::ERR_PERM => {
            write_admin_required(host, "dns");
            1
        }
        Err(e) => {
            host.write_err(&format!(
                "{BOLD_RED}dns {sub}:{RESET} failed: {} ({e})\n",
                errno_name(e)
            ));
            1
        }
    }
}

pub(super) fn cmd_dns<H: ShellHost>(
    host: &mut H,
    privilege: ShellPrivilege,
    args: &[String],
) -> i64 {
    if args.iter().any(|a| matches!(a.as_str(), "--help" | "-h")) {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{BOLD_WHITE}dns{RESET} — resolve hostnames and inspect/manage `dns-svc` cache & local hosts\n"
        );
        let _ = writeln!(out, "  {BOLD_CYAN}Usage:{RESET}");
        let _ = writeln!(out, "    dns <hostname>                 Resolve hostname to IPv4 via DNS");
        let _ = writeln!(out, "    dns stats                      Show `dns-svc` LRU cache stats & upstream");
        let _ = writeln!(out, "    dns hosts                      List static local host overrides");
        let _ = writeln!(out, "    dns add-host <host> <ip>       Add/update a static host override (Admin Console)");
        let _ = writeln!(out, "    dns flush                      Flush the `dns-svc` LRU cache (Admin Console)");
        host.write_str(&out);
        return 0;
    }

    let Some(first) = args.first().map(String::as_str) else {
        host.write_err("usage: dns <hostname | stats | hosts | add-host <host> <ip> | flush>\n");
        return 1;
    };

    match first {
        "stats" => {
            if args.len() > 1 {
                host.write_err("usage: dns stats\n");
                return 1;
            }
            let res = host.dns_stats();
            write_dns_svc_result(host, "stats", res)
        }
        "hosts" => {
            if args.len() > 1 {
                host.write_err("usage: dns hosts\n");
                return 1;
            }
            let res = host.dns_hosts();
            write_dns_svc_result(host, "hosts", res)
        }
        "add-host" => {
            if args.len() != 3 {
                host.write_err("usage: dns add-host <host> <ip>\n");
                return 1;
            }
            let hostname = args[1].as_str();
            if hostname.is_empty()
                || hostname.len() > 253
                || !hostname
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                host.write_err(&format!(
                    "{BOLD_RED}dns add-host:{RESET} invalid hostname '{hostname}'\n"
                ));
                return 1;
            }
            let Ok(ip) = parse_ipv4(&args[2]) else {
                host.write_err(&format!(
                    "{BOLD_RED}dns add-host:{RESET} invalid IPv4 address '{}'\n",
                    args[2]
                ));
                return 1;
            };
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "dns add-host");
                return 1;
            }
            let res = host.dns_add_host(hostname, ip);
            write_dns_svc_result(host, "add-host", res)
        }
        "flush" => {
            if args.len() > 1 {
                host.write_err("usage: dns flush\n");
                return 1;
            }
            if privilege == ShellPrivilege::User {
                write_admin_required(host, "dns flush");
                return 1;
            }
            let res = host.dns_flush();
            write_dns_svc_result(host, "flush", res)
        }
        flag if flag.starts_with('-') => {
            host.write_err(&format!(
                "{BOLD_RED}dns:{RESET} unknown option '{flag}' (try 'dns --help')\n"
            ));
            1
        }
        name => match host.net_dns_resolve(name) {
            Ok(ip) => {
                host.write_str(&format!(
                    "{BOLD_CYAN}{name}{RESET} -> {BOLD_GREEN}{}{RESET}\n",
                    format_ipv4(ip)
                ));
                0
            }
            Err(e) => {
                host.write_err(&format!(
                    "{BOLD_RED}dns:{RESET} lookup '{name}' failed: {} ({e})\n",
                    errno_name(e)
                ));
                1
            }
        },
    }
}

pub(super) fn cmd_ping<H: ShellHost>(host: &mut H, args: &[String]) {
    const MAX_PING_COUNT: u16 = 10;

    let net_defaults = if args.len() < 2 {
        Some(load_shell_net_defaults(host))
    } else {
        None
    };

    let ip = match args.first() {
        None => net_defaults
            .as_ref()
            .map(|c| c.default_ping_ip)
            .unwrap_or(FALLBACK_PING_IP),
        Some(s) => match resolve_host_or_ipv4(host, s) {
            Ok(addr) => addr,
            Err(msg) => {
                host.write_str(&format!("{BOLD_RED}ping:{RESET} {msg}\n"));
                return;
            }
        },
    };

    let count = match args.get(1) {
        None => net_defaults
            .as_ref()
            .map(|c| c.default_ping_count.clamp(1, MAX_PING_COUNT))
            .unwrap_or(FALLBACK_PING_COUNT),
        Some(s) => match parse_u64_auto(s) {
            Ok(v) if v >= 1 => (v as u16).min(MAX_PING_COUNT),
            _ => {
                host.write_str(&format!(
                    "{BOLD_RED}ping:{RESET} invalid count '{s}' (expected 1..={MAX_PING_COUNT})\n"
                ));
                return;
            }
        },
    };

    let ip_str = format_ipv4(ip);
    let mut received: u16 = 0;
    for seq in 1..=count {
        match host.net_ping(ip, seq) {
            Ok(rtt_us) => {
                received += 1;
                host.write_str(&format!(
                    "64 bytes from {ip_str}: icmp_seq={seq} time={rtt_us} us\n"
                ));
            }
            Err(e) => {
                host.write_str(&format!(
                    "{BOLD_RED}ping:{RESET} {ip_str} icmp_seq={seq} failed: {} ({e})\n",
                    errno_name(e)
                ));
            }
        }
    }
    host.write_str(&format!(
        "{DIM_GRAY}--- {ip_str} ping statistics: {count} transmitted, {received} received ---{RESET}\n"
    ));
}

pub(super) fn cmd_http<H: ShellHost>(host: &mut H, args: &[String]) {
    exec_http_request(host, args, false);
}

pub(super) fn cmd_https<H: ShellHost>(host: &mut H, args: &[String]) {
    exec_http_request(host, args, true);
}

fn exec_http_request<H: ShellHost>(host: &mut H, args: &[String], force_https: bool) {
    let verb = if force_https { "https" } else { "http" };
    let mut insecure = false;
    let mut positional: alloc::vec::Vec<&str> = alloc::vec::Vec::new();

    for arg in args {
        match arg.as_str() {
            "--insecure" | "-k" => insecure = true,
            flag if flag.starts_with('-') => {
                host.write_str(&format!(
                    "{BOLD_RED}{verb}:{RESET} unknown flag '{flag}' (usage: {verb} [--insecure|-k] <url|host[:port]> [path])\n"
                ));
                return;
            }
            pos => positional.push(pos),
        }
    }

    let Some(&raw_target) = positional.first() else {
        if force_https {
            host.write_str("usage: https [--insecure|-k] <https://host[:port][/path] | host[:port] [path]>\n");
        } else {
            host.write_str("usage: http [--insecure|-k] <http[s]://host[:port][/path] | host[:port] [path]>\n");
        }
        return;
    };

    let (is_https, rest) = if force_https {
        if raw_target.starts_with("http://") {
            host.write_str(&format!(
                "{BOLD_RED}https:{RESET} refusing plaintext 'http://' URL (use 'http' for plaintext)\n"
            ));
            return;
        }
        (true, raw_target.strip_prefix("https://").unwrap_or(raw_target))
    } else if let Some(r) = raw_target.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw_target.strip_prefix("http://") {
        (false, r)
    } else {
        (false, raw_target)
    };

    let (host_port, url_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], Some(&rest[idx..])),
        None => (rest, None),
    };

    let default_port = if is_https { 443u16 } else { 80u16 };
    let (host_only, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) if port > 0 => (h, port),
            _ => {
                host.write_str(&format!("{BOLD_RED}{verb}:{RESET} invalid port '{p}'\n"));
                return;
            }
        },
        None => (host_port, default_port),
    };

    let ip = match resolve_host_or_ipv4(host, host_only) {
        Ok(ip) => ip,
        Err(msg) => {
            host.write_str(&format!("{BOLD_RED}{verb}:{RESET} {msg}\n"));
            return;
        }
    };

    let path = match (url_path, positional.get(1).copied()) {
        (Some(p), _) if !p.is_empty() => p,
        (_, Some(p)) if !p.is_empty() => p,
        _ => "/",
    };

    let scheme = if is_https { "https" } else { "http" };
    if is_https && insecure {
        host.write_str(&format!(
            "{YELLOW}warning:{RESET} TLS certificate verification disabled (--insecure)\n"
        ));
    }

    let resp = if is_https {
        host.net_https_get_with_opts(ip, port, host_only, path, insecure)
    } else {
        host.net_http_get(ip, port, host_port, path)
    };

    match resp {
        Ok(bytes) => {
            if is_https && !insecure {
                host.write_str(&format!(
                    "{DIM_GRAY}[TLS 1.3 strict/verified: https://{host_port}{path}]{RESET}\n"
                ));
            }
            if let Some(text) = as_printable_utf8(&bytes) {
                let mut out = String::with_capacity(text.len() + 1);
                out.push_str(text);
                if !out.ends_with('\n') {
                    out.push('\n');
                }
                host.write_str(&out);
            } else {
                let mut out = String::new();
                let _ = writeln!(
                    out,
                    "{DIM_GRAY}{scheme}://{host_port}{path} ({} binary bytes):{RESET}",
                    bytes.len()
                );
                format_hex_dump(&bytes, 0, &mut out);
                host.write_str(&out);
            }
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}{verb}:{RESET} GET {scheme}://{host_port}{path} failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

pub(super) fn cmd_describe<H: ShellHost>(host: &mut H, args: &[String]) {
    let Some(target) = args.first().map(String::as_str) else {
        host.write_str("usage: describe <target>\n");
        return;
    };
    match host.describe_service(target) {
        Ok(desc) => {
            let mut out = desc;
            if !out.ends_with('\n') {
                out.push('\n');
            }
            host.write_str(&out);
        }
        Err(e) => {
            host.write_str(&format!(
                "{BOLD_RED}describe:{RESET} '{target}' failed: {} ({e})\n",
                errno_name(e)
            ));
        }
    }
}

/// Format an IPv4 address as dotted-quad decimal text.
fn format_ipv4(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

/// Parse a dotted-quad IPv4 address (`a.b.c.d`).
fn parse_ipv4(s: &str) -> Result<[u8; 4], &'static str> {
    let mut parts = s.split('.');
    let mut octets = [0u8; 4];
    for slot in &mut octets {
        let Some(part) = parts.next() else {
            return Err("invalid IPv4 address");
        };
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid IPv4 address");
        }
        *slot = part.parse::<u8>().map_err(|_| "invalid IPv4 octet")?;
    }
    if parts.next().is_some() {
        return Err("invalid IPv4 address");
    }
    Ok(octets)
}
