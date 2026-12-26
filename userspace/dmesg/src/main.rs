#![no_std]
#![no_main]

//! Cairn OS standalone kernel log reader (`dmesg.elf`).
//!
//! Reads Ring-0's lock-free `KernelLogPage` via `cairn::std::sys::kmsg()`, optionally claims
//! a pre-staged capability grant via `cairn::std::env::claim_grant()`, filters entries by
//! `--subsys`, `--level` / `-l`, and `--tail` / `-n`, and supports live `--follow` / `-f`
//! tailing at 50 ms cadence until `q` or `Ctrl+C` (`0x03`).

use cairn::abi::{KMSG_SLOTS, kmsg_level};
use cairn::prelude::*;
use cairn::std::sys::KmsgEntry;
use cairn::std::{env, io, sys, time};

const CLAIMED_GRANT_SLOT: CapId = CapId(32);
const FOLLOW_POLL_MS: u64 = 50;

const RESET: &str = "\x1b[0m";
const BOLD_RED: &str = "\x1b[1;31m";
const YELLOW: &str = "\x1b[33m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const BOLD_MAGENTA: &str = "\x1b[1;35m";
const DIM_GRAY: &str = "\x1b[90m";
const BOLD_WHITE: &str = "\x1b[1;37m";

fn print_help() {
    println!("{BOLD_CYAN}dmesg{RESET} — Cairn OS kernel ring-buffer log reader");
    println!();
    println!("{BOLD_WHITE}USAGE:{RESET}");
    println!("  dmesg [OPTIONS]");
    println!();
    println!("{BOLD_WHITE}OPTIONS:{RESET}");
    println!("  -h, --help                     Show this help message");
    println!("  -n, --tail <N>                 Show only the last N matching entries");
    println!("  -l, --level <LEVEL>            Filter by level: info, warn, err, fault (comma-separated)");
    println!("      --subsys <NAME>            Filter by subsystem: BOOT, HW, SMP, IOMMU, SCHED, FAULT, IRQ");
    println!("  -f, --follow                   Live tail new kernel messages every 50ms (q or Ctrl+C to stop)");
}

fn parse_kmsg_level_mask(spec: &str) -> Option<u8> {
    let mut mask = 0u8;
    for part in spec.split(',') {
        let trimmed = part.trim();
        let bit = if trimmed.eq_ignore_ascii_case("info") {
            1u8 << kmsg_level::INFO
        } else if trimmed.eq_ignore_ascii_case("warn") || trimmed.eq_ignore_ascii_case("warning") {
            1u8 << kmsg_level::WARN
        } else if trimmed.eq_ignore_ascii_case("err") || trimmed.eq_ignore_ascii_case("error") {
            1u8 << kmsg_level::ERROR
        } else if trimmed.eq_ignore_ascii_case("fault") {
            1u8 << kmsg_level::FAULT
        } else {
            return None;
        };
        mask |= bit;
    }
    (mask != 0).then_some(mask)
}

#[inline]
fn entry_matches(entry: &KmsgEntry, subsys_filter: Option<u8>, level_mask: Option<u8>) -> bool {
    if let Some(sub) = subsys_filter
        && entry.subsys != sub
    {
        return false;
    }
    if let Some(mask) = level_mask
        && (entry.level >= 8 || (mask & (1u8 << entry.level)) == 0)
    {
        return false;
    }
    true
}

fn print_entry(entry: &KmsgEntry) {
    let tenths_ms = entry.timestamp_ns / 100_000;
    let ms_whole = tenths_ms / 10;
    let ms_frac = tenths_ms % 10;
    let subsys = entry.subsys_name();
    let (tag_color, text_color) = match entry.level {
        kmsg_level::WARN => (YELLOW, YELLOW),
        kmsg_level::ERROR => (BOLD_RED, BOLD_RED),
        kmsg_level::FAULT => (BOLD_MAGENTA, BOLD_RED),
        _ => (BOLD_CYAN, ""),
    };
    if text_color.is_empty() {
        println!(
            "{DIM_GRAY}[{ms_whole:>4}.{ms_frac}ms]{RESET} {tag_color}[{subsys:<5}]{RESET} {}",
            entry.message
        );
    } else {
        println!(
            "{DIM_GRAY}[{ms_whole:>4}.{ms_frac}ms]{RESET} {tag_color}[{subsys:<5}]{RESET} {text_color}{}{RESET}",
            entry.message
        );
    }
}

/// Find the length of the longest suffix of `prev` that equals a prefix of `curr`.
/// Returns the slice `&curr[overlap..]` of newly appended entries.
fn new_entries_since<'a>(prev: &[KmsgEntry], curr: &'a [KmsgEntry]) -> &'a [KmsgEntry] {
    let max_overlap = prev.len().min(curr.len());
    for overlap in (1..=max_overlap).rev() {
        if prev[prev.len() - overlap..] == curr[..overlap] {
            return &curr[overlap..];
        }
    }
    curr
}

fn check_quit_key() -> bool {
    let mut buf = [0u8; 16];
    if let Ok(n) = io::read_stdin(&mut buf) {
        for &b in &buf[..n] {
            if matches!(b, b'q' | b'Q' | 0x03) {
                return true;
            }
        }
    }
    false
}

#[cairn::main]
fn main() -> Result<()> {
    // If a capability grant was pre-staged in LaunchBlock, claim grant 0 into CapId(32).
    if env::grant_count() > 0 {
        if let Err(e) = env::claim_grant(0, CLAIMED_GRANT_SLOT) {
            return Err(Error::exit_with(
                2,
                format!("{BOLD_RED}dmesg:{RESET} OP_CAP_RECV grant 0 failed ({e})"),
            ));
        }
    }

    let args = env::args();
    let mut tail_limit: Option<usize> = None;
    let mut subsys_filter: Option<u8> = None;
    let mut level_mask: Option<u8> = None;
    let mut follow = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--help" || arg == "-h" {
            print_help();
            return Ok(());
        } else if arg == "--follow" || arg == "-f" {
            follow = true;
        } else if arg == "--tail" || arg == "-n" {
            i += 1;
            let n = args
                .get(i)
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or_else(|| {
                    Error::exit_with(
                        1,
                        format!("{BOLD_RED}dmesg:{RESET} --tail/-n requires an integer (run 'dmesg --help')"),
                    )
                })?;
            tail_limit = Some(n.min(KMSG_SLOTS));
        } else if let Some(val) = arg.strip_prefix("--tail=") {
            let n = val.parse::<usize>().map_err(|_| {
                Error::exit_with(
                    1,
                    format!("{BOLD_RED}dmesg:{RESET} --tail requires an integer (run 'dmesg --help')"),
                )
            })?;
            tail_limit = Some(n.min(KMSG_SLOTS));
        } else if arg == "--level" || arg == "-l" {
            i += 1;
            let mask = args
                .get(i)
                .and_then(|s| parse_kmsg_level_mask(s))
                .ok_or_else(|| {
                    Error::exit_with(
                        1,
                        format!(
                            "{BOLD_RED}dmesg:{RESET} unknown level (expected info|warn|err|fault)"
                        ),
                    )
                })?;
            level_mask = Some(level_mask.map_or(mask, |prev| prev | mask));
        } else if let Some(val) = arg.strip_prefix("--level=") {
            let mask = parse_kmsg_level_mask(val).ok_or_else(|| {
                Error::exit_with(
                    1,
                    format!(
                        "{BOLD_RED}dmesg:{RESET} unknown level (expected info|warn|err|fault)"
                    ),
                )
            })?;
            level_mask = Some(level_mask.map_or(mask, |prev| prev | mask));
        } else if arg == "--subsys" {
            i += 1;
            let tag = args
                .get(i)
                .and_then(|s| sys::parse_kmsg_subsys(s))
                .ok_or_else(|| {
                    Error::exit_with(
                        1,
                        format!(
                            "{BOLD_RED}dmesg:{RESET} unknown subsystem (expected BOOT|HW|SMP|IOMMU|SCHED|FAULT|IRQ)"
                        ),
                    )
                })?;
            subsys_filter = Some(tag);
        } else if let Some(val) = arg.strip_prefix("--subsys=") {
            let tag = sys::parse_kmsg_subsys(val).ok_or_else(|| {
                Error::exit_with(
                    1,
                    format!(
                        "{BOLD_RED}dmesg:{RESET} unknown subsystem (expected BOOT|HW|SMP|IOMMU|SCHED|FAULT|IRQ)"
                    ),
                )
            })?;
            subsys_filter = Some(tag);
        } else {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}dmesg:{RESET} unknown option '{arg}' (run 'dmesg --help')"),
            ));
        }
        i += 1;
    }

    let snap = sys::kmsg()?;
    let filtered: Vec<_> = snap
        .entries
        .iter()
        .filter(|e| entry_matches(e, subsys_filter, level_mask))
        .collect();

    if snap.dropped > 0 {
        println!(
            "{YELLOW}[kmsg: {} message(s) dropped by ring overwrite]{RESET}",
            snap.dropped
        );
    }

    let start = tail_limit.map_or(0, |n| filtered.len().saturating_sub(n));
    let visible = &filtered[start..];

    if visible.is_empty() && snap.dropped == 0 && !follow {
        if subsys_filter.is_some() || level_mask.is_some() {
            println!("{DIM_GRAY}(no matching kernel log entries){RESET}");
        } else {
            println!("{DIM_GRAY}(kernel log ring is empty){RESET}");
        }
        return Ok(());
    }

    for entry in visible {
        print_entry(entry);
    }

    if !follow {
        return Ok(());
    }

    io::flush();
    let mut prev_entries = snap.entries;
    let mut last_dropped = snap.dropped;

    loop {
        if check_quit_key() {
            break;
        }
        time::sleep_ms(FOLLOW_POLL_MS);
        if check_quit_key() {
            break;
        }

        let next = sys::kmsg()?;
        let mut printed = false;
        if next.dropped > last_dropped {
            let delta = next.dropped - last_dropped;
            println!("{YELLOW}[kmsg: {delta} additional message(s) dropped]{RESET}");
            last_dropped = next.dropped;
            printed = true;
        }

        let fresh = new_entries_since(&prev_entries, &next.entries);
        for entry in fresh {
            if entry_matches(entry, subsys_filter, level_mask) {
                print_entry(entry);
                printed = true;
            }
        }
        if printed {
            io::flush();
        }
        prev_entries = next.entries;
    }

    Ok(())
}
