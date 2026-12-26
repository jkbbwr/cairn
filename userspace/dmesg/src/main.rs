#![no_std]
#![no_main]

//! Cairn OS standalone kernel log reader (`dmesg.elf`).
//!
//! Reads Ring-0's lock-free `KernelLogPage` via `cairn::std::sys::kmsg()`, optionally claims
//! a pre-staged capability grant via `cairn::std::env::claim_grant()`, filters entries by
//! `--subsys` and `--tail` / `-n`, and formats ANSI-colorized lines with `println!`.

use cairn::abi::{KMSG_SLOTS, kmsg_level};
use cairn::prelude::*;
use cairn::std::{env, sys};

const CLAIMED_GRANT_SLOT: CapId = CapId(32);

const RESET: &str = "\x1b[0m";
const BOLD_RED: &str = "\x1b[1;31m";
const YELLOW: &str = "\x1b[33m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const BOLD_MAGENTA: &str = "\x1b[1;35m";
const DIM_GRAY: &str = "\x1b[90m";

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

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--tail" || arg == "-n" {
            i += 1;
            let n = args
                .get(i)
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or_else(|| {
                    Error::exit_with(
                        1,
                        format!("{BOLD_RED}dmesg:{RESET} usage: dmesg [--tail N | -n N] [--subsys NAME]"),
                    )
                })?;
            tail_limit = Some(n.min(KMSG_SLOTS));
        } else if let Some(val) = arg.strip_prefix("--tail=") {
            let n = val.parse::<usize>().map_err(|_| {
                Error::exit_with(
                    1,
                    format!("{BOLD_RED}dmesg:{RESET} usage: dmesg [--tail N | -n N] [--subsys NAME]"),
                )
            })?;
            tail_limit = Some(n.min(KMSG_SLOTS));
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
        }
        i += 1;
    }

    let snap = sys::kmsg()?;
    let filtered: Vec<_> = snap
        .entries
        .iter()
        .filter(|e| subsys_filter.is_none_or(|f| e.subsys == f))
        .collect();

    if snap.dropped > 0 {
        println!(
            "{YELLOW}[kmsg: {} message(s) dropped by ring overwrite]{RESET}",
            snap.dropped
        );
    }

    let start = tail_limit.map_or(0, |n| filtered.len().saturating_sub(n));
    let visible = &filtered[start..];

    if visible.is_empty() && snap.dropped == 0 {
        if subsys_filter.is_some() {
            println!("{DIM_GRAY}(no matching kernel log entries){RESET}");
        } else {
            println!("{DIM_GRAY}(kernel log ring is empty){RESET}");
        }
        return Ok(());
    }

    for entry in visible {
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

    Ok(())
}
