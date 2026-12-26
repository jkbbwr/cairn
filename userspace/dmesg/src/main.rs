#![no_std]
#![no_main]

//! Cairn OS standalone kernel log reader (`dmesg.elf`, protocol `cairn.proc.v1`).
//!
//! Maps Ring-0's read-only [`KernelLogPage`] via `OP_KMSG_MAP`, optionally claims
//! a pre-staged capability grant via `OP_CAP_RECV`, filters entries by `--subsys`
//! and `--tail` / `-n`, and formats ANSI-colorized lines over [`ProcStdout`].

use core::fmt::{self, Write as _};
use core::panic::PanicInfo;

use cairn_abi::{KMSG_SLOTS, KernelLogEntry, KernelLogPage, kmsg_level, kmsg_subsys};
use cairn_rt::{CapId, Sqe, UserBootstrap, enter_flags, errno, opcode, ring_enter};
use cairn_svc::{ProcClient, ProcStdout};

const KMSG_VA: u64 = 0x0000_0000_0420_0000;
const CLAIMED_GRANT_SLOT: CapId = CapId(32);

const RESET: &str = "\x1b[0m";
const BOLD_RED: &str = "\x1b[1;31m";
const YELLOW: &str = "\x1b[33m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const BOLD_MAGENTA: &str = "\x1b[1;35m";
const DIM_GRAY: &str = "\x1b[90m";

/// Fixed-capacity line-buffered wrapper around [`ProcStdout`] so formatted lines
/// batch cleanly into single `WRITE_STDOUT` IPCs with zero heap allocation.
struct BufferedStdout<'a, 'b> {
    inner: ProcStdout<'a, 'b>,
    buf: [u8; 512],
    pos: usize,
}

impl<'a, 'b> BufferedStdout<'a, 'b> {
    fn new(inner: ProcStdout<'a, 'b>) -> Self {
        Self {
            inner,
            buf: [0u8; 512],
            pos: 0,
        }
    }

    fn flush(&mut self) -> fmt::Result {
        if self.pos == 0 {
            return Ok(());
        }
        let s = core::str::from_utf8(&self.buf[..self.pos]).map_err(|_| fmt::Error)?;
        self.inner.write_str(s)?;
        self.pos = 0;
        Ok(())
    }
}

impl fmt::Write for BufferedStdout<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if bytes.len() >= self.buf.len() {
            self.flush()?;
            return self.inner.write_str(s);
        }
        if self.pos + bytes.len() > self.buf.len() {
            self.flush()?;
        }
        self.buf[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
        Ok(())
    }
}

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    *seq
}

fn park_forever() -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

fn kmsg_subsys_name(subsys: u8) -> &'static str {
    match subsys {
        kmsg_subsys::BOOT => "BOOT",
        kmsg_subsys::HW => "HW",
        kmsg_subsys::SMP => "SMP",
        kmsg_subsys::IOMMU => "IOMMU",
        kmsg_subsys::SCHED => "SCHED",
        kmsg_subsys::FAULT => "FAULT",
        kmsg_subsys::IRQ => "IRQ",
        _ => "KERN",
    }
}

fn parse_subsys_filter(name: &str) -> Option<u8> {
    if name.eq_ignore_ascii_case("BOOT") {
        Some(kmsg_subsys::BOOT)
    } else if name.eq_ignore_ascii_case("HW") {
        Some(kmsg_subsys::HW)
    } else if name.eq_ignore_ascii_case("SMP") {
        Some(kmsg_subsys::SMP)
    } else if name.eq_ignore_ascii_case("IOMMU") {
        Some(kmsg_subsys::IOMMU)
    } else if name.eq_ignore_ascii_case("SCHED") {
        Some(kmsg_subsys::SCHED)
    } else if name.eq_ignore_ascii_case("FAULT") {
        Some(kmsg_subsys::FAULT)
    } else if name.eq_ignore_ascii_case("IRQ") {
        Some(kmsg_subsys::IRQ)
    } else {
        None
    }
}

fn parse_usize_decimal(s: &str) -> Option<usize> {
    if s.is_empty() {
        return None;
    }
    let mut val = 0usize;
    for &b in s.as_bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    Some(val)
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let Some(mut proc) = (unsafe { ProcClient::from_bootstrap(&boot) }) else {
        park_forever();
    };
    let mut next_ud: u64 = 1;

    // Optional OP_CAP_RECV handoff verification: if a grant was pre-staged in LaunchBlock,
    // claim grant 0 into CapId(32); exit with code 2 if claiming a present grant fails.
    if proc.grant_count() > 0 {
        let claim_res = match proc.grant(0) {
            Some(g) => proc.claim_grant(&mut sys, g, CLAIMED_GRANT_SLOT, bump_ud(&mut next_ud)),
            None => Err(errno::ERR_INVAL),
        };
        if let Err(e) = claim_res {
            let mut out = BufferedStdout::new(proc.stdout(&mut sys));
            let _ = write!(
                out,
                "{BOLD_RED}dmesg:{RESET} OP_CAP_RECV grant 0 failed ({e})\r\n"
            );
            let _ = out.flush();
            let _ = proc.exit(&mut sys, 2);
            park_forever();
        }
    }

    // Parse optional CLI flags from LaunchBlock: `--tail <N>`, `-n <N>`, `--subsys <NAME>`.
    let mut tail_limit: Option<usize> = None;
    let mut subsys_filter: Option<u8> = None;
    let mut arg_err: Option<&str> = None;

    let argc = proc.argc();
    let mut idx = 0usize;
    while idx < argc {
        let Some(arg) = proc.arg(idx) else {
            idx += 1;
            continue;
        };
        if arg == "--tail" || arg == "-n" {
            idx += 1;
            match proc.arg(idx).and_then(parse_usize_decimal) {
                Some(n) => tail_limit = Some(n.min(KMSG_SLOTS)),
                None => {
                    arg_err = Some("usage: dmesg [--tail N | -n N] [--subsys NAME]");
                    break;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--tail=") {
            match parse_usize_decimal(val) {
                Some(n) => tail_limit = Some(n.min(KMSG_SLOTS)),
                None => {
                    arg_err = Some("usage: dmesg [--tail N | -n N] [--subsys NAME]");
                    break;
                }
            }
        } else if arg == "--subsys" {
            idx += 1;
            match proc.arg(idx).and_then(parse_subsys_filter) {
                Some(tag) => subsys_filter = Some(tag),
                None => {
                    arg_err = Some("unknown subsystem (expected BOOT|HW|SMP|IOMMU|SCHED|FAULT|IRQ)");
                    break;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--subsys=") {
            match parse_subsys_filter(val) {
                Some(tag) => subsys_filter = Some(tag),
                None => {
                    arg_err = Some("unknown subsystem (expected BOOT|HW|SMP|IOMMU|SCHED|FAULT|IRQ)");
                    break;
                }
            }
        }
        idx += 1;
    }

    if let Some(msg) = arg_err {
        let mut out = BufferedStdout::new(proc.stdout(&mut sys));
        let _ = write!(out, "{BOLD_RED}dmesg:{RESET} {msg}\r\n");
        let _ = out.flush();
        let _ = proc.exit(&mut sys, 1);
        park_forever();
    }

    // Map Ring-0's RO KernelLogPage at KMSG_VA via OP_KMSG_MAP.
    let map_res = sys.submit_sync(Sqe {
        opcode: opcode::OP_KMSG_MAP,
        user_data: bump_ud(&mut next_ud),
        args: [KMSG_VA, 0, 0, 0],
        ..Sqe::default()
    });
    match map_res {
        Ok(cqe) if cqe.result >= 0 => {}
        Ok(cqe) => {
            let mut out = BufferedStdout::new(proc.stdout(&mut sys));
            let _ = write!(
                out,
                "{BOLD_RED}dmesg:{RESET} OP_KMSG_MAP failed ({})\r\n",
                cqe.result
            );
            let _ = out.flush();
            let _ = proc.exit(&mut sys, 1);
            park_forever();
        }
        Err(e) => {
            let mut out = BufferedStdout::new(proc.stdout(&mut sys));
            let _ = write!(out, "{BOLD_RED}dmesg:{RESET} OP_KMSG_MAP error ({e})\r\n");
            let _ = out.flush();
            let _ = proc.exit(&mut sys, 1);
            park_forever();
        }
    }

    let kmsg = unsafe { &*(KMSG_VA as *const KernelLogPage) };

    let mut entries = [KernelLogEntry::empty(); KMSG_SLOTS];
    let mut count = 0usize;
    let mut dropped_total = 0u64;
    let mut cursor = 0u64;

    while let Some((entry, dropped)) = kmsg.read_next(&mut cursor) {
        dropped_total = dropped_total.saturating_add(dropped);
        if let Some(filter) = subsys_filter {
            if entry.subsys != filter {
                continue;
            }
        }
        if count < KMSG_SLOTS {
            entries[count] = entry;
            count += 1;
        }
    }

    let start = match tail_limit {
        Some(n) => count.saturating_sub(n),
        None => 0,
    };

    {
        let mut out = BufferedStdout::new(proc.stdout(&mut sys));
        if dropped_total > 0 {
            let _ = write!(
                out,
                "{YELLOW}[kmsg: {dropped_total} message(s) dropped by ring overwrite]{RESET}\r\n"
            );
        }

        if start >= count && dropped_total == 0 {
            if subsys_filter.is_some() {
                let _ = write!(out, "{DIM_GRAY}(no matching kernel log entries){RESET}\r\n");
            } else {
                let _ = write!(out, "{DIM_GRAY}(kernel log ring is empty){RESET}\r\n");
            }
        } else {
            for entry in &entries[start..count] {
                let tenths_ms = entry.timestamp_ns / 100_000;
                let ms_whole = tenths_ms / 10;
                let ms_frac = tenths_ms % 10;
                let subsys = kmsg_subsys_name(entry.subsys);
                let (tag_color, text_color) = match entry.level {
                    kmsg_level::WARN => (YELLOW, YELLOW),
                    kmsg_level::ERROR => (BOLD_RED, BOLD_RED),
                    kmsg_level::FAULT => (BOLD_MAGENTA, BOLD_RED),
                    _ => (BOLD_CYAN, ""),
                };
                if text_color.is_empty() {
                    let _ = write!(
                        out,
                        "{DIM_GRAY}[{ms_whole:>4}.{ms_frac}ms]{RESET} {tag_color}[{subsys:<5}]{RESET} {}\r\n",
                        entry.as_str()
                    );
                } else {
                    let _ = write!(
                        out,
                        "{DIM_GRAY}[{ms_whole:>4}.{ms_frac}ms]{RESET} {tag_color}[{subsys:<5}]{RESET} {text_color}{}{RESET}\r\n",
                        entry.as_str()
                    );
                }
            }
        }
        let _ = out.flush();
    }

    let _ = proc.exit(&mut sys, 0);
    park_forever();
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    park_forever();
}
