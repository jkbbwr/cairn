#![no_std]
#![no_main]

//! Cairn OS canonical hexadecimal & ASCII inspector (`hexdump.elf`).
//!
//! Displays input from `/ext4/...`, `/tmp/...`, `/boot/...`, `store:<name>`, or stdin
//! in canonical 16-byte `hexdump -C` format with `*` deduplication for repeated lines.

use core::fmt::Write as _;

use cairn::prelude::*;
use cairn::std::fs::SeekFrom;
use cairn::std::{env, fs, io, store, time};

const RESET: &str = "\x1b[0m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const BOLD_WHITE: &str = "\x1b[1;37m";
const BOLD_RED: &str = "\x1b[1;31m";

const CHUNK_SIZE: usize = 4096;

fn print_help() {
    println!("{BOLD_CYAN}hexdump{RESET} — Cairn OS canonical hex + ASCII inspector");
    println!();
    println!("{BOLD_WHITE}USAGE:{RESET}");
    println!("  hexdump [OPTIONS] [<path_or_store_obj>]");
    println!();
    println!("{BOLD_WHITE}OPTIONS:{RESET}");
    println!("  -C, --canonical          Canonical hex+ASCII display (default)");
    println!("  -n, --length <LEN>       Interpret only LEN bytes (decimal, 0xHEX, or K/M suffix)");
    println!("  -s, --skip <OFFSET>      Skip OFFSET bytes from start of input");
    println!("  -v, --no-squeezing       Display all lines without '*' deduplication");
    println!("  -h, --help               Show this help message");
    println!();
    println!("{BOLD_WHITE}SOURCES:{RESET}");
    println!("  /ext4/..., /tmp/..., /boot/...   Filesystem path");
    println!("  store:<name>                     Cairn object store entry");
    println!("  (omitted or '-')                 Read from standard input");
}

fn parse_byte_count(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    if let Some(oct) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        return u64::from_str_radix(oct, 8).ok();
    }
    let (num_part, mult) = if let Some(n) = s.strip_suffix('K').or_else(|| s.strip_suffix('k')) {
        (n, 1024u64)
    } else if let Some(n) = s.strip_suffix('M').or_else(|| s.strip_suffix('m')) {
        (n, 1024u64 * 1024)
    } else if let Some(n) = s.strip_suffix('b') {
        (n, 512u64)
    } else {
        (s, 1u64)
    };
    let val = num_part.parse::<u64>().ok()?;
    val.checked_mul(mult)
}

struct HexDumper {
    offset: u64,
    line_buf: [u8; 16],
    line_len: usize,
    prev_line: Option<[u8; 16]>,
    squeezed: bool,
    no_squeeze: bool,
    total_bytes: u64,
    out_line: String,
}

impl HexDumper {
    fn new(start_offset: u64, no_squeeze: bool) -> Self {
        Self {
            offset: start_offset,
            line_buf: [0u8; 16],
            line_len: 0,
            prev_line: None,
            squeezed: false,
            no_squeeze,
            total_bytes: 0,
            out_line: String::with_capacity(80),
        }
    }

    fn feed(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let need = 16 - self.line_len;
            let take = need.min(data.len());
            self.line_buf[self.line_len..self.line_len + take].copy_from_slice(&data[..take]);
            self.line_len += take;
            self.total_bytes = self.total_bytes.saturating_add(take as u64);
            data = &data[take..];

            if self.line_len == 16 {
                let row = self.line_buf;
                if !self.no_squeeze && self.prev_line == Some(row) {
                    if !self.squeezed {
                        println!("*");
                        self.squeezed = true;
                    }
                } else {
                    self.squeezed = false;
                    self.prev_line = Some(row);
                    self.emit_row(self.offset, &row);
                }
                self.offset = self.offset.saturating_add(16);
                self.line_len = 0;
            }
        }
    }

    fn emit_row(&mut self, offset: u64, bytes: &[u8]) {
        self.out_line.clear();
        let _ = write!(self.out_line, "{offset:08x}  ");
        for i in 0..16 {
            if i == 8 {
                self.out_line.push(' ');
            }
            if i < bytes.len() {
                let _ = write!(self.out_line, "{:02x} ", bytes[i]);
            } else {
                self.out_line.push_str("   ");
            }
        }
        self.out_line.push_str(" |");
        for &b in bytes {
            if (0x20..=0x7E).contains(&b) {
                self.out_line.push(b as char);
            } else {
                self.out_line.push('.');
            }
        }
        self.out_line.push('|');
        println!("{}", self.out_line);
    }

    fn finish(&mut self) {
        if self.line_len > 0 {
            let len = self.line_len;
            let mut tail = [0u8; 16];
            tail[..len].copy_from_slice(&self.line_buf[..len]);
            self.emit_row(self.offset, &tail[..len]);
            self.offset = self.offset.saturating_add(len as u64);
            self.line_len = 0;
        }
        if self.total_bytes > 0 {
            println!("{:08x}", self.offset);
        }
        io::flush();
    }
}

fn dump_slice(data: &[u8], skip: u64, limit: Option<u64>, no_squeeze: bool) {
    let start = usize::try_from(skip).unwrap_or(usize::MAX).min(data.len());
    let rest = &data[start..];
    let slice = match limit {
        Some(n) => {
            let take = usize::try_from(n).unwrap_or(usize::MAX).min(rest.len());
            &rest[..take]
        }
        None => rest,
    };
    let mut dumper = HexDumper::new(skip, no_squeeze);
    dumper.feed(slice);
    dumper.finish();
}

fn dump_file(path: &str, skip: u64, limit: Option<u64>, no_squeeze: bool) -> Result<()> {
    let mut file = fs::File::open(path).map_err(|e| {
        Error::exit_with(1, format!("{BOLD_RED}hexdump:{RESET} cannot open '{path}': {e}"))
    })?;
    let meta = file.metadata().ok();
    if let Some(m) = meta
        && skip >= m.size
    {
        return Ok(());
    }
    if skip > 0 {
        let _ = file.seek(SeekFrom::Start(skip))?;
    }

    let mut dumper = HexDumper::new(skip, no_squeeze);
    let mut remaining = limit;
    let mut buf = vec![0u8; CHUNK_SIZE];

    loop {
        if let Some(rem) = remaining
            && rem == 0
        {
            break;
        }
        let max_req = match remaining {
            Some(rem) => usize::try_from(rem).unwrap_or(CHUNK_SIZE).min(CHUNK_SIZE),
            None => CHUNK_SIZE,
        };
        let n = file.read(&mut buf[..max_req]).map_err(|e| {
            Error::exit_with(1, format!("{BOLD_RED}hexdump:{RESET} read error on '{path}': {e}"))
        })?;
        if n == 0 {
            break;
        }
        dumper.feed(&buf[..n]);
        if let Some(rem) = remaining.as_mut() {
            *rem = rem.saturating_sub(n as u64);
        }
    }

    dumper.finish();
    Ok(())
}

fn dump_stdin(skip: u64, limit: Option<u64>, no_squeeze: bool) -> Result<()> {
    let interactive = env::is_interactive();
    let mut dumper = HexDumper::new(skip, no_squeeze);
    let mut to_skip = skip;
    let mut remaining = limit;
    let mut buf = [0u8; 512];
    let mut got_any = false;
    let mut idle_polls = 0usize;

    loop {
        if let Some(rem) = remaining
            && rem == 0
        {
            break;
        }
        match io::read_stdin(&mut buf) {
            Ok(0) => {
                idle_polls += 1;
                if !interactive {
                    // For piped/non-interactive input, stop shortly after stream goes idle.
                    if (got_any && idle_polls >= 4) || (!got_any && idle_polls >= 40) {
                        break;
                    }
                }
                time::sleep_ms(5);
            }
            Ok(n) => {
                got_any = true;
                idle_polls = 0;
                let mut end = n;
                let mut eof = false;
                if interactive {
                    for (idx, &b) in buf[..n].iter().enumerate() {
                        if b == 0x03 || b == 0x04 {
                            end = idx;
                            eof = true;
                            break;
                        }
                    }
                }
                let mut slice = &buf[..end];
                if to_skip > 0 {
                    let drop_n = usize::try_from(to_skip).unwrap_or(usize::MAX).min(slice.len());
                    slice = &slice[drop_n..];
                    to_skip -= drop_n as u64;
                }
                if !slice.is_empty() {
                    if let Some(rem) = remaining.as_mut() {
                        let take = usize::try_from(*rem).unwrap_or(usize::MAX).min(slice.len());
                        dumper.feed(&slice[..take]);
                        *rem -= take as u64;
                    } else {
                        dumper.feed(slice);
                    }
                }
                if eof {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    dumper.finish();
    Ok(())
}

#[cairn::main]
fn main() -> Result<()> {
    let args = env::args();
    let mut limit: Option<u64> = None;
    let mut skip: u64 = 0;
    let mut no_squeeze = false;
    let mut target: Option<String> = None;
    let mut end_of_opts = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if !end_of_opts {
            if arg == "--" {
                end_of_opts = true;
                i += 1;
                continue;
            }
            if arg == "-h" || arg == "--help" {
                print_help();
                return Ok(());
            }
            if arg == "-C" || arg == "--canonical" {
                i += 1;
                continue;
            }
            if arg == "-v" || arg == "--no-squeezing" {
                no_squeeze = true;
                i += 1;
                continue;
            }
            if arg == "-n" || arg == "--length" {
                i += 1;
                let val = args.get(i).map(String::as_str).ok_or_else(|| {
                    Error::exit_with(1, format!("{BOLD_RED}hexdump:{RESET} -n requires a length"))
                })?;
                limit = Some(parse_byte_count(val).ok_or_else(|| {
                    Error::exit_with(1, format!("{BOLD_RED}hexdump:{RESET} invalid length '{val}'"))
                })?);
                i += 1;
                continue;
            }
            if let Some(val) = arg.strip_prefix("--length=").or_else(|| arg.strip_prefix("-n"))
                && !val.is_empty()
            {
                limit = Some(parse_byte_count(val).ok_or_else(|| {
                    Error::exit_with(1, format!("{BOLD_RED}hexdump:{RESET} invalid length '{val}'"))
                })?);
                i += 1;
                continue;
            }
            if arg == "-s" || arg == "--skip" {
                i += 1;
                let val = args.get(i).map(String::as_str).ok_or_else(|| {
                    Error::exit_with(1, format!("{BOLD_RED}hexdump:{RESET} -s requires an offset"))
                })?;
                skip = parse_byte_count(val).ok_or_else(|| {
                    Error::exit_with(1, format!("{BOLD_RED}hexdump:{RESET} invalid offset '{val}'"))
                })?;
                i += 1;
                continue;
            }
            if let Some(val) = arg.strip_prefix("--skip=").or_else(|| arg.strip_prefix("-s"))
                && !val.is_empty()
            {
                skip = parse_byte_count(val).ok_or_else(|| {
                    Error::exit_with(1, format!("{BOLD_RED}hexdump:{RESET} invalid offset '{val}'"))
                })?;
                i += 1;
                continue;
            }
            if arg.starts_with('-') && arg != "-" {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}hexdump:{RESET} unknown option '{arg}' (run 'hexdump --help')"),
                ));
            }
        }

        if target.is_some() {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}hexdump:{RESET} unexpected extra argument '{arg}'"),
            ));
        }
        target = Some(String::from(arg));
        i += 1;
    }

    match target.as_deref() {
        None | Some("-") => dump_stdin(skip, limit, no_squeeze),
        Some(spec) if spec.starts_with("store:") => {
            let name = &spec["store:".len()..];
            if name.is_empty() {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}hexdump:{RESET} empty store object name"),
                ));
            }
            let data = store::get(name).map_err(|e| {
                Error::exit_with(
                    1,
                    format!("{BOLD_RED}hexdump:{RESET} cannot read store:{name}: {e}"),
                )
            })?;
            dump_slice(&data, skip, limit, no_squeeze);
            Ok(())
        }
        Some(path) => dump_file(path, skip, limit, no_squeeze),
    }
}
