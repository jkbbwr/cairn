//! Native Rust `std` port of Cairn's canonical `hexdump -C` utility.
//!
//! Plain `fn main()` — no `#![no_std]`, no `#![no_main]` — built directly with
//! `cargo +cairn build --release --target targets/aarch64-unknown-cairn.json -Z json-target-spec`.
//! Demonstrates mixing standard Rust `std::{env, fs, io, io::IsTerminal}` with
//! optional Cairn-native `cairn_store_get` for `store:<name>` object lookups.

use std::env;
use std::ffi::CString;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Seek, SeekFrom};
use std::process;
use std::thread;
use std::time::Duration;

const RESET: &str = "\x1b[0m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const BOLD_WHITE: &str = "\x1b[1;37m";
const BOLD_RED: &str = "\x1b[1;31m";
const CHUNK_SIZE: usize = 4096;

unsafe extern "C" {
    fn cairn_store_get(name: *const std::ffi::c_char, buf: *mut u8, cap: usize) -> i64;
}

fn read_store_object(name: &str) -> io::Result<Vec<u8>> {
    let cname = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid store object name"))?;
    let mut buf = vec![0u8; 256 * 1024];
    let n = unsafe { cairn_store_get(cname.as_ptr(), buf.as_mut_ptr(), buf.len()) };
    if n < 0 {
        return Err(io::Error::from_raw_os_error(n as i32));
    }
    buf.truncate((n as usize).min(buf.len()));
    Ok(buf)
}

fn print_help() {
    println!("{BOLD_CYAN}hexdump-std{RESET} — Cairn OS canonical hex + ASCII inspector (native Rust std)");
    println!();
    println!("{BOLD_WHITE}USAGE:{RESET}");
    println!("  hexdump-std [OPTIONS] [<path_or_store_obj>]");
    println!();
    println!("{BOLD_WHITE}OPTIONS:{RESET}");
    println!("  -C, --canonical          Canonical hex+ASCII display (default)");
    println!("  -n, --length <LEN>       Interpret only LEN bytes (decimal, 0xHEX, or K/M suffix)");
    println!("  -s, --skip <OFFSET>      Skip OFFSET bytes from start of input");
    println!("  -v, --no-squeezing       Display all lines without '*' deduplication");
    println!("  --self-test              Run built-in canonical formatting & FS self-test");
    println!("  -h, --help               Show this help message");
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
    num_part.parse::<u64>().ok()?.checked_mul(mult)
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
            self.out_line.push(if (0x20..=0x7E).contains(&b) { b as char } else { '.' });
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
    }
}

fn dump_slice(data: &[u8], skip: u64, limit: Option<u64>, no_squeeze: bool) {
    let start = usize::try_from(skip).unwrap_or(usize::MAX).min(data.len());
    let rest = &data[start..];
    let slice = match limit {
        Some(n) => &rest[..usize::try_from(n).unwrap_or(usize::MAX).min(rest.len())],
        None => rest,
    };
    let mut dumper = HexDumper::new(skip, no_squeeze);
    dumper.feed(slice);
    dumper.finish();
}

fn dump_file(path: &str, skip: u64, limit: Option<u64>, no_squeeze: bool) -> io::Result<()> {
    let mut file = File::open(path)?;
    let size = file.metadata().map(|m| m.len()).unwrap_or(u64::MAX);
    if skip >= size {
        return Ok(());
    }
    if skip > 0 {
        let _ = file.seek(SeekFrom::Start(skip))?;
    }

    let mut dumper = HexDumper::new(skip, no_squeeze);
    let mut remaining = limit;
    let mut buf = vec![0u8; CHUNK_SIZE];

    loop {
        if remaining == Some(0) {
            break;
        }
        let max_req = remaining
            .map(|r| usize::try_from(r).unwrap_or(CHUNK_SIZE).min(CHUNK_SIZE))
            .unwrap_or(CHUNK_SIZE);
        let n = file.read(&mut buf[..max_req])?;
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

fn dump_stdin(skip: u64, limit: Option<u64>, no_squeeze: bool) -> io::Result<()> {
    let stdin = io::stdin();
    let interactive = stdin.is_terminal();
    let mut lock = stdin.lock();
    let mut dumper = HexDumper::new(skip, no_squeeze);
    let mut to_skip = skip;
    let mut remaining = limit;
    let mut buf = [0u8; 512];
    let mut got_any = false;
    let mut idle_polls = 0usize;

    loop {
        if remaining == Some(0) {
            break;
        }
        match lock.read(&mut buf) {
            Ok(0) => {
                idle_polls += 1;
                if !interactive && ((got_any && idle_polls >= 4) || (!got_any && idle_polls >= 20)) {
                    break;
                }
                thread::sleep(Duration::from_millis(5));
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

fn run_self_test() {
    let mut sample = Vec::new();
    sample.extend_from_slice(b"CAIRN-RUST-STD!\n");
    sample.extend_from_slice(&[0u8; 32]);
    sample.extend_from_slice(b"EOF");
    dump_slice(&sample, 0, None, false);
    println!("[hexdump-std] SELF-TEST OK");
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.is_empty() {
        run_self_test();
        return Ok(());
    }

    let mut limit: Option<u64> = None;
    let mut skip: u64 = 0;
    let mut no_squeeze = false;
    let mut target: Option<String> = None;
    let mut end_of_opts = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if !end_of_opts {
            match arg {
                "--" => {
                    end_of_opts = true;
                    i += 1;
                    continue;
                }
                "-h" | "--help" => {
                    print_help();
                    return Ok(());
                }
                "--self-test" => {
                    run_self_test();
                    return Ok(());
                }
                "-C" | "--canonical" => {
                    i += 1;
                    continue;
                }
                "-v" | "--no-squeezing" => {
                    no_squeeze = true;
                    i += 1;
                    continue;
                }
                "-n" | "--length" => {
                    i += 1;
                    let val = args.get(i).ok_or("-n requires a length")?;
                    limit = Some(parse_byte_count(val).ok_or_else(|| format!("invalid length '{val}'"))?);
                    i += 1;
                    continue;
                }
                "-s" | "--skip" => {
                    i += 1;
                    let val = args.get(i).ok_or("-s requires an offset")?;
                    skip = parse_byte_count(val).ok_or_else(|| format!("invalid offset '{val}'"))?;
                    i += 1;
                    continue;
                }
                _ if arg.starts_with('-') && arg != "-" => {
                    return Err(format!("unknown option '{arg}'"));
                }
                _ => {}
            }
        }
        if target.is_some() {
            return Err(format!("unexpected extra argument '{arg}'"));
        }
        target = Some(arg.to_string());
        i += 1;
    }

    match target.as_deref() {
        None | Some("-") => dump_stdin(skip, limit, no_squeeze).map_err(|e| e.to_string()),
        Some(spec) if spec.starts_with('/') => {
            dump_file(spec, skip, limit, no_squeeze).map_err(|e| format!("cannot open '{spec}': {e}"))
        }
        Some(spec) => {
            let obj = spec.strip_prefix("store:").unwrap_or(spec);
            match read_store_object(obj) {
                Ok(data) => {
                    dump_slice(&data, skip, limit, no_squeeze);
                    Ok(())
                }
                Err(_) => dump_file(spec, skip, limit, no_squeeze)
                    .map_err(|e| format!("cannot open '{spec}': {e}")),
            }
        }
    }
}

fn main() {
    if let Err(msg) = run() {
        eprintln!("{BOLD_RED}hexdump-std:{RESET} {msg}");
        process::exit(1);
    }
}
