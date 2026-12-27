//! Minimal kernel serial console (`kprint!` / `kprintln!`) with automatic `kmsg` ring capture.

use core::cell::UnsafeCell;
use core::fmt::{self, Write};
use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, Ordering};

use cairn_abi::kmsg::{kmsg_level, kmsg_subsys};

const LINE_BUF_CAP: usize = 64;
const BUF_LOCK_MAX_SPINS: usize = 100_000;

struct LineBuffer {
    buf: [u8; LINE_BUF_CAP],
    len: usize,
}

impl LineBuffer {
    const fn new() -> Self {
        Self {
            buf: [0u8; LINE_BUF_CAP],
            len: 0,
        }
    }
}

struct SyncLineBuffer {
    locked: AtomicBool,
    inner: UnsafeCell<LineBuffer>,
}

unsafe impl Sync for SyncLineBuffer {}

impl SyncLineBuffer {
    const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            inner: UnsafeCell::new(LineBuffer::new()),
        }
    }

    #[inline]
    fn lock(&self) -> bool {
        for _ in 0..BUF_LOCK_MAX_SPINS {
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return true;
            }
            spin_loop();
        }
        false
    }

    #[inline]
    fn unlock(&self, acquired: bool) {
        if acquired {
            self.locked.store(false, Ordering::Release);
        }
    }
}

static LINE_BUF: SyncLineBuffer = SyncLineBuffer::new();

#[inline]
fn valid_utf8_prefix(bytes: &[u8]) -> &str {
    match core::str::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => core::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap_or(""),
    }
}

#[inline]
fn infer_level_and_subsys(line: &str) -> (u8, u8) {
    let mut s = line.trim_start();
    // Strip optional Linux-style `[  0.001234] ` boot timestamp prefix before classifying.
    if s.starts_with('[')
        && let Some(close) = s.find("] ")
        && close <= 16
        && s[1..close].bytes().all(|b| b.is_ascii_digit() || b == b'.' || b == b' ')
    {
        s = s[close + 2..].trim_start();
    }
    if s.starts_with("[KERNEL PANIC]")
        || s.starts_with("[CAIRN TOPPLED]")
        || s.starts_with("[FAULT]")
        || s.starts_with("[EXC ]")
        || s.starts_with("[EXC]")
    {
        (kmsg_level::FAULT, kmsg_subsys::FAULT)
    } else if s.starts_with("[boot]") || s.starts_with("[mm  ]") || s.starts_with("[rng ]") {
        (kmsg_level::INFO, kmsg_subsys::BOOT)
    } else if s.starts_with("[hw  ]") || s.starts_with("[hw]") {
        (kmsg_level::INFO, kmsg_subsys::HW)
    } else if s.starts_with("[smp ]") || s.starts_with("[smp]") {
        (kmsg_level::INFO, kmsg_subsys::SMP)
    } else if s.starts_with("[iommu]") || s.starts_with("[IOMMU]") {
        (kmsg_level::INFO, kmsg_subsys::IOMMU)
    } else if s.starts_with("[sched]") {
        (kmsg_level::INFO, kmsg_subsys::SCHED)
    } else if s.starts_with("[irq ]") || s.starts_with("[irq]") {
        (kmsg_level::INFO, kmsg_subsys::IRQ)
    } else if s.starts_with("[WARN]") || s.starts_with("[warn]") {
        (kmsg_level::WARN, kmsg_subsys::BOOT)
    } else if s.starts_with("[ERR ]") || s.starts_with("[ERROR]") {
        (kmsg_level::ERROR, kmsg_subsys::BOOT)
    } else {
        (kmsg_level::INFO, kmsg_subsys::BOOT)
    }
}

#[inline]
fn write_serial_bytes(bytes: &[u8]) {
    for &b in bytes {
        if b == b'\n' {
            crate::arch::console_write_byte(b'\r');
        }
        crate::arch::console_write_byte(b);
    }
}

fn push_byte_to_line_buf(b: u8) -> Option<([u8; LINE_BUF_CAP], usize)> {
    if b == b'\r' {
        return None;
    }

    let acquired = LINE_BUF.lock();
    if !acquired {
        return None;
    }

    let flushed = unsafe {
        let lb = &mut *LINE_BUF.inner.get();
        if b == b'\n' {
            let len = lb.len;
            let copy = lb.buf;
            lb.len = 0;
            if len > 0 { Some((copy, len)) } else { None }
        } else {
            if lb.len < LINE_BUF_CAP {
                lb.buf[lb.len] = b;
                lb.len += 1;
            }
            None
        }
    };

    LINE_BUF.unlock(acquired);
    flushed
}

struct ConsoleWriter;

impl Write for ConsoleWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut serial_on = crate::kmsg::early_serial_enabled();
        if !serial_on && s.contains("[KERNEL PANIC]") {
            crate::kmsg::set_early_serial_enabled(true);
            serial_on = true;
        }

        for b in s.bytes() {
            if serial_on {
                if b == b'\n' {
                    crate::arch::console_write_byte(b'\r');
                }
                crate::arch::console_write_byte(b);
            }

            if let Some((raw, len)) = push_byte_to_line_buf(b) {
                let line = valid_utf8_prefix(&raw[..len]);
                if !line.is_empty() {
                    let (level, subsys) = infer_level_and_subsys(line);
                    if !serial_on && level == kmsg_level::FAULT {
                        write_serial_bytes(line.as_bytes());
                        write_serial_bytes(b"\n");
                    }
                    crate::kmsg::push_line(level, subsys, line);
                }
            }
        }
        Ok(())
    }
}

pub fn _print(args: fmt::Arguments<'_>) {
    let _ = ConsoleWriter.write_fmt(args);
}

pub fn _print_timestamped(args: fmt::Arguments<'_>) {
    let ns = crate::arch::monotonic_ns();
    let secs = ns / 1_000_000_000;
    let us = (ns % 1_000_000_000) / 1_000;
    let _ = write!(ConsoleWriter, "[{:5}.{:06}] ", secs, us);
    let _ = ConsoleWriter.write_fmt(args);
    let _ = ConsoleWriter.write_str("\n");
}

#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => {{
        $crate::console::_print(format_args!($($arg)*));
    }};
}

#[macro_export]
macro_rules! kprintln {
    () => {{
        $crate::kprint!("\n");
    }};
    ($($arg:tt)*) => {{
        $crate::console::_print(format_args!($($arg)*));
        $crate::kprint!("\n");
    }};
}

/// Prints a kernel log line prefixed with Linux-style seconds-since-boot (`[   0.004218] ...`).
#[macro_export]
macro_rules! kbootln {
    ($($arg:tt)*) => {{
        $crate::console::_print_timestamped(format_args!($($arg)*));
    }};
}
