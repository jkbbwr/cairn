#![allow(dead_code)]

//! Lock-free overwriting kernel log ring (`kmsg` / `KernelLogPage`) and
//! read-only system-wide telemetry page (`SystemTelemetryPage`).
//!
//! Early boot log lines emitted before [`crate::mm::frame::init`] are captured in a static
//! BSS [`KernelLogPage`] (`BOOT_LOG_RING`). Once [`init`] runs after physical frame
//! initialization, two 4 KiB physical frames are allocated via HHDM, all early boot entries
//! are copied into the live [`KernelLogPage`] frame, and subsequent writes go directly into
//! the physical frame mapped read-only to `System`-tier userspace domains.

use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use cairn_abi::kmsg::{KMSG_SLOTS, KernelLogEntry, KernelLogPage, SystemTelemetryPage};

use crate::mm::frame::{PhysAddr, alloc_frame, phys_to_virt};

/// Early-boot fallback ring used before `kmsg::init()` allocates physical HHDM frames.
static BOOT_LOG_RING: KernelLogPage = KernelLogPage::new();

/// Physical address of the active 4 KiB [`KernelLogPage`] frame (`0` until [`init`]).
static LOG_PAGE_PA: AtomicU64 = AtomicU64::new(0);

/// Physical address of the active 4 KiB [`SystemTelemetryPage`] frame (`0` until [`init`]).
static SYS_TELEM_PA: AtomicU64 = AtomicU64::new(0);

/// Controls whether non-panic `kprint!` / `kprintln!` output is mirrored to early serial UART.
static EARLY_SERIAL_ENABLED: AtomicBool = AtomicBool::new(true);

/// Lightweight writer serialization lock (readers remain 100% lock-free).
static PUSH_LOCK: AtomicBool = AtomicBool::new(false);

/// Bounded spin limit so panic logging can never deadlock if another core halted inside a push.
const PUSH_LOCK_MAX_SPINS: usize = 100_000;

#[inline]
fn lock_writers() -> Option<u64> {
    for _ in 0..PUSH_LOCK_MAX_SPINS {
        let saved_irq = crate::arch::irq_save_disable();
        if PUSH_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return Some(saved_irq);
        }
        crate::arch::irq_restore(saved_irq);
        spin_loop();
    }
    None
}

#[inline]
fn unlock_writers(saved_irq: u64) {
    PUSH_LOCK.store(false, Ordering::Release);
    crate::arch::irq_restore(saved_irq);
}

#[inline]
fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Allocates the physical 4 KiB [`KernelLogPage`] and [`SystemTelemetryPage`] frames in HHDM
/// and migrates any early boot log entries captured in `BOOT_LOG_RING`.
///
/// Must be called once after [`crate::mm::frame::init`]. Idempotent if called more than once.
pub fn init() {
    if LOG_PAGE_PA.load(Ordering::Acquire) == 0
        && let Some(pa) = alloc_frame()
    {
        // `alloc_frame()` returns a zeroed 4 KiB frame; initialize non-zero header fields in place
        // to avoid placing a 4 KiB struct on the kernel stack.
        let page_ptr = phys_to_virt(pa) as *mut KernelLogPage;
        unsafe {
            (*page_ptr).capacity = KMSG_SLOTS as u32;
        }

        if let Some(saved_irq) = lock_writers() {
            let live_page = unsafe { &*page_ptr };
            let mut cursor = 0u64;
            while let Some((entry, _dropped)) = BOOT_LOG_RING.read_next(&mut cursor) {
                live_page.push(entry);
            }
            LOG_PAGE_PA.store(pa.as_u64(), Ordering::Release);
            unlock_writers(saved_irq);
        } else {
            LOG_PAGE_PA.store(pa.as_u64(), Ordering::Release);
        }
    }

    if SYS_TELEM_PA.load(Ordering::Acquire) == 0
        && let Some(pa) = alloc_frame()
    {
        let telem_ptr = phys_to_virt(pa) as *mut SystemTelemetryPage;
        unsafe {
            (*telem_ptr).online_cpus.store(1, Ordering::Relaxed);
        }
        SYS_TELEM_PA.store(pa.as_u64(), Ordering::Release);
    }
}

/// Returns the physical address of the active 4 KiB [`KernelLogPage`] for `OP_KMSG_MAP`.
#[inline]
pub fn log_page_pa() -> Option<PhysAddr> {
    let pa = LOG_PAGE_PA.load(Ordering::Acquire);
    (pa != 0).then_some(PhysAddr::new(pa))
}

/// Returns the physical address of the active 4 KiB [`SystemTelemetryPage`] for
/// `OP_SYS_TELEMETRY_MAP`.
#[inline]
pub fn sys_telemetry_pa() -> Option<PhysAddr> {
    let pa = SYS_TELEM_PA.load(Ordering::Acquire);
    (pa != 0).then_some(PhysAddr::new(pa))
}

/// Returns a lock-free reference to the active [`SystemTelemetryPage`] once initialized.
#[inline]
pub fn sys_telemetry() -> Option<&'static SystemTelemetryPage> {
    let pa = sys_telemetry_pa()?;
    Some(unsafe { &*(phys_to_virt(pa) as *const SystemTelemetryPage) })
}

/// Enables or disables mirroring non-panic kernel console output to early serial UART.
#[inline]
pub fn set_early_serial_enabled(enabled: bool) {
    EARLY_SERIAL_ENABLED.store(enabled, Ordering::Release);
}

/// Returns whether early serial mirroring is currently enabled.
#[inline]
pub fn early_serial_enabled() -> bool {
    EARLY_SERIAL_ENABLED.load(Ordering::Acquire)
}

/// Appends one formatted kernel log line into the active [`KernelLogPage`] (or the early-boot
/// fallback ring prior to [`init`]).
///
/// Stamps the monotonic nanosecond timestamp and current physical `cpu_id`, and truncates `line`
/// cleanly on a UTF-8 character boundary to at most 64 bytes.
pub fn push_line(level: u8, subsys: u8, line: &str) {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return;
    }

    let truncated = truncate_utf8(trimmed, 64);
    let mut entry = KernelLogEntry::empty();
    entry.timestamp_ns = crate::arch::monotonic_ns();
    entry.cpu_id = crate::arch::current_cpu().cpu_id;
    entry.level = level;
    entry.subsys = subsys;
    entry.len = truncated.len() as u8;
    entry.text[..truncated.len()].copy_from_slice(truncated.as_bytes());

    let Some(saved_irq) = lock_writers() else {
        // Avoid unsynchronized ring corruption if another core halted inside `push_line`.
        return;
    };
    let pa = LOG_PAGE_PA.load(Ordering::Acquire);
    if pa != 0 {
        let page = unsafe { &*(phys_to_virt(PhysAddr::new(pa)) as *const KernelLogPage) };
        page.push(entry);
    } else {
        BOOT_LOG_RING.push(entry);
    }
    unlock_writers(saved_irq);
}
