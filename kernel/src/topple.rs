//! Cairn OS fatal kernel error screen: **CAIRN TOPPLED**.
//!
//! When an unrecoverable Ring-0 fault or kernel panic occurs, Cairn re-enables direct
//! serial output (even if `tty-svc` previously claimed console mirroring), guards against
//! recursive panics, unwinds the Ring-0 frame-pointer stack backtrace, and renders a
//! structured ANSI-colored diagnostic screen with toppled-cairn art, Linux-style monotonic
//! uptime, CPU/architecture identity, fault reason, registers, and stack frames before
//! halting cleanly.

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::{arch, kmsg, kprintln};

/// Re-entrancy guard so a double-fault while rendering the topple screen halts immediately.
static TOPPLED: AtomicBool = AtomicBool::new(false);

/// Recorded virtual base of the running kernel image (for KASLR-adjusted stack traces).
static KERNEL_VIRT_BASE: AtomicU64 = AtomicU64::new(0);

/// When `true` (set by GUI `topple` after `fb-svc` paints the graphical Topple screen),
/// halt in-place with `WFI`/`HLT` so the QEMU display stays up instead of powering off.
static TOPPLE_KEEP_DISPLAY: AtomicBool = AtomicBool::new(false);

/// Maximum Ring-0 stack frames captured during a kernel panic or fatal trap.
const MAX_KERNEL_BT_FRAMES: usize = 12;

/// Lowest valid higher-half canonical kernel virtual address across aarch64/x86_64/riscv64.
const MIN_KERNEL_VA: u64 = 0xffff_8000_0000_0000;

/// Maximum stack frame stride (128 KiB) tolerated when walking frame pointers.
const MAX_FRAME_STEP: u64 = 128 * 1024;

/// Records the KASLR-relocated kernel virtual base during early boot.
pub fn set_kernel_virt_base(vbase: u64) {
    KERNEL_VIRT_BASE.store(vbase, Ordering::Release);
}

/// Requests that `CAIRN TOPPLED` park the CPU cleanly (preserving the graphical framebuffer
/// panic screen on screen) rather than invoking immediate QEMU/ACPI poweroff.
pub fn set_keep_display(keep: bool) {
    TOPPLE_KEEP_DISPLAY.store(keep, Ordering::Release);
}

/// Architectural register summary for Ring-0 fatal traps.
#[derive(Clone, Copy, Debug)]
pub struct FatalTrapInfo {
    pub kind: &'static str,
    pub code_label: &'static str,
    pub code_val: u64,
    pub pc_label: &'static str,
    pub pc: u64,
    pub fault_addr_label: &'static str,
    pub fault_addr: u64,
    pub sp: u64,
    pub flags_label: &'static str,
    pub flags: u64,
}

#[inline]
fn uptime_secs_and_us() -> (u64, u64) {
    let ns = arch::monotonic_ns();
    (ns / 1_000_000_000, (ns % 1_000_000_000) / 1_000)
}

#[inline(never)]
fn current_frame_pointer() -> u64 {
    let fp: u64;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!("mov {}, x29", out(reg) fp, options(nomem, nostack, preserves_flags));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("mov {}, rbp", out(reg) fp, options(nomem, nostack, preserves_flags));
    }
    #[cfg(target_arch = "riscv64")]
    unsafe {
        core::arch::asm!("mv {}, s0", out(reg) fp, options(nomem, nostack, preserves_flags));
    }
    fp
}

/// Safely walks Ring-0 frame pointers to capture up to [`MAX_KERNEL_BT_FRAMES`] return PCs.
///
/// Validates alignment, higher-half canonical range, monotonic stack growth, and bounded
/// frame stride before every memory load so unwinding can never trigger a double fault.
#[inline(never)]
fn capture_kernel_backtrace(start_fp: Option<u64>) -> ([u64; MAX_KERNEL_BT_FRAMES], usize) {
    let mut frames = [0u64; MAX_KERNEL_BT_FRAMES];
    let mut count = 0usize;
    let mut cur_fp = start_fp.unwrap_or_else(current_frame_pointer);

    while count < MAX_KERNEL_BT_FRAMES {
        if cur_fp < MIN_KERNEL_VA || (cur_fp & 7) != 0 {
            break;
        }
        #[cfg(target_arch = "riscv64")]
        let (prev_fp_va, ret_va) = match (cur_fp.checked_sub(16), cur_fp.checked_sub(8)) {
            (Some(p), Some(r)) if p >= MIN_KERNEL_VA && r >= MIN_KERNEL_VA => (p, r),
            _ => break,
        };
        #[cfg(not(target_arch = "riscv64"))]
        let (prev_fp_va, ret_va) = match cur_fp.checked_add(8) {
            Some(r) if r >= MIN_KERNEL_VA => (cur_fp, r),
            _ => break,
        };

        let (prev_fp, ret_pc) = unsafe {
            (
                core::ptr::read_volatile(prev_fp_va as *const u64),
                core::ptr::read_volatile(ret_va as *const u64),
            )
        };
        if ret_pc < MIN_KERNEL_VA {
            break;
        }
        frames[count] = ret_pc;
        count += 1;

        if prev_fp <= cur_fp || prev_fp.saturating_sub(cur_fp) > MAX_FRAME_STEP {
            break;
        }
        cur_fp = prev_fp;
    }

    (frames, count)
}

fn print_backtrace(extra_pc: Option<u64>) {
    let (frames, count) = capture_kernel_backtrace(None);
    let kbase = KERNEL_VIRT_BASE.load(Ordering::Acquire);
    kprintln!("  \x1b[1;36mStack  :\x1b[0m \x1b[2m(Ring-0 kernel frame-pointer backtrace, kbase={:#018x})\x1b[0m", kbase);

    let mut idx = 0usize;
    if let Some(pc) = extra_pc && pc >= MIN_KERNEL_VA {
        let off = pc.saturating_sub(kbase);
        kprintln!(
            "           \x1b[1;33m#{:02}\x1b[0m  \x1b[37m{:#018x}\x1b[0m  \x1b[36m(kbase+{:#x})\x1b[0m  \x1b[2m[fault pc]\x1b[0m",
            idx,
            pc,
            off
        );
        idx += 1;
    }
    if count == 0 && idx == 0 {
        kprintln!("           \x1b[2m(no frame-pointer frames available)\x1b[0m");
        return;
    }
    for &pc in &frames[..count] {
        if kbase != 0 && pc >= kbase {
            let off = pc.saturating_sub(kbase);
            kprintln!(
                "           \x1b[1;33m#{:02}\x1b[0m  \x1b[37m{:#018x}\x1b[0m  \x1b[36m(kbase+{:#x})\x1b[0m",
                idx,
                pc,
                off
            );
        } else {
            kprintln!("           \x1b[1;33m#{:02}\x1b[0m  \x1b[37m{:#018x}\x1b[0m", idx, pc);
        }
        idx += 1;
    }
}

fn print_ansi_cairn_art() {
    kprintln!("                                      \x1b[1;31m*\x1b[0m \x1b[1;33m.\x1b[0m");
    kprintln!("                 \x1b[1;33m.-\"\"\"-.\x1b[0m           \x1b[1;31m*bonk!*\x1b[0m");
    kprintln!("                \x1b[1;33m/ \x1b[1;31mx   x\x1b[1;33m \\\x1b[0m        \x1b[1;36m. '\x1b[0m  \x1b[33m\\\x1b[0m");
    kprintln!("                \x1b[1;33m\\   \x1b[1;37m^\x1b[1;33m   /\x1b[0m     \x1b[1;36m. '\x1b[0m");
    kprintln!("           \x1b[37m.-----\x1b[1;33m'-...-'\x1b[37m----.\x1b[0m        \x1b[36m/\\\x1b[0m");
    kprintln!("         \x1b[37m.'   \x1b[1;36m[CAIRN-OS]\x1b[37m    '.\x1b[0m     \x1b[36m/  \\\x1b[0m");
    kprintln!("       \x1b[90m.'\x1b[37m   .-------------.   \x1b[90m'.\x1b[0m     \x1b[1;33m.---.\x1b[0m");
    kprintln!("      \x1b[90m/   .'  \x1b[36m~ ~ ~ ~ ~ ~\x1b[90m  '.   \\\x1b[0m   \x1b[33m( \x1b[1;37mo\x1b[33m )\x1b[0m  \x1b[90m.  .\x1b[0m");
    kprintln!("     \x1b[90m/__/_____________________\\__\\\x1b[0m   \x1b[33m'---'\x1b[0m   \x1b[37m(o)\x1b[0m");
    kprintln!("   \x1b[1;34m~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\x1b[0m");
}

fn print_header() {
    let (secs, us) = uptime_secs_and_us();
    let cpu = arch::current_cpu().cpu_id;

    kprintln!("");
    kprintln!("\x1b[1;31m========================================================================\x1b[0m");
    kprintln!("\x1b[1;37;41m  !! CAIRN TOPPLED !!  \x1b[0m  \x1b[1;33mThe stones have slipped — kernel halted safely\x1b[0m");
    kprintln!("\x1b[1;31m========================================================================\x1b[0m");
    print_ansi_cairn_art();
    kprintln!("");
    kprintln!(
        "  \x1b[1mUptime :\x1b[0m \x1b[32m[{:5}.{:06}] s\x1b[0m   \x1b[1mArch :\x1b[0m \x1b[36m{}\x1b[0m   \x1b[1mCPU :\x1b[0m \x1b[33m#{}\x1b[0m",
        secs,
        us,
        arch::ARCH_NAME,
        cpu
    );
}

fn print_footer() {
    let keep = TOPPLE_KEEP_DISPLAY.load(Ordering::Acquire);
    kprintln!("\x1b[1;31m------------------------------------------------------------------------\x1b[0m");
    if keep {
        kprintln!(
            "  \x1b[1;33mCairn microkernel v{} halted safely (display frozen on CAIRN TOPPLED).\x1b[0m",
            env!("CARGO_PKG_VERSION")
        );
        kprintln!("  \x1b[2mPress Ctrl+A X in serial console or close the QEMU window to exit.\x1b[0m");
    } else {
        kprintln!(
            "  \x1b[2mCairn microkernel v{} halted cleanly to prevent state corruption.\x1b[0m",
            env!("CARGO_PKG_VERSION")
        );
    }
    kprintln!("\x1b[1;31m========================================================================\x1b[0m");
}

fn halt_after_topple() -> ! {
    if TOPPLE_KEEP_DISPLAY.load(Ordering::Acquire) {
        crate::domain::broadcast_shutdown_halt();
        arch::disable_interrupts();
        loop {
            arch::wait_for_interrupt();
        }
    }
    arch::shutdown_with_code(1);
}

/// Renders the **CAIRN TOPPLED** screen for a Rust `#[panic_handler]` invocation and halts.
pub fn on_panic(info: &PanicInfo) -> ! {
    arch::disable_interrupts();
    kmsg::set_early_serial_enabled(true);

    if TOPPLED.swap(true, Ordering::AcqRel) {
        kprintln!("\n[CAIRN TOPPLED] recursive panic: {}", info);
        arch::shutdown_with_code(1);
    }

    print_header();
    kprintln!("  \x1b[1mCause  :\x1b[0m \x1b[1;31mKernel Panic\x1b[0m");
    if let Some(loc) = info.location() {
        kprintln!(
            "  \x1b[1mWhere  :\x1b[0m \x1b[33m{}:{}:{}\x1b[0m",
            loc.file(),
            loc.line(),
            loc.column()
        );
    }
    kprintln!("  \x1b[1mDetail :\x1b[0m {}", info.message());
    print_backtrace(None);
    print_footer();

    halt_after_topple();
}

/// Renders the **CAIRN TOPPLED** screen for an unrecoverable Ring-0 CPU exception and halts.
pub fn on_fatal_trap(trap: FatalTrapInfo) -> ! {
    arch::disable_interrupts();
    kmsg::set_early_serial_enabled(true);

    if TOPPLED.swap(true, Ordering::AcqRel) {
        kprintln!(
            "\n[CAIRN TOPPLED] recursive fatal trap: {} {}={:#x} {}={:#x}",
            trap.kind,
            trap.pc_label,
            trap.pc,
            trap.fault_addr_label,
            trap.fault_addr
        );
        arch::shutdown_with_code(1);
    }

    print_header();
    kprintln!("  \x1b[1mCause  :\x1b[0m \x1b[1;31m{}\x1b[0m", trap.kind);
    kprintln!(
        "  \x1b[1mRegs   :\x1b[0m {}={:#018x}  {}={:#018x}",
        trap.pc_label,
        trap.pc,
        trap.fault_addr_label,
        trap.fault_addr
    );
    kprintln!(
        "           {}={:#018x}  SP={:#018x}  {}={:#018x}",
        trap.code_label,
        trap.code_val,
        trap.sp,
        trap.flags_label,
        trap.flags
    );
    print_backtrace(Some(trap.pc));
    print_footer();

    halt_after_topple();
}
