//! Cairn OS fatal kernel error screen: **CAIRN TOPPLED**.
//!
//! When an unrecoverable Ring-0 fault or kernel panic occurs, Cairn re-enables direct
//! serial output (even if `tty-svc` previously claimed console mirroring), guards against
//! recursive panics, and renders a structured diagnostic screen with cute toppled-cairn
//! ASCII art, Linux-style monotonic uptime, CPU/architecture identity, fault reason, and
//! architectural registers before halting cleanly.

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::{arch, kmsg, kprintln};

/// Re-entrancy guard so a double-fault while rendering the topple screen halts immediately.
static TOPPLED: AtomicBool = AtomicBool::new(false);

/// Cute ASCII art of a toppled stone cairn (`(x_x)` top pebble tumbling off the stack).
const TOPPLED_CAIRN_ART: &str = "\
             .-\"\"\"-.
            / x   x \\      *bonk*
            \\   ^   /   . '
         .---'-...-'---'
       .'    _______    '.
      /  .-'         '-.  \\     .-.
     /__/               \\__\\   ( o )  .
   ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~";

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

fn print_header() {
    let (secs, us) = uptime_secs_and_us();
    let cpu = arch::current_cpu().cpu_id;

    kprintln!("");
    kprintln!("\x1b[1;31m========================================================================\x1b[0m");
    kprintln!("\x1b[1;37;41m  !! CAIRN TOPPLED !!  \x1b[0m  \x1b[1;33mThe stones have slipped — kernel halted safely\x1b[0m");
    kprintln!("\x1b[1;31m========================================================================\x1b[0m");
    kprintln!("\x1b[36m{}\x1b[0m", TOPPLED_CAIRN_ART);
    kprintln!("");
    kprintln!(
        "  \x1b[1mUptime :\x1b[0m [{:5}.{:06}] s   \x1b[1mArch :\x1b[0m {}   \x1b[1mCPU :\x1b[0m #{}",
        secs,
        us,
        arch::ARCH_NAME,
        cpu
    );
}

fn print_footer() {
    kprintln!("\x1b[1;31m------------------------------------------------------------------------\x1b[0m");
    kprintln!(
        "  \x1b[2mCairn microkernel v{} halted cleanly to prevent state corruption.\x1b[0m",
        env!("CARGO_PKG_VERSION")
    );
    kprintln!("\x1b[1;31m========================================================================\x1b[0m");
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
            "  \x1b[1mWhere  :\x1b[0m {}:{}:{}",
            loc.file(),
            loc.line(),
            loc.column()
        );
    }
    kprintln!("  \x1b[1mDetail :\x1b[0m {}", info.message());
    print_footer();

    arch::shutdown_with_code(1);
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
    print_footer();

    arch::shutdown_with_code(1);
}
