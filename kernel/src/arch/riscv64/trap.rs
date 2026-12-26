//! RISC-V 64-bit S-mode trap vector (`stvec`) and SBI supervisor timer interrupt handler.
//!
//! # `sscratch` Invariant
//! - While executing in **S-mode** (kernel), `sscratch == 0`.
//! - While executing in **U-mode** (userspace), `sscratch` holds the non-zero pointer to
//!   the 144-byte kernel frame established by `cairn_run_u_once` in [`super::user`].
//!
//! Upon any trap into `cairn_trap_vector`, `csrrw sp, sscratch, sp` atomically swaps `sp`
//! and `sscratch`:
//! - Non-zero `sp` => trap originated in U-mode; branch immediately to `cairn_u_trap_exit`.
//! - Zero `sp` => trap originated in S-mode; swap back to restore kernel `sp` and `sscratch = 0`,
//!   then save a 288-byte `TrapFrame` and dispatch to `cairn_s_trap_handler`.

use core::arch::{asm, global_asm};
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicU64, Ordering};

/// `scause` interrupt flag bit (bit 63 on RV64).
pub const SCAUSE_INTERRUPT_BIT: u64 = 1u64 << 63;
/// `scause` value for Supervisor Software Interrupt (`interrupt=1, code=1`).
pub const SCAUSE_SUPERVISOR_SOFTWARE: u64 = SCAUSE_INTERRUPT_BIT | 1;
/// `scause` value for Supervisor Timer Interrupt (`interrupt=1, code=5`).
pub const SCAUSE_SUPERVISOR_TIMER: u64 = SCAUSE_INTERRUPT_BIT | 5;

/// `sie.STIE` (Supervisor Timer Interrupt Enable, bit 5).
const SIE_STIE: u64 = 1u64 << 5;

static TICK_INTERVAL: AtomicU64 = AtomicU64::new(0);

/// Full S-mode trap frame saved on the kernel stack for S-mode interrupts and exceptions.
#[repr(C)]
pub struct TrapFrame {
    /// General-purpose registers `x1..x31` (`x[i]` corresponds to `x(i+1)`).
    pub x: [u64; 31],
    pub sepc: u64,
    pub sstatus: u64,
    pub scause: u64,
    pub stval: u64,
    pub _pad: u64,
}

const _: () = {
    assert!(offset_of!(TrapFrame, x) == 0);
    assert!(offset_of!(TrapFrame, sepc) == 248);
    assert!(offset_of!(TrapFrame, sstatus) == 256);
    assert!(offset_of!(TrapFrame, scause) == 264);
    assert!(offset_of!(TrapFrame, stval) == 272);
    assert!(size_of::<TrapFrame>() == 288);
};

global_asm!(
    ".section .text.trap, \"ax\"",
    ".balign 4",
    ".global cairn_trap_vector",
    "cairn_trap_vector:",
    // Atomically distinguish U-mode traps (sscratch != 0) from S-mode traps (sscratch == 0).
    "csrrw sp, sscratch, sp",
    "bnez sp, cairn_u_trap_exit",
    // S-mode trap: restore kernel sp and keep sscratch == 0.
    "csrrw sp, sscratch, sp",

    ".balign 4",
    "cairn_s_trap_entry:",
    "addi sp, sp, -288",
    "sd x1,    0(sp)",
    "sd x3,   16(sp)",
    "sd x4,   24(sp)",
    "sd x5,   32(sp)",
    "sd x6,   40(sp)",
    "sd x7,   48(sp)",
    "sd x8,   56(sp)",
    "sd x9,   64(sp)",
    "sd x10,  72(sp)",
    "sd x11,  80(sp)",
    "sd x12,  88(sp)",
    "sd x13,  96(sp)",
    "sd x14, 104(sp)",
    "sd x15, 112(sp)",
    "sd x16, 120(sp)",
    "sd x17, 128(sp)",
    "sd x18, 136(sp)",
    "sd x19, 144(sp)",
    "sd x20, 152(sp)",
    "sd x21, 160(sp)",
    "sd x22, 168(sp)",
    "sd x23, 176(sp)",
    "sd x24, 184(sp)",
    "sd x25, 192(sp)",
    "sd x26, 200(sp)",
    "sd x27, 208(sp)",
    "sd x28, 216(sp)",
    "sd x29, 224(sp)",
    "sd x30, 232(sp)",
    "sd x31, 240(sp)",
    // Save original pre-trap kernel sp into TrapFrame.x[1] (x2).
    "addi t0, sp, 288",
    "sd t0, 8(sp)",
    // Save trap CSRs.
    "csrr t0, sepc",
    "csrr t1, sstatus",
    "csrr t2, scause",
    "csrr t3, stval",
    "sd t0, 248(sp)",
    "sd t1, 256(sp)",
    "sd t2, 264(sp)",
    "sd t3, 272(sp)",

    "mv a0, sp",
    "call cairn_s_trap_handler",

    // Restore trap CSRs and S-mode GPRs, then return via sret.
    "ld t0, 248(sp)",
    "ld t1, 256(sp)",
    "csrw sepc, t0",
    "csrw sstatus, t1",

    "ld x1,    0(sp)",
    "ld x3,   16(sp)",
    "ld x4,   24(sp)",
    "ld x5,   32(sp)",
    "ld x6,   40(sp)",
    "ld x7,   48(sp)",
    "ld x8,   56(sp)",
    "ld x9,   64(sp)",
    "ld x10,  72(sp)",
    "ld x11,  80(sp)",
    "ld x12,  88(sp)",
    "ld x13,  96(sp)",
    "ld x14, 104(sp)",
    "ld x15, 112(sp)",
    "ld x16, 120(sp)",
    "ld x17, 128(sp)",
    "ld x18, 136(sp)",
    "ld x19, 144(sp)",
    "ld x20, 152(sp)",
    "ld x21, 160(sp)",
    "ld x22, 168(sp)",
    "ld x23, 176(sp)",
    "ld x24, 184(sp)",
    "ld x25, 192(sp)",
    "ld x26, 200(sp)",
    "ld x27, 208(sp)",
    "ld x28, 216(sp)",
    "ld x29, 224(sp)",
    "ld x30, 232(sp)",
    "ld x31, 240(sp)",
    "addi sp, sp, 288",
    "sret",
);

unsafe extern "C" {
    static cairn_trap_vector: u8;
}

/// Installs `cairn_trap_vector` into `stvec` (Direct mode) and clears `sscratch = 0`.
pub fn install() {
    let vec_addr = (&raw const cairn_trap_vector) as u64;
    debug_assert_eq!(vec_addr & 0x3, 0, "stvec vector must be 4-byte aligned");
    unsafe {
        asm!(
            "csrw sscratch, zero",
            "csrw stvec, {0}",
            in(reg) vec_addr,
            options(nomem, nostack),
        );
    }
}

/// Configures the periodic SBI supervisor timer tick and enables `sie.STIE`.
pub fn init_timer(period_ms: u64) {
    let ticks = (super::cpu::timer_freq_hz() * period_ms / 1000).max(1);
    TICK_INTERVAL.store(ticks, Ordering::Release);

    let next = super::cpu::rdtime().wrapping_add(ticks);
    super::sbi::set_timer(next);

    unsafe {
        asm!("csrs sie, {0}", in(reg) SIE_STIE, options(nomem, nostack));
    }
}

/// Acknowledges/re-arms the Supervisor Timer Interrupt and advances per-CPU tick & QSBR counters.
pub fn handle_timer_irq() {
    let cpu = super::cpu::current_cpu();
    cpu.irq_nesting.fetch_add(1, Ordering::Relaxed);

    let ticks = TICK_INTERVAL.load(Ordering::Relaxed);
    if ticks != 0 {
        let next = super::cpu::rdtime().wrapping_add(ticks);
        super::sbi::set_timer(next);
    }

    cpu.tick_count.fetch_add(1, Ordering::Relaxed);
    cpu.qsbr_epoch.fetch_add(1, Ordering::Release);

    cpu.irq_nesting.fetch_sub(1, Ordering::Relaxed);
}

#[unsafe(no_mangle)]
extern "C" fn cairn_s_trap_handler(tf: &mut TrapFrame) {
    if tf.scause == SCAUSE_SUPERVISOR_TIMER {
        handle_timer_irq();
        return;
    }

    if tf.scause == SCAUSE_SUPERVISOR_SOFTWARE {
        super::smp::handle_ipi();
        return;
    }

    if (tf.scause & SCAUSE_INTERRUPT_BIT) != 0 {
        // Ignore unexpected supervisor external IRQs gracefully.
        return;
    }

    crate::kprintln!(
        "\n[PANIC] S-mode sync exception: scause={:#x} sepc={:#018x} stval={:#018x} sstatus={:#018x}",
        tf.scause,
        tf.sepc,
        tf.stval,
        tf.sstatus,
    );
    crate::arch::shutdown();
}
