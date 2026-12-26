//! RISC-V 64-bit U-mode transition and `ecall` (`ring_enter`) trap interface.
//!
//! Uses `sscratch` to point to a 144-byte kernel frame while executing in U-mode.
//! When any trap arrives from U-mode into [`super::trap`]'s `cairn_trap_vector`,
//! `csrrw sp, sscratch, sp` yields the non-zero kernel frame pointer and branches
//! to `cairn_u_trap_exit`, which saves all 31 user GPRs (`x1..x31`), `sepc`, and
//! `sstatus` into [`UserContext`], restores `sscratch = 0` and all kernel registers
//! (including `tp` and `sstatus`), and returns cleanly to [`run_user`].

#![allow(dead_code)]

use core::arch::{asm, global_asm};
use core::mem::{offset_of, size_of};

pub use crate::arch::UserExit;

/// `sstatus.SPIE` (bit 5): enables interrupts upon `sret` to U-mode (`SPP=0, SUM=0`).
const SSTATUS_SPIE: u64 = 1 << 5;
/// `sstatus.SIE` (bit 1): supervisor global interrupt enable bit.
const SSTATUS_SIE: u64 = 1 << 1;

// `UserContext.x` indices (`x[i]` corresponds to architectural register `x(i+1)`).
const REG_SP: usize = 1; // x2 (sp)
const REG_A0: usize = 9; // x10 (a0)
const REG_A1: usize = 10; // x11 (a1)
const REG_A2: usize = 11; // x12 (a2)

// RISC-V synchronous `scause` exception codes from U-mode.
const SCAUSE_ECALL_U: u64 = 8;
const SCAUSE_INST_PAGE_FAULT: u64 = 12;
const SCAUSE_LOAD_PAGE_FAULT: u64 = 13;
const SCAUSE_STORE_PAGE_FAULT: u64 = 15;

/// Full RV64 U-mode architectural register context saved/restored across `sret` and traps.
#[repr(C)]
#[derive(Clone, Debug)]
pub struct UserContext {
    /// General-purpose registers `x1..x31` (`x[0] = x1/ra`, `x[1] = x2/sp`, ..., `x[30] = x31/t6`).
    pub x: [u64; 31],
    pub sepc: u64,
    pub sstatus: u64,
}

const _: () = {
    assert!(offset_of!(UserContext, x) == 0);
    assert!(offset_of!(UserContext, sepc) == 248);
    assert!(offset_of!(UserContext, sstatus) == 256);
    assert!(size_of::<UserContext>() == 264);
};

impl UserContext {
    /// Creates an initial U-mode context with `a0 (x10) = arg0`, `sp (x2) = stack_top_va`,
    /// `sepc = entry_va`, and `sstatus = (1 << 5)` (`SPIE=1, SPP=0, SUM=0`).
    pub const fn new(entry_va: u64, stack_top_va: u64, arg0: u64) -> Self {
        let mut x = [0u64; 31];
        x[REG_SP] = stack_top_va;
        x[REG_A0] = arg0;
        Self {
            x,
            sepc: entry_va,
            sstatus: SSTATUS_SPIE,
        }
    }

    /// Sets the `ring_enter` return value delivered to U-mode in `a0` (`x10`).
    #[inline]
    pub fn set_return(&mut self, value: i64) {
        self.x[REG_A0] = value as u64;
    }
}

global_asm!(
    ".section .text, \"ax\"",
    ".balign 4",
    ".global cairn_run_u_once",
    "cairn_run_u_once:",
    // Atomically read kernel sstatus and mask S-mode interrupts (SIE=0).
    "csrrci t0, sstatus, 2",
    // Allocate 144-byte (16-byte aligned) kernel frame:
    //   [sp +   0] = ra (x1)
    //   [sp +   8] = gp (x3)
    //   [sp +  16] = tp (x4, kernel &PerCpu)
    //   [sp +  24..112] = callee-saved s0..s11
    //   [sp + 120] = ctx (*mut UserContext)
    //   [sp + 128] = saved kernel sstatus
    //   [sp + 136] = scratch slot for user t0 during trap exit
    "addi sp, sp, -144",
    "sd ra,    0(sp)",
    "sd gp,    8(sp)",
    "sd tp,   16(sp)",
    "sd s0,   24(sp)",
    "sd s1,   32(sp)",
    "sd s2,   40(sp)",
    "sd s3,   48(sp)",
    "sd s4,   56(sp)",
    "sd s5,   64(sp)",
    "sd s6,   72(sp)",
    "sd s7,   80(sp)",
    "sd s8,   88(sp)",
    "sd s9,   96(sp)",
    "sd s10, 104(sp)",
    "sd s11, 112(sp)",
    "sd a0,  120(sp)",
    "sd t0,  128(sp)",

    // Point sscratch at our kernel frame for trap return from U-mode.
    "csrw sscratch, sp",

    // Load user sepc and sstatus (enforcing SPP=0, SUM=0, SIE=0 before sret).
    "ld t0, 248(a0)",
    "ld t1, 256(a0)",
    "li t2, (1 << 8) | (1 << 18) | (1 << 1)",
    "not t2, t2",
    "and t1, t1, t2",
    "csrw sepc, t0",
    "csrw sstatus, t1",

    // Restore all U-mode GPRs x1..x31 from ctx (a0), loading a0 (x10) last.
    "ld x1,    0(a0)",
    "ld x2,    8(a0)",
    "ld x3,   16(a0)",
    "ld x4,   24(a0)",
    "ld x5,   32(a0)",
    "ld x6,   40(a0)",
    "ld x7,   48(a0)",
    "ld x8,   56(a0)",
    "ld x9,   64(a0)",
    "ld x11,  80(a0)",
    "ld x12,  88(a0)",
    "ld x13,  96(a0)",
    "ld x14, 104(a0)",
    "ld x15, 112(a0)",
    "ld x16, 120(a0)",
    "ld x17, 128(a0)",
    "ld x18, 136(a0)",
    "ld x19, 144(a0)",
    "ld x20, 152(a0)",
    "ld x21, 160(a0)",
    "ld x22, 168(a0)",
    "ld x23, 176(a0)",
    "ld x24, 184(a0)",
    "ld x25, 192(a0)",
    "ld x26, 200(a0)",
    "ld x27, 208(a0)",
    "ld x28, 216(a0)",
    "ld x29, 224(a0)",
    "ld x30, 232(a0)",
    "ld x31, 240(a0)",
    "ld x10,  72(a0)",
    "sret",

    // Entry point jumped to from cairn_trap_vector when a trap occurs in U-mode:
    //   sp       = kernel frame pointer (144-byte frame from cairn_run_u_once)
    //   sscratch = user sp (x2)
    ".balign 4",
    ".global cairn_u_trap_exit",
    "cairn_u_trap_exit:",
    // Preserve user t0 (x5) in kernel frame scratch slot, then load ctx into t0.
    "sd t0, 136(sp)",
    "ld t0, 120(sp)",

    // Save user GPRs x1, x3, x4, x6..x31 into ctx (t0).
    "sd x1,    0(t0)",
    "sd x3,   16(t0)",
    "sd x4,   24(t0)",
    "sd x6,   40(t0)",
    "sd x7,   48(t0)",
    "sd x8,   56(t0)",
    "sd x9,   64(t0)",
    "sd x10,  72(t0)",
    "sd x11,  80(t0)",
    "sd x12,  88(t0)",
    "sd x13,  96(t0)",
    "sd x14, 104(t0)",
    "sd x15, 112(t0)",
    "sd x16, 120(t0)",
    "sd x17, 128(t0)",
    "sd x18, 136(t0)",
    "sd x19, 144(t0)",
    "sd x20, 152(t0)",
    "sd x21, 160(t0)",
    "sd x22, 168(t0)",
    "sd x23, 176(t0)",
    "sd x24, 184(t0)",
    "sd x25, 192(t0)",
    "sd x26, 200(t0)",
    "sd x27, 208(t0)",
    "sd x28, 216(t0)",
    "sd x29, 224(t0)",
    "sd x30, 232(t0)",
    "sd x31, 240(t0)",

    // Save user sp (from sscratch) and reset sscratch = 0 for S-mode invariant.
    "csrrw t1, sscratch, zero",
    "sd t1, 8(t0)",

    // Save user t0 (from kernel frame scratch slot).
    "ld t1, 136(sp)",
    "sd t1, 32(t0)",

    // Save user sepc and sstatus into ctx.
    "csrr t1, sepc",
    "csrr t2, sstatus",
    "sd t1, 248(t0)",
    "sd t2, 256(t0)",

    // Restore kernel callee-saved registers, gp, tp, sstatus, and sp, then return.
    "ld ra,    0(sp)",
    "ld gp,    8(sp)",
    "ld tp,   16(sp)",
    "ld s0,   24(sp)",
    "ld s1,   32(sp)",
    "ld s2,   40(sp)",
    "ld s3,   48(sp)",
    "ld s4,   56(sp)",
    "ld s5,   64(sp)",
    "ld s6,   72(sp)",
    "ld s7,   80(sp)",
    "ld s8,   88(sp)",
    "ld s9,   96(sp)",
    "ld s10, 104(sp)",
    "ld s11, 112(sp)",
    "ld t0,  128(sp)",
    "addi sp, sp, 144",
    "csrw sstatus, t0",
    "ret",
);

unsafe extern "C" {
    fn cairn_run_u_once(ctx: *mut UserContext);
}

/// Runs U-mode once using `ctx` and returns the decoded [`UserExit`].
///
/// Masks S-mode interrupts around `cairn_run_u_once` so `scause` and `stval` are read
/// atomically before restoring the caller's `sstatus.SIE` state.
///
/// # Safety
/// - The target [`super::vspace::VSpace`] must already be active in `satp`.
/// - `stvec` must point to `cairn_trap_vector` (installed by `early_init`).
/// - `ctx` must hold a valid U-mode context.
pub unsafe fn run_user(ctx: &mut UserContext) -> UserExit {
    let saved_sstatus: u64;
    let scause: u64;
    let stval: u64;

    unsafe {
        // Save sstatus and ensure S-mode SIE=0 while entering/returning from U-mode
        // so scause/stval cannot be clobbered before we read them.
        asm!("csrrci {0}, sstatus, 2", out(reg) saved_sstatus, options(nomem, nostack));
        cairn_run_u_once(ctx as *mut UserContext);
        asm!("csrr {0}, scause", out(reg) scause, options(nomem, nostack));
        asm!("csrr {0}, stval", out(reg) stval, options(nomem, nostack));
    }

    let exit = if scause == super::trap::SCAUSE_SUPERVISOR_TIMER {
        super::trap::handle_timer_irq();
        UserExit::Irq
    } else if scause == super::trap::SCAUSE_SUPERVISOR_SOFTWARE {
        super::smp::handle_ipi();
        UserExit::Irq
    } else if (scause & super::trap::SCAUSE_INTERRUPT_BIT) != 0 {
        UserExit::Irq
    } else {
        match scause {
            SCAUSE_ECALL_U => {
                // RISC-V sets sepc to the `ecall` instruction itself; advance past the 4-byte ecall.
                ctx.sepc = ctx.sepc.wrapping_add(4);
                UserExit::RingEnter {
                    flags: ctx.x[REG_A0],
                    min_complete: ctx.x[REG_A1],
                    deadline_ns: ctx.x[REG_A2],
                }
            }
            SCAUSE_INST_PAGE_FAULT | SCAUSE_LOAD_PAGE_FAULT | SCAUSE_STORE_PAGE_FAULT => {
                UserExit::PageFault {
                    far: stval,
                    pc: ctx.sepc,
                    esr: scause,
                    is_write: scause == SCAUSE_STORE_PAGE_FAULT,
                    is_exec: scause == SCAUSE_INST_PAGE_FAULT,
                }
            }
            _ => UserExit::Exception {
                ec: scause,
                esr: scause,
                elr: ctx.sepc,
                far: stval,
            },
        }
    };

    if (saved_sstatus & SSTATUS_SIE) != 0 {
        super::cpu::enable_interrupts();
    }

    exit
}
