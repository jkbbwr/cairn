#![allow(dead_code)]
//! AArch64 EL0 user-mode transition and `svc #0` (`ring_enter`) trap interface.
//!
//! # Vector Table Integration
//! Wire the Lower-EL AArch64 slots in `vectors.rs` directly to the global entry
//! labels exported by this module:
//! ```text
//!     // Lower EL using AArch64
//!     VECTOR_ENTRY cairn_el0_sync_entry
//!     VECTOR_ENTRY cairn_el0_irq_entry
//!     VECTOR_ENTRY cairn_el0_fiq_entry
//!     VECTOR_ENTRY cairn_el0_serror_entry
//! ```
//! Because `SP_EL1` is untouched while executing in EL0, any exception taken from
//! EL0 lands with `SP` pointing directly to the 176-byte kernel frame established by
//! `run_el0_once`. `cairn_el0_trap_exit` saves the full EL0 architectural state
//! (GPRs, `SP_EL0`, `ELR_EL1`, `SPSR_EL1`, `TPIDR_EL0`, `FPCR`/`FPSR`, and NEON/FP
//! `q0..q31`) back into `UserContext`, acknowledges GICv3 IRQs on `TRAP_IRQ`, restores
//! EL1 callee-saved registers `d8..d15` and `x19..x30`, and returns the trap reason to
//! `run_el0_once`'s caller.

use core::arch::{asm, global_asm};
use core::mem::{align_of, offset_of, size_of};
use core::sync::atomic::Ordering;

pub use crate::arch::UserExit;

/// Trap reason returned by `run_el0_once` for a synchronous EL0 exception (`svc`, page fault, etc.).
pub const TRAP_SYNC: u64 = 0;
/// Trap reason returned by `run_el0_once` when an IRQ preempted EL0 (GICv3 IRQ already handled).
pub const TRAP_IRQ: u64 = 1;
/// Trap reason returned by `run_el0_once` when a FIQ interrupted EL0.
pub const TRAP_FIQ: u64 = 2;
/// Trap reason returned by `run_el0_once` when an SError interrupted EL0.
pub const TRAP_SERROR: u64 = 3;

/// `ESR_EL1.EC` values for AArch64 EL0 synchronous traps.
const EC_FP_SIMD_ACCESS: u64 = 0x07;
const EC_SVC_AARCH64: u64 = 0x15;
const EC_SVE_ACCESS: u64 = 0x19;
const EC_INST_ABORT_LOWER_EL: u64 = 0x20;
const EC_DATA_ABORT_LOWER_EL: u64 = 0x24;

/// `UserContext::fpu_flags` bit 0: EL0 FP/SIMD (`CPACR_EL1.FPEN = 0b11`) is active for this entry.
const FPU_FLAG_ACTIVE: u64 = 1 << 0;
/// `UserContext::fpu_flags` bit 1: `cairn_el0_trap_exit` saved updated FP/NEON state into `ctx`.
const FPU_FLAG_SAVED: u64 = 1 << 1;

/// Full EL0 architectural register context saved/restored across `eret` and traps,
/// including `TPIDR_EL0` TLS base and lazily saved/restored NEON/FP state (`FPCR`/`FPSR` + `q0..q31`).
#[repr(C, align(16))]
#[derive(Clone, Debug)]
pub struct UserContext {
    pub x: [u64; 31],
    pub sp_el0: u64,
    pub elr_el1: u64,
    pub spsr_el1: u64,
    pub tpidr_el0: u64,
    pub fpcr: u64,
    pub fpsr: u64,
    pub fpu_flags: u64,
    pub q: [[u64; 2]; 32],
}

const _: () = {
    assert!(offset_of!(UserContext, x) == 0);
    assert!(offset_of!(UserContext, sp_el0) == 248);
    assert!(offset_of!(UserContext, elr_el1) == 256);
    assert!(offset_of!(UserContext, spsr_el1) == 264);
    assert!(offset_of!(UserContext, tpidr_el0) == 272);
    assert!(offset_of!(UserContext, fpcr) == 280);
    assert!(offset_of!(UserContext, fpsr) == 288);
    assert!(offset_of!(UserContext, fpu_flags) == 296);
    assert!(offset_of!(UserContext, q) == 304);
    assert!(size_of::<UserContext>() == 816);
    assert!(align_of::<UserContext>() == 16);
};

impl UserContext {
    /// Creates an initial EL0t user context with DAIF unmasked (`spsr_el1 = 0x0`)
    /// so hardware timer IRQs preempt EL0 cleanly, with `arg0` passed in `x0` and
    /// zeroed TLS/NEON/FP state to prevent cross-domain leakage.
    pub const fn new(entry_va: u64, stack_top_va: u64, arg0: u64) -> Self {
        let mut x = [0u64; 31];
        x[0] = arg0;
        Self {
            x,
            sp_el0: stack_top_va,
            elr_el1: entry_va,
            spsr_el1: 0x0,
            tpidr_el0: 0,
            fpcr: 0,
            fpsr: 0,
            fpu_flags: 0,
            q: [[0u64; 2]; 32],
        }
    }

    /// Copies only the integer GPR and EL0 system/TLS registers from `src`, skipping the
    /// 528-byte FP/NEON register file when FP state was not modified during the trap.
    #[inline]
    pub fn copy_non_fpu_from(&mut self, src: &Self) {
        self.x = src.x;
        self.sp_el0 = src.sp_el0;
        self.elr_el1 = src.elr_el1;
        self.spsr_el1 = src.spsr_el1;
        self.tpidr_el0 = src.tpidr_el0;
    }

    /// Commits `src` back into `self`, copying the 528-byte NEON/FP state only if the
    /// just-completed EL0 run actually enabled and dirtied FP/SIMD.
    #[inline]
    pub fn commit_from_run(&mut self, src: &mut Self, _fpu_in_hw: bool) {
        self.copy_non_fpu_from(src);
        if (src.fpu_flags & FPU_FLAG_SAVED) != 0 {
            self.fpcr = src.fpcr;
            self.fpsr = src.fpsr;
            self.q = src.q;
            src.fpu_flags = 0;
        }
        self.fpu_flags = 0;
    }

    /// Sets the `ring_enter` return value delivered to EL0 in `x0`.
    #[inline]
    pub fn set_return(&mut self, value: i64) {
        self.x[0] = value as u64;
    }

    /// Sets the hardware TLS base register (`TPIDR_EL0`) for this VCore.
    #[inline]
    pub fn set_tls(&mut self, tls_base: u64) {
        self.tpidr_el0 = tls_base;
    }

    /// Sets secondary entry arguments (`x1`, `x2`) passed to a newly spawned VCore entry point.
    #[inline]
    pub fn set_extra_args(&mut self, arg1: u64, arg2: u64) {
        self.x[1] = arg1;
        self.x[2] = arg2;
    }

    /// Returns the saved EL0 stack pointer (`SP_EL0`).
    #[inline]
    pub const fn sp(&self) -> u64 {
        self.sp_el0
    }

    /// Returns the saved EL0 frame pointer (`x29`).
    #[inline]
    pub const fn fp(&self) -> u64 {
        self.x[29]
    }

    /// Returns the saved EL0 link register (`x30`).
    #[inline]
    pub const fn lr(&self) -> u64 {
        self.x[30]
    }
}

global_asm!(
    ".section .text, \"ax\"",
    ".balign 4",
    ".global cairn_run_el0_once",
    "cairn_run_el0_once:",
    // Save caller DAIF and mask IRQ/FIQ so switching to EL0 state is atomic.
    "mrs x9, daif",
    "msr daifset, #0x3",
    // Allocate 176-byte (11 * 16, 16-byte aligned) kernel frame on SP_EL1:
    //   [sp, #0..96]    = callee-saved GPRs x19..x30
    //   [sp, #96..160]  = callee-saved FP/SIMD d8..d15 (saved lazily when fpu_flags.ACTIVE != 0)
    //   [sp, #160]      = ctx (*mut UserContext)
    //   [sp, #168]      = caller saved DAIF
    "sub sp, sp, #176",
    "stp x19, x20, [sp, #0]",
    "stp x21, x22, [sp, #16]",
    "stp x23, x24, [sp, #32]",
    "stp x25, x26, [sp, #48]",
    "stp x27, x28, [sp, #64]",
    "stp x29, x30, [sp, #80]",
    "stp x0,  x9,  [sp, #160]",

    // Load EL0 system and TLS registers from ctx (x0).
    "ldp x10, x11, [x0, #248]",
    "ldp x12, x13, [x0, #264]",
    "msr sp_el0,    x10",
    "msr elr_el1,   x11",
    "msr spsr_el1,  x12",
    "msr tpidr_el0, x13",

    // Lazy FP/SIMD path: if ctx.fpu_flags & FPU_FLAG_ACTIVE == 0, keep CPACR_EL1.FPEN = 0b01
    // (EL1 NEON enabled, EL0 FP/SIMD traps with EC=0x07) and skip all 32 NEON loads.
    "ldr x14, [x0, #296]",
    "tst x14, #1",
    "b.eq 2f",

    // Active FP/SIMD path: preserve EL1 callee-saved d8..d15, enable EL0 FP/SIMD (FPEN = 0b11,
    // ZEN = 0b00), and restore EL0 FPCR/FPSR + q0..q31 from ctx.
    "stp d8,  d9,  [sp, #96]",
    "stp d10, d11, [sp, #112]",
    "stp d12, d13, [sp, #128]",
    "stp d14, d15, [sp, #144]",
    "mrs x14, cpacr_el1",
    "bic x14, x14, #(3 << 16)",
    "orr x14, x14, #(3 << 20)",
    "msr cpacr_el1, x14",
    "isb",
    "ldp x14, x15, [x0, #280]",
    "msr fpcr,      x14",
    "msr fpsr,      x15",
    "ldp q0,  q1,  [x0, #304]",
    "ldp q2,  q3,  [x0, #336]",
    "ldp q4,  q5,  [x0, #368]",
    "ldp q6,  q7,  [x0, #400]",
    "ldp q8,  q9,  [x0, #432]",
    "ldp q10, q11, [x0, #464]",
    "ldp q12, q13, [x0, #496]",
    "ldp q14, q15, [x0, #528]",
    "ldp q16, q17, [x0, #560]",
    "ldp q18, q19, [x0, #592]",
    "ldp q20, q21, [x0, #624]",
    "ldp q22, q23, [x0, #656]",
    "ldp q24, q25, [x0, #688]",
    "ldp q26, q27, [x0, #720]",
    "ldp q28, q29, [x0, #752]",
    "ldp q30, q31, [x0, #784]",
    "b 3f",

    "2:",
    // Ensure CPACR_EL1.FPEN = 0b01 (EL1 enabled, EL0 trapped) and ZEN = 0b00 (SVE trapped).
    "mrs x14, cpacr_el1",
    "mov x15, x14",
    "bic x15, x15, #(3 << 16)",
    "bic x15, x15, #(3 << 20)",
    "orr x15, x15, #(1 << 20)",
    "cmp x14, x15",
    "b.eq 3f",
    "msr cpacr_el1, x15",
    "isb",

    "3:",

    // Load EL0 general-purpose registers x2..x30, then x0..x1 last.
    "ldp x2,  x3,  [x0, #16]",
    "ldp x4,  x5,  [x0, #32]",
    "ldp x6,  x7,  [x0, #48]",
    "ldp x8,  x9,  [x0, #64]",
    "ldp x10, x11, [x0, #80]",
    "ldp x12, x13, [x0, #96]",
    "ldp x14, x15, [x0, #112]",
    "ldp x16, x17, [x0, #128]",
    "ldp x18, x19, [x0, #144]",
    "ldp x20, x21, [x0, #160]",
    "ldp x22, x23, [x0, #176]",
    "ldp x24, x25, [x0, #192]",
    "ldp x26, x27, [x0, #208]",
    "ldp x28, x29, [x0, #224]",
    "ldr x30,      [x0, #240]",
    "ldp x0,  x1,  [x0, #0]",
    "eret",

    // Lower-EL AArch64 vector entry trampolines (wired from VBAR_EL1).
    ".balign 4",
    ".global cairn_el0_sync_entry",
    "cairn_el0_sync_entry:",
    "stp x0, x1, [sp, #-16]!",
    "mov x1, #0",
    "b cairn_el0_trap_exit",

    ".balign 4",
    ".global cairn_el0_irq_entry",
    "cairn_el0_irq_entry:",
    "stp x0, x1, [sp, #-16]!",
    "mov x1, #1",
    "b cairn_el0_trap_exit",

    ".balign 4",
    ".global cairn_el0_fiq_entry",
    "cairn_el0_fiq_entry:",
    "stp x0, x1, [sp, #-16]!",
    "mov x1, #2",
    "b cairn_el0_trap_exit",

    ".balign 4",
    ".global cairn_el0_serror_entry",
    "cairn_el0_serror_entry:",
    "stp x0, x1, [sp, #-16]!",
    "mov x1, #3",
    "b cairn_el0_trap_exit",

    // Shared EL0 trap exit trampoline:
    //   [sp, #0..16]   = temporarily pushed user x0, x1
    //   [sp, #16..192] = 176-byte kernel frame from cairn_run_el0_once
    //   x1             = trap reason (TRAP_SYNC / TRAP_IRQ / TRAP_FIQ / TRAP_SERROR)
    ".balign 4",
    ".global cairn_el0_trap_exit",
    "cairn_el0_trap_exit:",
    // Recover ctx (*mut UserContext) from [sp, #176] (16 + 160).
    "ldr x0, [sp, #176]",

    // Save EL0 general-purpose registers x2..x30 directly into ctx.
    "stp x2,  x3,  [x0, #16]",
    "stp x4,  x5,  [x0, #32]",
    "stp x6,  x7,  [x0, #48]",
    "stp x8,  x9,  [x0, #64]",
    "stp x10, x11, [x0, #80]",
    "stp x12, x13, [x0, #96]",
    "stp x14, x15, [x0, #112]",
    "stp x16, x17, [x0, #128]",
    "stp x18, x19, [x0, #144]",
    "stp x20, x21, [x0, #160]",
    "stp x22, x23, [x0, #176]",
    "stp x24, x25, [x0, #192]",
    "stp x26, x27, [x0, #208]",
    "stp x28, x29, [x0, #224]",
    "str x30,      [x0, #240]",

    // Pop temporarily saved user x0, x1 and store them into ctx.x[0..2].
    // After this post-index load, sp points back to the 176-byte kernel frame.
    "ldp x2, x3, [sp], #16",
    "stp x2, x3, [x0, #0]",

    // Save EL0 SP_EL0, ELR_EL1, SPSR_EL1, and TPIDR_EL0 into ctx.
    "mrs x2, sp_el0",
    "mrs x3, elr_el1",
    "mrs x4, spsr_el1",
    "mrs x5, tpidr_el0",
    "stp x2, x3, [x0, #248]",
    "stp x4, x5, [x0, #264]",

    // Lazy FP/SIMD save: skip all 32 NEON stores when EL0 did not activate FP/SIMD.
    "ldr x6, [x0, #296]",
    "tst x6, #1",
    "b.eq 4f",

    // Save EL0 FPCR/FPSR and q0..q31 into ctx BEFORE any EL1 Rust code (which may use NEON) runs.
    "mrs x6, fpcr",
    "mrs x7, fpsr",
    "stp x6, x7, [x0, #280]",
    "stp q0,  q1,  [x0, #304]",
    "stp q2,  q3,  [x0, #336]",
    "stp q4,  q5,  [x0, #368]",
    "stp q6,  q7,  [x0, #400]",
    "stp q8,  q9,  [x0, #432]",
    "stp q10, q11, [x0, #464]",
    "stp q12, q13, [x0, #496]",
    "stp q14, q15, [x0, #528]",
    "stp q16, q17, [x0, #560]",
    "stp q18, q19, [x0, #592]",
    "stp q20, q21, [x0, #624]",
    "stp q22, q23, [x0, #656]",
    "stp q24, q25, [x0, #688]",
    "stp q26, q27, [x0, #720]",
    "stp q28, q29, [x0, #752]",
    "stp q30, q31, [x0, #784]",

    // Reset FPCR to default IEEE-754 mode for EL1, restore EL1 callee-saved d8..d15,
    // re-arm lazy EL0 FP trap (FPEN = 0b01, ZEN = 0b00), and mark FPU_FLAG_SAVED (2).
    "msr fpcr, xzr",
    "ldp d8,  d9,  [sp, #96]",
    "ldp d10, d11, [sp, #112]",
    "ldp d12, d13, [sp, #128]",
    "ldp d14, d15, [sp, #144]",
    "mrs x6, cpacr_el1",
    "bic x6, x6, #(3 << 16)",
    "bic x6, x6, #(3 << 20)",
    "orr x6, x6, #(1 << 20)",
    "msr cpacr_el1, x6",
    "isb",
    "mov x6, #2",
    "str x6, [x0, #296]",

    "4:",
    // If an IRQ preempted EL0 (x1 == TRAP_IRQ), ack/handle/EOI it while IRQs are masked.
    "cmp x1, #1",
    "b.ne 1f",
    "bl cairn_handle_el0_irq",
    "mov x1, #1",

    "1:",
    // Return trap reason in x0, restore EL1 callee-saved GPRs, SP, and DAIF.
    "mov x0, x1",
    "ldr x9,       [sp, #168]",
    "ldp x19, x20, [sp, #0]",
    "ldp x21, x22, [sp, #16]",
    "ldp x23, x24, [sp, #32]",
    "ldp x25, x26, [sp, #48]",
    "ldp x27, x28, [sp, #64]",
    "ldp x29, x30, [sp, #80]",
    "add sp, sp, #176",
    "msr daif, x9",
    "ret",
);

unsafe extern "C" {
    fn cairn_run_el0_once(ctx: *mut UserContext) -> u64;
}

/// Handles a GICv3 IRQ that preempted EL0 before returning `TRAP_IRQ` to the scheduler.
#[unsafe(no_mangle)]
extern "C" fn cairn_handle_el0_irq() {
    let cpu = super::cpu::current_cpu();
    cpu.irq_nesting.fetch_add(1, Ordering::Relaxed);

    let intid = super::gic::ack_irq();
    if intid < 1020 {
        if intid == super::timer::TIMER_PPI_INTID {
            super::timer::handle_irq();
        } else if intid == super::smp::IPI_SGI_INTID {
            super::smp::handle_ipi();
        } else if (32..256).contains(&intid) {
            super::gic::record_external_irq(intid);
        }
        super::gic::eoi_irq(intid);
    }

    cpu.irq_nesting.fetch_sub(1, Ordering::Relaxed);
}

/// Enters EL0 using `ctx`, executes until the next EL0 trap (`svc #0`, IRQ, or fault),
/// saves the full EL0 state back into `ctx`, and returns the raw trap reason (`TRAP_*`).
///
/// # Safety
/// - The target `VSpace` must already be active in `TTBR0_EL1`.
/// - `VBAR_EL1` lower-EL AArch64 vectors must dispatch to `cairn_el0_*_entry`.
/// - `ctx` must hold a valid EL0 `spsr_el1` (mode bits `0b0000`).
#[inline]
pub unsafe fn run_el0_once(ctx: &mut UserContext) -> u64 {
    unsafe { cairn_run_el0_once(ctx as *mut UserContext) }
}

/// Flushes any hardware-resident FPU/SIMD state into `ctx` before switching out a VCore.
///
/// On AArch64 (`aarch64-unknown-none`, where EL1 compiler codegen may use NEON),
/// `cairn_el0_trap_exit` already saved EL0 NEON state into `ctx` whenever EL0 activated FP/SIMD,
/// so switch-out is a zero-cost no-op.
#[inline]
pub unsafe fn flush_fpu_on_switch_out(_ctx: &mut UserContext, fpu_in_hw: &mut bool) {
    *fpu_in_hw = false;
}

/// Discards any hardware-resident FPU/SIMD state for a dead VCore on switch-out.
#[inline]
pub unsafe fn discard_fpu_on_switch_out(fpu_in_hw: &mut bool) {
    *fpu_in_hw = false;
}

/// Decodes a synchronous EL0 trap (`TRAP_SYNC`) into a structured `UserExit`.
pub fn decode_sync_exit(ctx: &UserContext, esr: u64, far: u64) -> UserExit {
    let ec = (esr >> 26) & 0x3F;
    match ec {
        EC_SVC_AARCH64 if (esr & 0xFFFF) == 0 => UserExit::RingEnter {
            flags: ctx.x[0],
            min_complete: ctx.x[1],
            deadline_ns: ctx.x[2],
        },
        EC_INST_ABORT_LOWER_EL => UserExit::PageFault {
            far,
            pc: ctx.elr_el1,
            esr,
            is_write: false,
            is_exec: true,
        },
        EC_DATA_ABORT_LOWER_EL => UserExit::PageFault {
            far,
            pc: ctx.elr_el1,
            esr,
            is_write: ((esr >> 6) & 1) != 0,
            is_exec: false,
        },
        _ => UserExit::Exception {
            ec,
            esr,
            elr: ctx.elr_el1,
            far,
        },
    }
}

/// Runs EL0 once and returns the decoded `UserExit`.
///
/// Handles lazy FP/SIMD first-use traps (`ESR_EL1.EC = 0x07` while `CPACR_EL1.FPEN = 0b01`)
/// transparently in-place by enabling `FPEN = 0b11`, restoring `ctx.q[0..32]`/`FPCR`/`FPSR`,
/// and re-executing the trapping EL0 instruction without acquiring scheduler locks.
/// SVE traps (`ESR_EL1.EC = 0x19` with `CPACR_EL1.ZEN = 0b00`) are never enabled and
/// return cleanly as `UserExit::Exception`.
///
/// # Safety
/// Same requirements as [`run_el0_once`].
pub unsafe fn run_user(ctx: &mut UserContext, fpu_in_hw: &mut bool) -> UserExit {
    *fpu_in_hw = false;
    ctx.fpu_flags = 0;
    let mut enabled_fp_this_run = false;

    loop {
        let saved_daif: u64;
        let esr: u64;
        let far: u64;
        let trap_kind: u64;

        unsafe {
            asm!("mrs {0}, daif", out(reg) saved_daif, options(nomem, nostack));
            asm!("msr daifset, #2", options(nomem, nostack));
            trap_kind = run_el0_once(ctx);
            asm!("mrs {0}, esr_el1", out(reg) esr, options(nomem, nostack));
            asm!("mrs {0}, far_el1", out(reg) far, options(nomem, nostack));
            asm!("msr daif, {0}", in(reg) saved_daif, options(nomem, nostack));
        }

        if trap_kind == TRAP_SYNC {
            let ec = (esr >> 26) & 0x3F;
            if ec == EC_FP_SIMD_ACCESS && !enabled_fp_this_run {
                ctx.fpu_flags = FPU_FLAG_ACTIVE;
                enabled_fp_this_run = true;
                continue;
            }
            if ec == EC_SVE_ACCESS {
                return UserExit::Exception {
                    ec,
                    esr,
                    elr: ctx.elr_el1,
                    far,
                };
            }
            return decode_sync_exit(ctx, esr, far);
        }

        return match trap_kind {
            TRAP_IRQ => UserExit::Irq,
            _ => UserExit::Exception {
                ec: (esr >> 26) & 0x3F,
                esr,
                elr: ctx.elr_el1,
                far,
            },
        };
    }
}
