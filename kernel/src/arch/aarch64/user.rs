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

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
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
/// `UserContext::fpu_flags` bit 2: EL0 SVE (`CPACR_EL1.FPEN = 0b11 | ZEN = 0b11`) is active.
const FPU_FLAG_SVE_ACTIVE: u64 = 1 << 2;
/// `UserContext::fpu_flags` bit 3: `cairn_el0_trap_exit` saved updated SVE state into `ctx.sve_state`.
const FPU_FLAG_SVE_SAVED: u64 = 1 << 3;

/// Lazily heap-allocated ARMv8 SVE vector, predicate, and FFR register state.
#[derive(Clone, Debug)]
pub struct SveState {
    pub vl_bytes: usize,
    pub zcr_el1: u64,
    pub z_regs: Vec<u8>,
    pub p_regs: Vec<u8>,
    pub ffr: Vec<u8>,
}

impl SveState {
    fn new_zeroed(vl_bytes: usize) -> Self {
        let pl_bytes = vl_bytes / 8;
        Self {
            vl_bytes,
            zcr_el1: ((vl_bytes / 16).saturating_sub(1)) as u64,
            z_regs: vec![0u8; 32 * vl_bytes],
            p_regs: vec![0u8; 16 * pl_bytes],
            ffr: vec![0u8; pl_bytes],
        }
    }

    /// Copies NEON `q0..q31` into the low 128 bits of each `z0..z31` slot (ARMv8 SVE aliasing).
    fn sync_from_neon_q(&mut self, q: &[[u64; 2]; 32]) {
        let vl = self.vl_bytes;
        for (i, reg) in q.iter().enumerate() {
            let base = i * vl;
            self.z_regs[base..base + 8].copy_from_slice(&reg[0].to_le_bytes());
            self.z_regs[base + 8..base + 16].copy_from_slice(&reg[1].to_le_bytes());
        }
    }

    /// Copies the low 128 bits of each `z0..z31` slot back into NEON `q0..q31`.
    fn sync_to_neon_q(&self, q: &mut [[u64; 2]; 32]) {
        let vl = self.vl_bytes;
        for (i, reg) in q.iter_mut().enumerate() {
            let base = i * vl;
            let mut lo = [0u8; 8];
            let mut hi = [0u8; 8];
            lo.copy_from_slice(&self.z_regs[base..base + 8]);
            hi.copy_from_slice(&self.z_regs[base + 8..base + 16]);
            reg[0] = u64::from_le_bytes(lo);
            reg[1] = u64::from_le_bytes(hi);
        }
    }

    fn copy_from(&mut self, src: &Self) {
        self.vl_bytes = src.vl_bytes;
        self.zcr_el1 = src.zcr_el1;
        if self.z_regs.len() == src.z_regs.len() {
            self.z_regs.copy_from_slice(&src.z_regs);
        } else {
            self.z_regs = src.z_regs.clone();
        }
        if self.p_regs.len() == src.p_regs.len() {
            self.p_regs.copy_from_slice(&src.p_regs);
        } else {
            self.p_regs = src.p_regs.clone();
        }
        if self.ffr.len() == src.ffr.len() {
            self.ffr.copy_from_slice(&src.ffr);
        } else {
            self.ffr = src.ffr.clone();
        }
    }
}

/// Full EL0 architectural register context saved/restored across `eret` and traps,
/// including `TPIDR_EL0` TLS base, lazily saved/restored NEON/FP state (`FPCR`/`FPSR` + `q0..q31`),
/// and optional lazily allocated SVE state (`z0..z31`, `p0..p15`, `ffr`).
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
    /// Transient raw buffer pointers populated only while `FPU_FLAG_SVE_ACTIVE` is set.
    sve_z_ptr: u64,
    sve_p_ptr: u64,
    sve_ffr_ptr: u64,
    sve_zcr: u64,
    /// Lazily allocated SVE state (`None` for non-SVE tasks — zero heap footprint).
    pub sve_state: Option<Box<SveState>>,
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
    assert!(offset_of!(UserContext, sve_z_ptr) == 816);
    assert!(offset_of!(UserContext, sve_p_ptr) == 824);
    assert!(offset_of!(UserContext, sve_ffr_ptr) == 832);
    assert!(offset_of!(UserContext, sve_zcr) == 840);
    assert!(offset_of!(UserContext, sve_state) == 848);
    assert!(size_of::<UserContext>() == 864);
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
            sve_z_ptr: 0,
            sve_p_ptr: 0,
            sve_ffr_ptr: 0,
            sve_zcr: 0,
            sve_state: None,
        }
    }

    /// Copies only the integer GPR and EL0 system/TLS registers from `src`, skipping the
    /// 528-byte FP/NEON register file and lazy SVE state when not modified during the trap.
    #[inline]
    pub fn copy_non_fpu_from(&mut self, src: &Self) {
        self.x = src.x;
        self.sp_el0 = src.sp_el0;
        self.elr_el1 = src.elr_el1;
        self.spsr_el1 = src.spsr_el1;
        self.tpidr_el0 = src.tpidr_el0;
    }

    /// Commits `src` back into `self`, copying NEON/FP and/or SVE state only if the
    /// just-completed EL0 run actually enabled and dirtied FP/SIMD or SVE.
    #[inline]
    pub fn commit_from_run(&mut self, src: &mut Self, _fpu_in_hw: bool) {
        self.copy_non_fpu_from(src);
        if (src.fpu_flags & FPU_FLAG_SAVED) != 0 {
            self.fpcr = src.fpcr;
            self.fpsr = src.fpsr;
            self.q = src.q;
        }
        if (src.fpu_flags & FPU_FLAG_SVE_SAVED) != 0 {
            if let Some(src_sve) = src.sve_state.as_deref() {
                if let Some(dst_sve) = self.sve_state.as_deref_mut() {
                    dst_sve.copy_from(src_sve);
                } else {
                    self.sve_state = Some(Box::new(src_sve.clone()));
                }
            }
        }
        src.fpu_flags = 0;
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

    /// Sets the user stack pointer (`SP_EL0`) for this VCore.
    #[inline]
    pub fn set_sp(&mut self, sp: u64) {
        self.sp_el0 = sp;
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

    /// Prints saved EL0 registers (`x0..x9`, `x19..x22`, `TPIDR_EL0`, `SPSR_EL1`) on fatal fault.
    pub fn dump_fault_regs(&self) {
        crate::kprintln!(
            "[FAULT] TP={:#x} SPSR={:#x}",
            self.tpidr_el0,
            self.spsr_el1
        );
        crate::kprintln!(
            "[FAULT] x0={:#x} x1={:#x} x2={:#x}",
            self.x[0],
            self.x[1],
            self.x[2]
        );
        crate::kprintln!(
            "[FAULT] x3={:#x} x4={:#x} x5={:#x}",
            self.x[3],
            self.x[4],
            self.x[5]
        );
        crate::kprintln!(
            "[FAULT] x6={:#x} x7={:#x} x8={:#x}",
            self.x[6],
            self.x[7],
            self.x[8]
        );
        crate::kprintln!(
            "[FAULT] x19={:#x} x20={:#x} x21={:#x}",
            self.x[19],
            self.x[20],
            self.x[21]
        );
    }
}

/// Decodes AArch64 `ESR_EL1` DFSC/IFSC bits into a concise page-fault reason string.
pub fn decode_page_fault_reason(esr: u64, is_write: bool, is_exec: bool) -> (&'static str, &'static str) {
    let access = if is_exec {
        "insn fetch"
    } else if is_write {
        "data write"
    } else {
        "data read"
    };
    let fsc = esr & 0x3F;
    let detail = match fsc {
        0x00 => "L0 addr-size",
        0x01 => "L1 addr-size",
        0x02 => "L2 addr-size",
        0x03 => "L3 addr-size",
        0x04 => "L0 translation (unmapped)",
        0x05 => "L1 translation (unmapped)",
        0x06 => "L2 translation (unmapped)",
        0x07 => "L3 translation (unmapped)",
        0x09 => "L1 access-flag",
        0x0A => "L2 access-flag",
        0x0B => "L3 access-flag",
        0x0D => "L1 permission",
        0x0E => "L2 permission",
        0x0F => "L3 permission",
        0x21 => "alignment",
        _ => "sync abort",
    };
    (access, detail)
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

    // Active FP/SIMD or SVE path: preserve EL1 callee-saved d8..d15.
    "stp d8,  d9,  [sp, #96]",
    "stp d10, d11, [sp, #112]",
    "stp d12, d13, [sp, #128]",
    "stp d14, d15, [sp, #144]",
    "tst x14, #4",
    "b.ne 5f",

    // NEON-only path: enable EL0 FP/SIMD (FPEN = 0b11, ZEN = 0b00), restore FPCR/FPSR + q0..q31.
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

    "5:",
    // Active SVE path: enable FPEN = 0b11 | ZEN = 0b11, set ZCR_EL1, restore FPCR/FPSR + SVE.
    "mrs x14, cpacr_el1",
    "orr x14, x14, #(3 << 16)",
    "orr x14, x14, #(3 << 20)",
    "msr cpacr_el1, x14",
    "isb",
    "ldr x15, [x0, #840]",
    "msr S3_0_C1_C2_0, x15",
    "isb",
    "ldp x14, x15, [x0, #280]",
    "msr fpcr,      x14",
    "msr fpsr,      x15",
    "ldr x10, [x0, #816]",
    "ldr x11, [x0, #824]",
    "ldr x12, [x0, #832]",
    "bl cairn_aarch64_sve_restore",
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

    // Lazy FP/SIMD/SVE save: skip all vector stores when EL0 did not activate FP/SIMD or SVE.
    "ldr x6, [x0, #296]",
    "tst x6, #1",
    "b.eq 4f",
    "tst x6, #4",
    "b.ne 6f",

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
    // re-arm lazy EL0 FP trap (FPEN = 0b01, ZEN = 0b00), clear active bits (#1, #4),
    // and OR in FPU_FLAG_SAVED (#2) while preserving any sticky FPU_FLAG_SVE_SAVED (#8).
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
    "ldr x6, [x0, #296]",
    "bic x6, x6, #1",
    "bic x6, x6, #4",
    "orr x6, x6, #2",
    "str x6, [x0, #296]",
    "b 4f",

    "6:",
    // Save EL0 FPCR/FPSR and full SVE state (z0..z31, p0..p15, ffr) BEFORE any EL1 NEON runs.
    "mrs x6, fpcr",
    "mrs x7, fpsr",
    "stp x6, x7, [x0, #280]",
    "ldr x10, [x0, #816]",
    "ldr x11, [x0, #824]",
    "ldr x12, [x0, #832]",
    "bl cairn_aarch64_sve_save",
    // Reset FPCR, restore EL1 callee-saved d8..d15, re-arm lazy FP/SVE trap (FPEN=0b01, ZEN=0b00),
    // clear active bits (#1, #4), and OR in FPU_FLAG_SAVED (#2) | FPU_FLAG_SVE_SAVED (#8).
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
    "ldr x6, [x0, #296]",
    "bic x6, x6, #1",
    "bic x6, x6, #4",
    "orr x6, x6, #2",
    "orr x6, x6, #8",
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

    // Isolated SVE restore helper (x10 = z_regs, x11 = p_regs, x12 = ffr).
    // Preserves x0, x1, and sp; uses `.arch_extension sve` strictly inside this block.
    ".balign 4",
    ".global cairn_aarch64_sve_restore",
    "cairn_aarch64_sve_restore:",
    ".arch_extension sve",
    "ldr p0, [x12, #0, mul vl]",
    "wrffr p0.b",
    "ldr p0,  [x11, #0, mul vl]",
    "ldr p1,  [x11, #1, mul vl]",
    "ldr p2,  [x11, #2, mul vl]",
    "ldr p3,  [x11, #3, mul vl]",
    "ldr p4,  [x11, #4, mul vl]",
    "ldr p5,  [x11, #5, mul vl]",
    "ldr p6,  [x11, #6, mul vl]",
    "ldr p7,  [x11, #7, mul vl]",
    "ldr p8,  [x11, #8, mul vl]",
    "ldr p9,  [x11, #9, mul vl]",
    "ldr p10, [x11, #10, mul vl]",
    "ldr p11, [x11, #11, mul vl]",
    "ldr p12, [x11, #12, mul vl]",
    "ldr p13, [x11, #13, mul vl]",
    "ldr p14, [x11, #14, mul vl]",
    "ldr p15, [x11, #15, mul vl]",
    "ldr z0,  [x10, #0, mul vl]",
    "ldr z1,  [x10, #1, mul vl]",
    "ldr z2,  [x10, #2, mul vl]",
    "ldr z3,  [x10, #3, mul vl]",
    "ldr z4,  [x10, #4, mul vl]",
    "ldr z5,  [x10, #5, mul vl]",
    "ldr z6,  [x10, #6, mul vl]",
    "ldr z7,  [x10, #7, mul vl]",
    "ldr z8,  [x10, #8, mul vl]",
    "ldr z9,  [x10, #9, mul vl]",
    "ldr z10, [x10, #10, mul vl]",
    "ldr z11, [x10, #11, mul vl]",
    "ldr z12, [x10, #12, mul vl]",
    "ldr z13, [x10, #13, mul vl]",
    "ldr z14, [x10, #14, mul vl]",
    "ldr z15, [x10, #15, mul vl]",
    "ldr z16, [x10, #16, mul vl]",
    "ldr z17, [x10, #17, mul vl]",
    "ldr z18, [x10, #18, mul vl]",
    "ldr z19, [x10, #19, mul vl]",
    "ldr z20, [x10, #20, mul vl]",
    "ldr z21, [x10, #21, mul vl]",
    "ldr z22, [x10, #22, mul vl]",
    "ldr z23, [x10, #23, mul vl]",
    "ldr z24, [x10, #24, mul vl]",
    "ldr z25, [x10, #25, mul vl]",
    "ldr z26, [x10, #26, mul vl]",
    "ldr z27, [x10, #27, mul vl]",
    "ldr z28, [x10, #28, mul vl]",
    "ldr z29, [x10, #29, mul vl]",
    "ldr z30, [x10, #30, mul vl]",
    "ldr z31, [x10, #31, mul vl]",
    ".arch_extension nosve",
    "ret",

    // Isolated SVE save helper (x10 = z_regs, x11 = p_regs, x12 = ffr).
    // Preserves x0, x1, and sp; saves p0..p15 before using p0 to read FFR.
    ".balign 4",
    ".global cairn_aarch64_sve_save",
    "cairn_aarch64_sve_save:",
    ".arch_extension sve",
    "str z0,  [x10, #0, mul vl]",
    "str z1,  [x10, #1, mul vl]",
    "str z2,  [x10, #2, mul vl]",
    "str z3,  [x10, #3, mul vl]",
    "str z4,  [x10, #4, mul vl]",
    "str z5,  [x10, #5, mul vl]",
    "str z6,  [x10, #6, mul vl]",
    "str z7,  [x10, #7, mul vl]",
    "str z8,  [x10, #8, mul vl]",
    "str z9,  [x10, #9, mul vl]",
    "str z10, [x10, #10, mul vl]",
    "str z11, [x10, #11, mul vl]",
    "str z12, [x10, #12, mul vl]",
    "str z13, [x10, #13, mul vl]",
    "str z14, [x10, #14, mul vl]",
    "str z15, [x10, #15, mul vl]",
    "str z16, [x10, #16, mul vl]",
    "str z17, [x10, #17, mul vl]",
    "str z18, [x10, #18, mul vl]",
    "str z19, [x10, #19, mul vl]",
    "str z20, [x10, #20, mul vl]",
    "str z21, [x10, #21, mul vl]",
    "str z22, [x10, #22, mul vl]",
    "str z23, [x10, #23, mul vl]",
    "str z24, [x10, #24, mul vl]",
    "str z25, [x10, #25, mul vl]",
    "str z26, [x10, #26, mul vl]",
    "str z27, [x10, #27, mul vl]",
    "str z28, [x10, #28, mul vl]",
    "str z29, [x10, #29, mul vl]",
    "str z30, [x10, #30, mul vl]",
    "str z31, [x10, #31, mul vl]",
    "str p0,  [x11, #0, mul vl]",
    "str p1,  [x11, #1, mul vl]",
    "str p2,  [x11, #2, mul vl]",
    "str p3,  [x11, #3, mul vl]",
    "str p4,  [x11, #4, mul vl]",
    "str p5,  [x11, #5, mul vl]",
    "str p6,  [x11, #6, mul vl]",
    "str p7,  [x11, #7, mul vl]",
    "str p8,  [x11, #8, mul vl]",
    "str p9,  [x11, #9, mul vl]",
    "str p10, [x11, #10, mul vl]",
    "str p11, [x11, #11, mul vl]",
    "str p12, [x11, #12, mul vl]",
    "str p13, [x11, #13, mul vl]",
    "str p14, [x11, #14, mul vl]",
    "str p15, [x11, #15, mul vl]",
    "rdffr p0.b",
    "str p0,  [x12, #0, mul vl]",
    ".arch_extension nosve",
    "ret",
);

unsafe extern "C" {
    fn cairn_run_el0_once(ctx: *mut u8) -> u64;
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
    unsafe { cairn_run_el0_once((ctx as *mut UserContext).cast::<u8>()) }
}

/// Flushes any hardware-resident FPU/SIMD/SVE state into `ctx` before switching out a VCore.
///
/// On AArch64 (`aarch64-unknown-none`, where EL1 compiler codegen may use NEON),
/// `cairn_el0_trap_exit` already saved EL0 NEON and SVE state into `ctx` and re-armed
/// `CPACR_EL1.FPEN = 0b01 | ZEN = 0b00` before returning to Rust.
#[inline]
pub unsafe fn flush_fpu_on_switch_out(_ctx: &mut UserContext, fpu_in_hw: &mut bool) {
    if *fpu_in_hw {
        super::enable_fpu();
        *fpu_in_hw = false;
    }
}

/// Discards any hardware-resident FPU/SIMD/SVE state for a dead VCore on switch-out
/// and ensures `CPACR_EL1.ZEN = 0b00` is re-armed.
#[inline]
pub unsafe fn discard_fpu_on_switch_out(fpu_in_hw: &mut bool) {
    if *fpu_in_hw {
        super::enable_fpu();
        *fpu_in_hw = false;
    }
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
/// Handles lazy FP/SIMD (`ESR_EL1.EC = 0x07`) and SVE (`ESR_EL1.EC = 0x19`) first-use traps
/// transparently in-place:
/// - On `EC_FP_SIMD_ACCESS`, enables `FPEN = 0b11`, restores `q0..q31`/`FPCR`/`FPSR`, and resumes.
/// - On `EC_SVE_ACCESS` when hardware SVE is probed (`sve_vl_bytes() > 0`), lazily allocates
///   `ctx.sve_state`, syncs NEON `q0..q31` into the low 128 bits of `z0..z31`, enables
///   `FPEN = 0b11 | ZEN = 0b11`, restores `z0..z31`/`p0..p15`/`ffr`, and resumes.
/// - On `cairn_el0_trap_exit`, hardware SVE/NEON state is saved immediately and `ZEN = 0b00`
///   is re-armed before any EL1 Rust code executes so vector state never leaks across domains.
///
/// # Safety
/// Same requirements as [`run_el0_once`].
pub unsafe fn run_user(ctx: &mut UserContext, fpu_in_hw: &mut bool) -> UserExit {
    *fpu_in_hw = false;
    // Preserve sticky SAVED flags across fast-path re-entries until `commit_from_run` clears them.
    // If this VCore already touched NEON during this timeslice (FPU_FLAG_SAVED set, not SVE),
    // pre-enable EL0 FP/SIMD on entry to eliminate the redundant EC=0x07 trap on every page fault
    // or `ring_enter` while still keeping non-FP domains completely lazy.
    ctx.fpu_flags &= FPU_FLAG_SAVED | FPU_FLAG_SVE_SAVED;
    let pre_hot_fp =
        (ctx.fpu_flags & FPU_FLAG_SAVED) != 0 && (ctx.fpu_flags & FPU_FLAG_SVE_SAVED) == 0;
    if pre_hot_fp {
        ctx.fpu_flags |= FPU_FLAG_ACTIVE;
    }
    ctx.sve_z_ptr = 0;
    ctx.sve_p_ptr = 0;
    ctx.sve_ffr_ptr = 0;
    let sve_vl = super::sve_vl_bytes();
    let mut enabled_fp_this_run = pre_hot_fp;
    let mut enabled_sve_this_run = false;

    loop {
        let fp_was_active = (ctx.fpu_flags & FPU_FLAG_ACTIVE) != 0;
        let sve_was_active = (ctx.fpu_flags & FPU_FLAG_SVE_ACTIVE) != 0;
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

        if sve_was_active {
            if let Some(sve) = ctx.sve_state.as_deref() {
                sve.sync_to_neon_q(&mut ctx.q);
            }
            ctx.sve_z_ptr = 0;
            ctx.sve_p_ptr = 0;
            ctx.sve_ffr_ptr = 0;
        } else if fp_was_active {
            if let Some(sve) = ctx.sve_state.as_deref_mut() {
                let q_snapshot = ctx.q;
                sve.sync_from_neon_q(&q_snapshot);
            }
        }

        if trap_kind == TRAP_SYNC {
            let ec = (esr >> 26) & 0x3F;
            if ec == EC_FP_SIMD_ACCESS && !enabled_fp_this_run {
                ctx.fpu_flags =
                    (ctx.fpu_flags & (FPU_FLAG_SAVED | FPU_FLAG_SVE_SAVED)) | FPU_FLAG_ACTIVE;
                enabled_fp_this_run = true;
                continue;
            }
            if ec == EC_SVE_ACCESS {
                if sve_vl > 0 && !enabled_sve_this_run {
                    let q_snapshot = ctx.q;
                    let sve = ctx
                        .sve_state
                        .get_or_insert_with(|| Box::new(SveState::new_zeroed(sve_vl)));
                    sve.sync_from_neon_q(&q_snapshot);
                    ctx.sve_z_ptr = sve.z_regs.as_mut_ptr() as u64;
                    ctx.sve_p_ptr = sve.p_regs.as_mut_ptr() as u64;
                    ctx.sve_ffr_ptr = sve.ffr.as_mut_ptr() as u64;
                    ctx.sve_zcr = sve.zcr_el1;
                    ctx.fpu_flags = (ctx.fpu_flags & (FPU_FLAG_SAVED | FPU_FLAG_SVE_SAVED))
                        | FPU_FLAG_ACTIVE
                        | FPU_FLAG_SVE_ACTIVE;
                    enabled_fp_this_run = true;
                    enabled_sve_this_run = true;
                    *fpu_in_hw = true;
                    continue;
                }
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
