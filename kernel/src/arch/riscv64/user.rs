//! RISC-V 64-bit U-mode transition and `ecall` (`ring_enter`) trap interface.
//!
//! Uses `sscratch` to point to a 144-byte kernel frame while executing in U-mode.
//! When any trap arrives from U-mode into [`super::trap`]'s `cairn_trap_vector`,
//! `csrrw sp, sscratch, sp` yields the non-zero kernel frame pointer and branches
//! to `cairn_u_trap_exit`, which saves all 31 user GPRs (`x1..x31`), `sepc`,
//! `sstatus`, `fcsr`, and all 32 RV64D FP registers (`f0..f31`) into [`UserContext`],
//! restores `sscratch = 0` and all kernel registers (including `tp` and `sstatus`),
//! and returns cleanly to [`run_user`].

#![allow(dead_code)]

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::arch::{asm, global_asm};
use core::mem::{offset_of, size_of};

pub use crate::arch::UserExit;

/// `sstatus.SPIE` (bit 5): enables interrupts upon `sret` to U-mode (`SPP=0, SUM=0`).
const SSTATUS_SPIE: u64 = 1 << 5;
/// `sstatus.SIE` (bit 1): supervisor global interrupt enable bit.
const SSTATUS_SIE: u64 = 1 << 1;
/// `sstatus.FS` bitmask (`0b11 << 13`) and state encodings.
const SSTATUS_FS_MASK: u64 = 0b11 << 13;
const SSTATUS_FS_CLEAN: u64 = 0b10 << 13;
const SSTATUS_FS_DIRTY: u64 = 0b11 << 13;
/// `sstatus.VS` bitmask (`0b11 << 9`) and state encodings for lazy RVV activation.
const SSTATUS_VS_MASK: u64 = 0b11 << 9;
const SSTATUS_VS_CLEAN: u64 = 0b10 << 9;
const SSTATUS_VS_DIRTY: u64 = 0b11 << 9;

// `UserContext.x` indices (`x[i]` corresponds to architectural register `x(i+1)`).
const REG_SP: usize = 1; // x2 (sp)
const REG_A0: usize = 9; // x10 (a0)
const REG_A1: usize = 10; // x11 (a1)
const REG_A2: usize = 11; // x12 (a2)

// RISC-V synchronous `scause` exception codes from U-mode.
const SCAUSE_ILLEGAL_INST: u64 = 2;
const SCAUSE_ECALL_U: u64 = 8;
const SCAUSE_INST_PAGE_FAULT: u64 = 12;
const SCAUSE_LOAD_PAGE_FAULT: u64 = 13;
const SCAUSE_STORE_PAGE_FAULT: u64 = 15;

/// Fixed-layout RVV vector CSR snapshot passed to assembly save/restore helpers.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct RvvCsrs {
    vstart: u64,
    vxsat: u64,
    vxrm: u64,
    vcsr: u64,
    vl: u64,
    vtype: u64,
}

const _: () = {
    assert!(offset_of!(RvvCsrs, vstart) == 0);
    assert!(offset_of!(RvvCsrs, vxsat) == 8);
    assert!(offset_of!(RvvCsrs, vxrm) == 16);
    assert!(offset_of!(RvvCsrs, vcsr) == 24);
    assert!(offset_of!(RvvCsrs, vl) == 32);
    assert!(offset_of!(RvvCsrs, vtype) == 40);
    assert!(size_of::<RvvCsrs>() == 48);
};

/// Lazily heap-allocated RISC-V Vector (`V`) register file and CSR state (`32 * vlenb` bytes).
#[derive(Clone, Debug)]
pub struct RvvState {
    pub vstart: u64,
    pub vxsat: u64,
    pub vxrm: u64,
    pub vcsr: u64,
    pub vl: u64,
    pub vtype: u64,
    pub vlenb: usize,
    pub vregs: Vec<u8>,
}

impl RvvState {
    fn new_zeroed(vlenb: usize) -> Self {
        Self {
            vstart: 0,
            vxsat: 0,
            vxrm: 0,
            vcsr: 0,
            vl: 0,
            vtype: 0,
            vlenb,
            vregs: vec![0u8; 32 * vlenb],
        }
    }

    #[inline]
    fn csrs(&self) -> RvvCsrs {
        RvvCsrs {
            vstart: self.vstart,
            vxsat: self.vxsat,
            vxrm: self.vxrm,
            vcsr: self.vcsr,
            vl: self.vl,
            vtype: self.vtype,
        }
    }

    #[inline]
    fn set_csrs(&mut self, csrs: RvvCsrs) {
        self.vstart = csrs.vstart;
        self.vxsat = csrs.vxsat;
        self.vxrm = csrs.vxrm;
        self.vcsr = csrs.vcsr;
        self.vl = csrs.vl;
        self.vtype = csrs.vtype;
    }
}

/// Full RV64D (+ lazy RVV) U-mode architectural register context saved/restored across `sret` and traps.
#[repr(C, align(8))]
#[derive(Clone, Debug)]
pub struct UserContext {
    /// General-purpose registers `x1..x31` (`x[0] = x1/ra`, `x[1] = x2/sp`, ..., `x[30] = x31/t6`).
    pub x: [u64; 31],
    pub sepc: u64,
    pub sstatus: u64,
    /// Floating-point control and status register (`fcsr`).
    pub fcsr: u64,
    /// RV64D double-precision floating-point registers `f0..f31`.
    pub f: [u64; 32],
    /// Lazily allocated RVV state (`None` for non-RVV VCores — zero extra footprint).
    pub rvv_state: Option<Box<RvvState>>,
}

const _: () = {
    assert!(offset_of!(UserContext, x) == 0);
    assert!(offset_of!(UserContext, sepc) == 248);
    assert!(offset_of!(UserContext, sstatus) == 256);
    assert!(offset_of!(UserContext, fcsr) == 264);
    assert!(offset_of!(UserContext, f) == 272);
    assert!(offset_of!(UserContext, rvv_state) == 528);
    assert!(size_of::<UserContext>() == 536);
};

impl UserContext {
    /// Creates an initial U-mode context with `a0 (x10) = arg0`, `sp (x2) = stack_top_va`,
    /// `sepc = entry_va`, `sstatus = (1 << 5)` (`SPIE=1, FS=Off, VS=Off, SPP=0, SUM=0`),
    /// and zeroed RV64D FP state (`f0..f31`, `fcsr`) for lazy FPU/RVV activation on first use.
    pub const fn new(entry_va: u64, stack_top_va: u64, arg0: u64) -> Self {
        let mut x = [0u64; 31];
        x[REG_SP] = stack_top_va;
        x[REG_A0] = arg0;
        Self {
            x,
            sepc: entry_va,
            sstatus: SSTATUS_SPIE,
            fcsr: 0,
            f: [0u64; 32],
            rvv_state: None,
        }
    }

    /// Copies only the integer GPR and trap CSR fields from `src`, skipping the
    /// 264-byte RV64D FP register file (`fcsr` + `f0..f31`) and lazy RVV state.
    #[inline]
    pub fn copy_non_fpu_from(&mut self, src: &Self) {
        self.x = src.x;
        self.sepc = src.sepc;
        self.sstatus = src.sstatus;
    }

    /// Commits `src` back into `self` after `run_user` returns. Because RISC-V S-mode never
    /// executes FP or RVV instructions, live FP/RVV state stays in hardware until switch-out flush;
    /// if `run_user` lazily allocated `src.rvv_state` for the first time, transfer ownership to
    /// `self` so `flush_fpu_on_switch_out` can save hardware vector registers directly into it.
    #[inline]
    pub fn commit_from_run(&mut self, src: &mut Self, _fpu_in_hw: bool) {
        self.copy_non_fpu_from(src);
        if self.rvv_state.is_none() && src.rvv_state.is_some() {
            self.rvv_state = src.rvv_state.take();
        }
    }

    /// Sets the `ring_enter` return value delivered to U-mode in `a0` (`x10`).
    #[inline]
    pub fn set_return(&mut self, value: i64) {
        self.x[REG_A0] = value as u64;
    }

    /// Sets the hardware TLS base register (`tp` / `x4`) for this VCore.
    #[inline]
    pub fn set_tls(&mut self, tls_base: u64) {
        self.x[3] = tls_base;
    }

    /// Sets the user stack pointer (`sp` / `x2`) for this VCore.
    #[inline]
    pub fn set_sp(&mut self, sp: u64) {
        self.x[REG_SP] = sp;
    }

    /// Sets secondary entry arguments (`a1`, `a2`) passed to a newly spawned VCore entry point.
    #[inline]
    pub fn set_extra_args(&mut self, arg1: u64, arg2: u64) {
        self.x[REG_A1] = arg1;
        self.x[REG_A2] = arg2;
    }

    /// Returns the saved U-mode stack pointer (`x2`/`sp`).
    #[inline]
    pub const fn sp(&self) -> u64 {
        self.x[REG_SP]
    }

    /// Returns the saved U-mode frame pointer (`x8`/`s0`/`fp`).
    #[inline]
    pub const fn fp(&self) -> u64 {
        self.x[7]
    }

    /// Returns the saved U-mode return address (`x1`/`ra`).
    #[inline]
    pub const fn lr(&self) -> u64 {
        self.x[0]
    }

    /// Prints saved U-mode registers on fatal fault.
    pub fn dump_fault_regs(&self) {
        crate::kprintln!(
            "[FAULT] TP={:#x} SSTATUS={:#x}",
            self.x[3],
            self.sstatus
        );
        crate::kprintln!(
            "[FAULT] a0={:#x} a1={:#x} a2={:#x}",
            self.x[9],
            self.x[10],
            self.x[11]
        );
        crate::kprintln!(
            "[FAULT] a3={:#x} a4={:#x} a5={:#x}",
            self.x[12],
            self.x[13],
            self.x[14]
        );
        crate::kprintln!(
            "[FAULT] a6={:#x} a7={:#x} s1={:#x}",
            self.x[15],
            self.x[16],
            self.x[8]
        );
        crate::kprintln!(
            "[FAULT] t0={:#x} t1={:#x} t2={:#x}",
            self.x[4],
            self.x[5],
            self.x[6]
        );
    }
}

/// Decodes RISC-V `scause` into a concise page-fault reason string.
pub fn decode_page_fault_reason(esr: u64, is_write: bool, is_exec: bool) -> (&'static str, &'static str) {
    let access = if is_exec {
        "insn fetch"
    } else if is_write {
        "data write"
    } else {
        "data read"
    };
    let detail = match esr {
        12 => "insn page fault",
        13 => "load page fault",
        15 => "store/AMO page fault",
        _ => "page fault",
    };
    (access, detail)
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

    // Load user sepc and sstatus (enforcing SPP=0, SUM=0, SIE=0 while honoring ctx.sstatus.FS/VS).
    "ld t0, 248(a0)",
    "ld t1, 256(a0)",
    "li t2, (1 << 8) | (1 << 18) | (1 << 1)",
    "not t2, t2",
    "and t1, t1, t2",
    "csrw sepc, t0",
    "csrw sstatus, t1",

    // Restore all U-mode GPRs x1..x31 from ctx (a0), loading a0 (x10) last.
    // FP registers f0..f31 / fcsr are NOT touched on syscall entry/exit (lazy FPU).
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

    // Save user sepc and sstatus (preserving hardware-updated FS Dirty bit) into ctx.
    // FP registers f0..f31 / fcsr remain untouched in hardware until VCore switch-out.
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

    // Lazy FPU restore helper: loads ctx.fcsr and f0..f31 into hardware registers.
    ".balign 4",
    ".global cairn_rv_fpu_restore",
    "cairn_rv_fpu_restore:",
    "li t0, 3 << 13",
    "csrs sstatus, t0",
    "ld t1, 264(a0)",
    "fscsr t1",
    "fld f0,  272(a0)",
    "fld f1,  280(a0)",
    "fld f2,  288(a0)",
    "fld f3,  296(a0)",
    "fld f4,  304(a0)",
    "fld f5,  312(a0)",
    "fld f6,  320(a0)",
    "fld f7,  328(a0)",
    "fld f8,  336(a0)",
    "fld f9,  344(a0)",
    "fld f10, 352(a0)",
    "fld f11, 360(a0)",
    "fld f12, 368(a0)",
    "fld f13, 376(a0)",
    "fld f14, 384(a0)",
    "fld f15, 392(a0)",
    "fld f16, 400(a0)",
    "fld f17, 408(a0)",
    "fld f18, 416(a0)",
    "fld f19, 424(a0)",
    "fld f20, 432(a0)",
    "fld f21, 440(a0)",
    "fld f22, 448(a0)",
    "fld f23, 456(a0)",
    "fld f24, 464(a0)",
    "fld f25, 472(a0)",
    "fld f26, 480(a0)",
    "fld f27, 488(a0)",
    "fld f28, 496(a0)",
    "fld f29, 504(a0)",
    "fld f30, 512(a0)",
    "fld f31, 520(a0)",
    "csrc sstatus, t0",
    "ret",

    // Lazy FPU save helper: saves hardware fcsr and f0..f31 into ctx on VCore switch-out.
    ".balign 4",
    ".global cairn_rv_fpu_save",
    "cairn_rv_fpu_save:",
    "li t0, 3 << 13",
    "csrs sstatus, t0",
    "frcsr t1",
    "sd t1, 264(a0)",
    "fsd f0,  272(a0)",
    "fsd f1,  280(a0)",
    "fsd f2,  288(a0)",
    "fsd f3,  296(a0)",
    "fsd f4,  304(a0)",
    "fsd f5,  312(a0)",
    "fsd f6,  320(a0)",
    "fsd f7,  328(a0)",
    "fsd f8,  336(a0)",
    "fsd f9,  344(a0)",
    "fsd f10, 352(a0)",
    "fsd f11, 360(a0)",
    "fsd f12, 368(a0)",
    "fsd f13, 376(a0)",
    "fsd f14, 384(a0)",
    "fsd f15, 392(a0)",
    "fsd f16, 400(a0)",
    "fsd f17, 408(a0)",
    "fsd f18, 416(a0)",
    "fsd f19, 424(a0)",
    "fsd f20, 432(a0)",
    "fsd f21, 440(a0)",
    "fsd f22, 448(a0)",
    "fsd f23, 456(a0)",
    "fsd f24, 464(a0)",
    "fsd f25, 472(a0)",
    "fsd f26, 480(a0)",
    "fsd f27, 488(a0)",
    "fsd f28, 496(a0)",
    "fsd f29, 504(a0)",
    "fsd f30, 512(a0)",
    "fsd f31, 520(a0)",
    "csrc sstatus, t0",
    "ret",

    // Lazy RVV restore helper: loads v0..v31 and vector CSRs (a0 = vregs, a1 = vlenb, a2 = csrs).
    ".balign 4",
    ".global cairn_rv_rvv_restore",
    "cairn_rv_rvv_restore:",
    ".option push",
    ".option arch, +v",
    "li t0, 3 << 9",
    "csrs sstatus, t0",
    "csrw 0x008, zero",
    "slli t1, a1, 3",
    "vl8re8.v v0, (a0)",
    "add a0, a0, t1",
    "vl8re8.v v8, (a0)",
    "add a0, a0, t1",
    "vl8re8.v v16, (a0)",
    "add a0, a0, t1",
    "vl8re8.v v24, (a0)",
    "ld t5, 32(a2)",
    "ld t6, 40(a2)",
    "vsetvl t1, t5, t6",
    "ld t4, 24(a2)",
    "csrw 0x00F, t4",
    "ld t1, 0(a2)",
    "csrw 0x008, t1",
    "csrc sstatus, t0",
    ".option pop",
    "ret",

    // Lazy RVV save helper: saves hardware v0..v31 and vector CSRs (a0 = vregs, a1 = vlenb, a2 = csrs).
    ".balign 4",
    ".global cairn_rv_rvv_save",
    "cairn_rv_rvv_save:",
    ".option push",
    ".option arch, +v",
    "li t0, 3 << 9",
    "csrs sstatus, t0",
    "csrr t1, 0x008",
    "csrr t2, 0x009",
    "csrr t3, 0x00A",
    "csrr t4, 0x00F",
    "csrr t5, 0xC20",
    "csrr t6, 0xC21",
    "sd t1,  0(a2)",
    "sd t2,  8(a2)",
    "sd t3, 16(a2)",
    "sd t4, 24(a2)",
    "sd t5, 32(a2)",
    "sd t6, 40(a2)",
    "csrw 0x008, zero",
    "slli t1, a1, 3",
    "vs8r.v v0, (a0)",
    "add a0, a0, t1",
    "vs8r.v v8, (a0)",
    "add a0, a0, t1",
    "vs8r.v v16, (a0)",
    "add a0, a0, t1",
    "vs8r.v v24, (a0)",
    "csrc sstatus, t0",
    ".option pop",
    "ret",
);

unsafe extern "C" {
    fn cairn_run_u_once(ctx: *mut u8);
    fn cairn_rv_fpu_restore(ctx: *const u8);
    fn cairn_rv_fpu_save(ctx: *mut u8);
    fn cairn_rv_rvv_restore(vregs: *const u8, vlenb: usize, csrs: *const RvvCsrs);
    fn cairn_rv_rvv_save(vregs: *mut u8, vlenb: usize, csrs: *mut RvvCsrs);
}

/// Returns `true` if `insn` (from `stval` on `SCAUSE_ILLEGAL_INST`) is a 32-bit RVV
/// instruction (`OP-V` `0x57`, vector load/store `0x07`/`0x27` with non-FP width
/// `0b000`/`0b101`/`0b110`/`0b111`, or a vector CSR access `0x008..=0x00A`/`0x00F`/`0xC20..=0xC22`).
#[inline]
fn is_rvv_instruction(insn: u32) -> bool {
    if (insn & 0x3) != 0x3 {
        return false;
    }
    let opcode = insn & 0x7F;
    let funct3 = (insn >> 12) & 0x7;
    match opcode {
        0x57 => true, // OP-V
        0x07 | 0x27 => matches!(funct3, 0 | 5 | 6 | 7), // Vector load/store (FP uses 1..=4)
        0x73 if matches!(funct3, 1 | 2 | 3 | 5 | 6 | 7) => {
            let csr = (insn >> 20) & 0xFFF;
            matches!(csr, 0x008 | 0x009 | 0x00A | 0x00F | 0xC20 | 0xC21 | 0xC22)
        }
        _ => false,
    }
}

/// Returns `true` if `insn` (from `stval` on `SCAUSE_ILLEGAL_INST`) is an RV64F/D/C FP instruction.
#[inline]
fn is_fp_instruction(insn: u32) -> bool {
    let low2 = insn & 0x3;
    if low2 != 0x3 {
        // 16-bit RVC double-precision loads/stores: C.FLD/C.FSD (Q0), C.FLDSP/C.FSDSP (Q2).
        let funct3 = (insn >> 13) & 0x7;
        return matches!(low2, 0b00 | 0b10) && matches!(funct3, 0b001 | 0b101);
    }
    let opcode = insn & 0x7F;
    let funct3 = (insn >> 12) & 0x7;
    match opcode {
        0x43 | 0x47 | 0x4B | 0x4F | 0x53 => true, // FMADD/FMSUB/FNMSUB/FNMADD/OP-FP
        0x07 | 0x27 => (1..=4).contains(&funct3), // FLH/FLW/FLD/FLQ & FSH/FSW/FSD/FSQ
        0x73 if matches!(funct3, 1 | 2 | 3 | 5 | 6 | 7) => {
            let csr = (insn >> 20) & 0xFFF;
            matches!(csr, 0x001 | 0x002 | 0x003) // fflags, frm, fcsr
        }
        _ => false,
    }
}

/// Flushes hardware-resident RV64D FP and RVV vector state into `ctx` on VCore switch-out
/// whenever `sstatus.FS == Dirty` or `sstatus.VS == Dirty`, then resets both `FS` and `VS`
/// to `Off` on this hart so state never leaks across domains.
#[inline]
pub unsafe fn flush_fpu_on_switch_out(ctx: &mut UserContext, fpu_in_hw: &mut bool) {
    if *fpu_in_hw {
        if (ctx.sstatus & SSTATUS_FS_MASK) == SSTATUS_FS_DIRTY {
            unsafe { cairn_rv_fpu_save((ctx as *mut UserContext).cast::<u8>()) };
        }
        if (ctx.sstatus & SSTATUS_VS_MASK) == SSTATUS_VS_DIRTY {
            if let Some(rvv) = ctx.rvv_state.as_deref_mut() {
                let mut csrs = RvvCsrs::default();
                unsafe {
                    cairn_rv_rvv_save(rvv.vregs.as_mut_ptr(), rvv.vlenb, &mut csrs);
                }
                rvv.set_csrs(csrs);
            }
        }
        ctx.sstatus &= !(SSTATUS_FS_MASK | SSTATUS_VS_MASK);
        unsafe {
            asm!(
                "csrc sstatus, {0}",
                in(reg) SSTATUS_FS_MASK | SSTATUS_VS_MASK,
                options(nomem, nostack)
            );
        }
        *fpu_in_hw = false;
    }
}

/// Discards hardware-resident RV64D FP and RVV vector state for a terminated VCore and
/// disables both `sstatus.FS` and `sstatus.VS`.
#[inline]
pub unsafe fn discard_fpu_on_switch_out(fpu_in_hw: &mut bool) {
    if *fpu_in_hw {
        unsafe {
            asm!(
                "csrc sstatus, {0}",
                in(reg) SSTATUS_FS_MASK | SSTATUS_VS_MASK,
                options(nomem, nostack)
            );
        }
        *fpu_in_hw = false;
    }
}

/// Runs U-mode once using `ctx` and returns the decoded [`UserExit`].
///
/// Implements lazy RV64F/D and RVV activation: U-mode starts with `sstatus.FS = Off` and
/// `sstatus.VS = Off` (`*fpu_in_hw == false`) and executes zero FP/vector saves or restores on
/// `ecall` (`ring_enter`) or IRQ traps.
/// - On the first U-mode FP instruction (`scause == 2`, `FS == Off`), restores `f0..f31`/`fcsr`,
///   marks `FS = Clean`, sets `*fpu_in_hw = true`, and resumes `sepc`.
/// - On the first U-mode RVV instruction (`scause == 2`, `RVV_VLENB > 0`, `VS == Off`, validated
///   by opcode/CSR decoding so true illegal instructions still fault), lazily allocates
///   `ctx.rvv_state`, loads `v0..v31` + vector CSRs, marks `VS = Clean`, sets `*fpu_in_hw = true`,
///   and resumes `sepc`.
///
/// # Safety
/// - The target [`super::vspace::VSpace`] must already be active in `satp`.
/// - `stvec` must point to `cairn_trap_vector` (installed by `early_init`).
/// - `ctx` must hold a valid U-mode context.
pub unsafe fn run_user(ctx: &mut UserContext, fpu_in_hw: &mut bool) -> UserExit {
    let vlenb = super::rvv_vlenb();
    if !*fpu_in_hw {
        ctx.sstatus &= !(SSTATUS_FS_MASK | SSTATUS_VS_MASK);
    }
    if vlenb == 0 {
        ctx.sstatus &= !SSTATUS_VS_MASK;
    }

    loop {
        let saved_sstatus: u64;
        let scause: u64;
        let stval: u64;

        unsafe {
            // Save sstatus and ensure S-mode SIE=0 while entering/returning from U-mode
            // so scause/stval cannot be clobbered before we read them.
            asm!("csrrci {0}, sstatus, 2", out(reg) saved_sstatus, options(nomem, nostack));
            cairn_run_u_once((ctx as *mut UserContext).cast::<u8>());
            asm!("csrr {0}, scause", out(reg) scause, options(nomem, nostack));
            asm!("csrr {0}, stval", out(reg) stval, options(nomem, nostack));
        }

        if scause == SCAUSE_ILLEGAL_INST {
            let insn = stval as u32;
            let fs_off = (ctx.sstatus & SSTATUS_FS_MASK) == 0;
            let vs_off = (ctx.sstatus & SSTATUS_VS_MASK) == 0;

            let rvv_insn = stval != 0 && is_rvv_instruction(insn);
            let fp_insn = stval != 0 && is_fp_instruction(insn);

            if vlenb > 0 && vs_off && rvv_insn {
                let rvv = ctx
                    .rvv_state
                    .get_or_insert_with(|| Box::new(RvvState::new_zeroed(vlenb)));
                let csrs = rvv.csrs();
                unsafe {
                    cairn_rv_rvv_restore(rvv.vregs.as_ptr(), rvv.vlenb, &csrs);
                }
                ctx.sstatus = (ctx.sstatus & !SSTATUS_VS_MASK) | SSTATUS_VS_CLEAN;
                *fpu_in_hw = true;
                if (saved_sstatus & SSTATUS_SIE) != 0 {
                    super::cpu::enable_interrupts();
                }
                continue;
            }

            // Lazy FPU activation: handles scalar FP instructions, vector-FP instructions
            // (which require both VS != Off and FS != Off), and implementations that report
            // stval == 0 on illegal-instruction traps.
            if fs_off && (fp_insn || (vlenb > 0 && !vs_off && rvv_insn) || stval == 0) {
                unsafe { cairn_rv_fpu_restore((ctx as *const UserContext).cast::<u8>()) };
                ctx.sstatus = (ctx.sstatus & !SSTATUS_FS_MASK) | SSTATUS_FS_CLEAN;
                *fpu_in_hw = true;
                if (saved_sstatus & SSTATUS_SIE) != 0 {
                    super::cpu::enable_interrupts();
                }
                continue;
            }

            // Fallback if hardware does not populate stval (stval == 0): after FP is active,
            // try RVV once when supported.
            if vlenb > 0 && vs_off && stval == 0 {
                let rvv = ctx
                    .rvv_state
                    .get_or_insert_with(|| Box::new(RvvState::new_zeroed(vlenb)));
                let csrs = rvv.csrs();
                unsafe {
                    cairn_rv_rvv_restore(rvv.vregs.as_ptr(), rvv.vlenb, &csrs);
                }
                ctx.sstatus = (ctx.sstatus & !SSTATUS_VS_MASK) | SSTATUS_VS_CLEAN;
                *fpu_in_hw = true;
                if (saved_sstatus & SSTATUS_SIE) != 0 {
                    super::cpu::enable_interrupts();
                }
                continue;
            }
        }

        let exit = if scause == super::trap::SCAUSE_SUPERVISOR_TIMER {
            super::trap::handle_timer_irq();
            UserExit::Irq
        } else if scause == super::trap::SCAUSE_SUPERVISOR_SOFTWARE {
            super::smp::handle_ipi();
            UserExit::Irq
        } else if scause == super::trap::SCAUSE_SUPERVISOR_EXTERNAL {
            super::trap::handle_external_irq();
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

        return exit;
    }
}
