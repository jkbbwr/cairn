#![allow(dead_code)]
//! x86_64 Ring-3 user-mode transition (`iretq`) and `syscall` (`ring_enter`) trap interface.
//!
//! Uses `iretq` uniformly for initial Ring-3 entry, `syscall` return, and IRQ preemption
//! resume so all 16 GPRs, `rip`, `rsp`, and `rflags` are preserved without `rcx`/`r11`
//! clobber hazards on asynchronous preemption.

use alloc::alloc::{Layout, alloc_zeroed};
use alloc::boxed::Box;
use core::arch::{asm, global_asm};
use core::mem::{align_of, offset_of, size_of};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use super::cpu::{
    EFER_NXE, EFER_SCE, IA32_CSTAR, IA32_EFER, IA32_FS_BASE, IA32_LSTAR, IA32_SFMASK, IA32_STAR,
    rdmsr, wrmsr,
};
pub use crate::arch::UserExit;

const TRAP_SYSCALL: u64 = 0;
const TRAP_IRQ: u64 = 1;
const TRAP_EXCEPTION: u64 = 2;

/// Device Not Available exception vector (`#NM`, lazy FPU/SIMD first-use trap).
const VEC_DEVICE_NOT_AVAILABLE: u64 = 7;
/// General Protection Fault exception vector (`#GP`).
const VEC_GENERAL_PROTECTION: u64 = 13;
/// Page fault exception vector (`#PF`).
const VEC_PAGE_FAULT: u64 = 14;
/// `#PF` error code bit 1: write access caused the fault.
const PF_ERR_WRITE: u64 = 1 << 1;
/// `#PF` error code bit 4: instruction fetch caused the fault.
const PF_ERR_EXEC: u64 = 1 << 4;

/// `RFLAGS` bits cleared by hardware on `syscall`: TF(8) | IF(9) | DF(10) | NT(14) | AC(18).
/// Clearing `AC` prevents Ring 3 from leaking `RFLAGS.AC = 1` across `syscall` when `CR4.SMAP` is active.
const SYSCALL_RFLAGS_MASK: u64 = 0x0004_4700;

/// Default IEEE-754 x87 FPU control word (`FCW`): all exceptions masked, 64-bit precision.
const DEFAULT_FCW: u16 = 0x037F;
/// Default IEEE-754 SSE `MXCSR`: all SIMD FP exceptions masked, round-to-nearest.
const DEFAULT_MXCSR: u32 = 0x1F80;

/// Kernel default `MXCSR` reloaded immediately after saving user SSE state.
#[used]
#[unsafe(no_mangle)]
static CAIRN_DEFAULT_MXCSR: u32 = DEFAULT_MXCSR;

/// `true` once `CR4.OSXSAVE` and `XCR0` have been enabled on the CPU so `xsave64`/`xrstor64`
/// save and restore extended AVX/AVX2/FMA YMM register state across Ring-3 transitions.
#[used]
#[unsafe(no_mangle)]
static XSAVE_ENABLED: AtomicBool = AtomicBool::new(false);

/// Active `XCR0` feature mask (`0xE7` when AVX-512F is enabled, `0x7` for x87|SSE|AVX,
/// or `0x3` for x87|SSE when AVX is absent).
#[used]
#[unsafe(no_mangle)]
static XSAVE_MASK: AtomicU64 = AtomicU64::new(0);

/// `true` once AVX-512F (`XCR0` bits `5|6|7`: opmask, `ZMM_Hi256`, `Hi16_ZMM`) is active.
static AVX512_ENABLED: AtomicBool = AtomicBool::new(false);

/// Active `XSAVE` save-area size in bytes reported by `CPUID.0Dh,0:EBX` (`832` baseline, up to `2688` with AVX-512).
static XSAVE_ACTIVE_SIZE: AtomicUsize = AtomicUsize::new(XSAVE_AREA_SIZE);

/// `true` once `CR4.PCIDE` (bit 17) has been enabled on CPUs advertising `CPUID.01h:ECX[17]`.
static PCID_ENABLED: AtomicBool = AtomicBool::new(false);

/// `true` when `CPUID.07h:EBX[10]` (`INVPCID`) is present alongside `PCID`.
static INVPCID_ENABLED: AtomicBool = AtomicBool::new(false);

/// `true` once `CR4.SMAP` (bit 21) has been enabled on CPUs advertising `CPUID.07h:EBX[20]`.
#[used]
#[unsafe(no_mangle)]
static SMAP_ENABLED: AtomicBool = AtomicBool::new(false);

/// Size of the baseline 64-byte-aligned XSAVE buffer: 512B legacy FXSAVE + 64B XSAVE header + 256B YMM_Hi128.
const XSAVE_AREA_SIZE: usize = 832;
/// Maximum 64-byte-aligned XSAVE buffer size for AVX-512 (`XCR0 = 0xE7`: opmask + ZMM_Hi256 + Hi16_ZMM).
const XSAVE_AVX512_AREA_SIZE: usize = 2688;
/// `XCR0` mask enabling x87 (0) | SSE (1) | AVX (2) | opmask (5) | ZMM_Hi256 (6) | Hi16_ZMM (7).
const XCR0_AVX512_MASK: u64 = 0xE7;

/// Returns `true` if `XSAVE`/`XRSTOR` is enabled on this machine.
#[inline]
pub fn is_xsave_enabled() -> bool {
    XSAVE_ENABLED.load(Ordering::Acquire)
}

/// Returns the active `XCR0` feature mask configured for `XSAVE`/`XRSTOR` (0 if disabled).
#[inline]
pub fn xsave_mask() -> u64 {
    XSAVE_MASK.load(Ordering::Acquire)
}

/// Returns `true` if AVX-512 (`XCR0` bits `5..=7`, up to 2688-byte `XSAVE` area) is active.
#[inline]
pub fn is_avx512_enabled() -> bool {
    AVX512_ENABLED.load(Ordering::Acquire)
}

/// Returns the active `XSAVE` save-area size in bytes (`832` baseline, up to `2688` with AVX-512).
#[inline]
pub fn xsave_active_size() -> usize {
    XSAVE_ACTIVE_SIZE.load(Ordering::Acquire)
}

/// 64-byte-aligned 2688-byte `XSAVE` save area lazily heap-allocated ONLY when AVX-512 is active.
#[repr(C, align(64))]
#[derive(Clone, Debug)]
pub struct Avx512XsaveArea(pub [u8; XSAVE_AVX512_AREA_SIZE]);

impl Avx512XsaveArea {
    fn new_boxed() -> Box<Self> {
        let layout = Layout::new::<Self>();
        let raw = unsafe { alloc_zeroed(layout) as *mut Self };
        assert!(!raw.is_null(), "OOM allocating AVX-512 XSAVE area");
        let mut boxed = unsafe { Box::from_raw(raw) };
        let fcw = DEFAULT_FCW.to_le_bytes();
        boxed.0[0] = fcw[0];
        boxed.0[1] = fcw[1];
        let mxcsr = DEFAULT_MXCSR.to_le_bytes();
        boxed.0[24] = mxcsr[0];
        boxed.0[25] = mxcsr[1];
        boxed.0[26] = mxcsr[2];
        boxed.0[27] = mxcsr[3];
        // XSTATE_BV = x87 | SSE so `xrstor64` loads FCW/MXCSR and zeroes YMM/ZMM/opmask cleanly.
        boxed.0[512] = 0x03;
        boxed
    }
}

/// Returns `true` if `CR4.PCIDE` (Process-Context Identifiers) is enabled.
#[inline]
pub fn is_pcid_enabled() -> bool {
    PCID_ENABLED.load(Ordering::Acquire)
}

/// Returns `true` if the `INVPCID` instruction is supported alongside `CR4.PCIDE`.
#[inline]
pub fn is_invpcid_enabled() -> bool {
    INVPCID_ENABLED.load(Ordering::Acquire)
}

/// Returns `true` if `CR4.SMAP` (Supervisor Mode Access Prevention) is enabled.
#[inline]
pub fn is_smap_enabled() -> bool {
    SMAP_ENABLED.load(Ordering::Acquire)
}

/// Temporarily sets `RFLAGS.AC` (`stac`) when `CR4.SMAP` is enabled so explicit kernel
/// user-memory copies succeed without faulting; no-op when SMAP is unavailable (avoids `#UD`).
#[inline]
pub unsafe fn stac() {
    if is_smap_enabled() {
        unsafe {
            asm!("stac", options(nomem, nostack));
        }
    }
}

/// Clears `RFLAGS.AC` (`clac`) when `CR4.SMAP` is enabled to re-arm SMAP protection;
/// no-op when SMAP is unavailable (avoids `#UD`).
#[inline]
pub unsafe fn clac() {
    if is_smap_enabled() {
        unsafe {
            asm!("clac", options(nomem, nostack));
        }
    }
}

/// Executes `f` with `stac`/`clac` bracketing when `CR4.SMAP` is active.
///
/// Note: Cairn's kernel normally accesses user pages through supervisor-only HHDM
/// (`vspace.translate(va)` -> `frame::phys_to_virt(pa)`), so direct user-VA access is
/// never performed without explicitly entering this guard.
#[inline]
pub unsafe fn with_user_access<R>(f: impl FnOnce() -> R) -> R {
    unsafe { stac() };
    let res = f();
    unsafe { clac() };
    res
}

/// Full Ring-3 x86_64 architectural register context saved/restored across `iretq`,
/// `syscall`, and Ring-3 interrupts/exceptions, including `IA32_FS_BASE` TLS and
/// an 832-byte 64-byte-aligned `xsave64`/`xrstor64` (or `fxsave64`/`fxrstor64`)
/// x87/MMX/SSE/AVX/AVX2/FMA state save area.
#[repr(C, align(64))]
#[derive(Clone, Debug)]
pub struct UserContext {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
    pub trap_vector: u64,
    pub trap_error: u64,
    pub trap_cr2: u64,
    pub fs_base: u64,
    pub _pad_xsave: [u64; 2],
    pub xsave: [u8; XSAVE_AREA_SIZE],
    /// Lazily heap-allocated 2688 B 64-byte-aligned `XSAVE` area used ONLY when AVX-512 is active.
    pub xsave_ext: Option<Box<Avx512XsaveArea>>,
}

const _: () = {
    assert!(offset_of!(UserContext, rax) == 0);
    assert!(offset_of!(UserContext, rbx) == 8);
    assert!(offset_of!(UserContext, rcx) == 16);
    assert!(offset_of!(UserContext, rdx) == 24);
    assert!(offset_of!(UserContext, rsi) == 32);
    assert!(offset_of!(UserContext, rdi) == 40);
    assert!(offset_of!(UserContext, rbp) == 48);
    assert!(offset_of!(UserContext, r8) == 56);
    assert!(offset_of!(UserContext, r9) == 64);
    assert!(offset_of!(UserContext, r10) == 72);
    assert!(offset_of!(UserContext, r11) == 80);
    assert!(offset_of!(UserContext, r12) == 88);
    assert!(offset_of!(UserContext, r13) == 96);
    assert!(offset_of!(UserContext, r14) == 104);
    assert!(offset_of!(UserContext, r15) == 112);
    assert!(offset_of!(UserContext, rip) == 120);
    assert!(offset_of!(UserContext, rsp) == 128);
    assert!(offset_of!(UserContext, rflags) == 136);
    assert!(offset_of!(UserContext, trap_vector) == 144);
    assert!(offset_of!(UserContext, trap_error) == 152);
    assert!(offset_of!(UserContext, trap_cr2) == 160);
    assert!(offset_of!(UserContext, fs_base) == 168);
    assert!(offset_of!(UserContext, _pad_xsave) == 176);
    assert!(offset_of!(UserContext, xsave) == 192);
    assert!(offset_of!(UserContext, xsave) % 64 == 0);
    assert!(offset_of!(UserContext, xsave_ext) == 1024);
    assert!(align_of::<UserContext>() == 64);
    assert!(size_of::<UserContext>() == 1088);
};

impl UserContext {
    /// Creates an initial Ring-3 context with `IF=1` (`rflags = 0x202`), `arg0` in `rdi`,
    /// clean IEEE-754 x87/SSE/AVX state (`FCW = 0x037F`, `MXCSR = 0x1F80`, `XSTATE_BV = 0x3`),
    /// zero `fs_base`, and `rsp` positioned at `(stack_top_va & !0xF) - 8` so
    /// `extern "C" fn _start` observes SysV x86_64 function-entry stack alignment (`rsp % 16 == 8`).
    pub const fn new(entry_va: u64, stack_top_va: u64, arg0: u64) -> Self {
        let aligned_rsp = (stack_top_va & !0xFu64).saturating_sub(8);
        let mut xsave = [0u8; XSAVE_AREA_SIZE];
        let fcw = DEFAULT_FCW.to_le_bytes();
        xsave[0] = fcw[0];
        xsave[1] = fcw[1];
        let mxcsr = DEFAULT_MXCSR.to_le_bytes();
        xsave[24] = mxcsr[0];
        xsave[25] = mxcsr[1];
        xsave[26] = mxcsr[2];
        xsave[27] = mxcsr[3];
        // XSAVE header XSTATE_BV (offset 512): mark x87 | SSE initialized so `xrstor64`
        // loads FCW/MXCSR from the legacy region and zeroes YMM_Hi128 cleanly.
        xsave[512] = 0x03;
        Self {
            rax: 0,
            rbx: 0,
            rcx: 0,
            rdx: 0,
            rsi: 0,
            rdi: arg0,
            rbp: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rip: entry_va,
            rsp: aligned_rsp,
            rflags: 0x0202,
            trap_vector: 0,
            trap_error: 0,
            trap_cr2: 0,
            fs_base: 0,
            _pad_xsave: [0; 2],
            xsave,
            xsave_ext: None,
        }
    }

    /// Copies only the integer GPR, control, trap, and `fs_base` fields from `src`,
    /// skipping the 832-byte `xsave` buffer.
    #[inline]
    pub fn copy_non_fpu_from(&mut self, src: &Self) {
        self.rax = src.rax;
        self.rbx = src.rbx;
        self.rcx = src.rcx;
        self.rdx = src.rdx;
        self.rsi = src.rsi;
        self.rdi = src.rdi;
        self.rbp = src.rbp;
        self.r8 = src.r8;
        self.r9 = src.r9;
        self.r10 = src.r10;
        self.r11 = src.r11;
        self.r12 = src.r12;
        self.r13 = src.r13;
        self.r14 = src.r14;
        self.r15 = src.r15;
        self.rip = src.rip;
        self.rsp = src.rsp;
        self.rflags = src.rflags;
        self.trap_vector = src.trap_vector;
        self.trap_error = src.trap_error;
        self.trap_cr2 = src.trap_cr2;
        self.fs_base = src.fs_base;
    }

    /// Commits `src` back into `self` after `run_user` returns. Because Ring-0 kernel code
    /// is soft-float (`-mmx,-sse,-sse2`), live FPU/SIMD state stays in hardware until switch-out;
    /// transfer ownership of any lazily allocated AVX-512 `xsave_ext` buffer so switch-out flush
    /// writes directly into `self`.
    #[inline]
    pub fn commit_from_run(&mut self, src: &mut Self, _fpu_in_hw: bool) {
        self.copy_non_fpu_from(src);
        if self.xsave_ext.is_none() && src.xsave_ext.is_some() {
            self.xsave_ext = src.xsave_ext.take();
        }
    }

    /// Sets the `ring_enter` return value delivered to Ring 3 in `rax`.
    #[inline]
    pub fn set_return(&mut self, value: i64) {
        self.rax = value as u64;
    }

    /// Sets the hardware TLS base register (`IA32_FS_BASE`) for this VCore.
    #[inline]
    pub fn set_tls(&mut self, tls_base: u64) {
        self.fs_base = tls_base;
    }

    /// Sets the user stack pointer (`RSP`) for this VCore.
    #[inline]
    pub fn set_sp(&mut self, sp: u64) {
        self.rsp = sp;
    }

    /// Sets secondary entry arguments (`rsi`, `rdx`) passed to a newly spawned VCore entry point.
    #[inline]
    pub fn set_extra_args(&mut self, arg1: u64, arg2: u64) {
        self.rsi = arg1;
        self.rdx = arg2;
    }

    /// Returns the saved Ring-3 stack pointer (`rsp`).
    #[inline]
    pub const fn sp(&self) -> u64 {
        self.rsp
    }

    /// Returns the saved Ring-3 frame pointer (`rbp`).
    #[inline]
    pub const fn fp(&self) -> u64 {
        self.rbp
    }

    /// Returns `0` on x86_64 (no architectural link register; return addresses live on stack).
    #[inline]
    pub const fn lr(&self) -> u64 {
        0
    }

    /// Prints saved Ring-3 registers on fatal fault.
    pub fn dump_fault_regs(&self) {
        crate::kprintln!(
            "[FAULT] FS={:#x} RFLAGS={:#x}",
            self.fs_base,
            self.rflags
        );
        crate::kprintln!(
            "[FAULT] rax={:#x} rbx={:#x} rcx={:#x}",
            self.rax,
            self.rbx,
            self.rcx
        );
        crate::kprintln!(
            "[FAULT] rdx={:#x} rsi={:#x} rdi={:#x}",
            self.rdx,
            self.rsi,
            self.rdi
        );
        crate::kprintln!(
            "[FAULT] r8={:#x} r9={:#x} r10={:#x}",
            self.r8,
            self.r9,
            self.r10
        );
        crate::kprintln!(
            "[FAULT] r12={:#x} r13={:#x} r14={:#x}",
            self.r12,
            self.r13,
            self.r14
        );
    }
}

/// Decodes x86_64 `#PF` error-code bits into a concise page-fault reason string.
pub fn decode_page_fault_reason(esr: u64, is_write: bool, is_exec: bool) -> (&'static str, &'static str) {
    let access = if is_exec {
        "insn fetch"
    } else if is_write {
        "data write"
    } else {
        "data read"
    };
    let detail = if (esr & (1 << 3)) != 0 {
        "reserved PTE bit"
    } else if (esr & 1) == 0 {
        "not-present (unmapped)"
    } else {
        "protection violation"
    };
    (access, detail)
}

/// Ensures x87/SSE/FXSR is enabled on the calling CPU (`CR0`: clear `EM[2]` & `TS[3]`,
/// set `MP[1]`; `CR4`: set `OSFXSR[9]` & `OSXMMEXCPT[10]`, clear `TSD[2]` so Ring 3
/// can execute `rdtsc` when vDSO direct counter mode is active).
#[inline]
pub fn ensure_fpu_enabled() {
    const CR0_MP: u64 = 1 << 1;
    const CR0_EM: u64 = 1 << 2;
    const CR0_TS: u64 = 1 << 3;
    const CR4_TSD: u64 = 1 << 2;
    const CR4_OSFXSR: u64 = 1 << 9;
    const CR4_OSXMMEXCPT: u64 = 1 << 10;

    unsafe {
        let cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        let next_cr0 = (cr0 & !(CR0_EM | CR0_TS)) | CR0_MP;
        if next_cr0 != cr0 {
            asm!("mov cr0, {}", in(reg) next_cr0, options(nomem, nostack, preserves_flags));
        }

        let cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        let next_cr4 = (cr4 | CR4_OSFXSR | CR4_OSXMMEXCPT) & !CR4_TSD;
        if next_cr4 != cr4 {
            asm!("mov cr4, {}", in(reg) next_cr4, options(nomem, nostack, preserves_flags));
        }
    }
}

/// Sets `CR0.TS` (bit 3) so any Ring-3 FPU/MMX/SSE/AVX instruction traps with `#NM` (vector 7).
#[inline]
pub fn set_cr0_ts() {
    const CR0_TS: u64 = 1 << 3;
    unsafe {
        let cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        if (cr0 & CR0_TS) == 0 {
            asm!("mov cr0, {}", in(reg) cr0 | CR0_TS, options(nomem, nostack, preserves_flags));
        }
    }
}

/// Clears `CR0.TS` (bit 3) via `clts` so FPU/SSE/AVX instructions execute without `#NM`.
#[inline]
pub fn clear_cr0_ts() {
    unsafe {
        asm!("clts", options(nomem, nostack, preserves_flags));
    }
}

/// Enables FPU/SSE, `CR4.OSXSAVE` + `XCR0` (`xsetbv`, up to `0x7` for x87|SSE|AVX),
/// `CR4.PCIDE` (when `CPUID.01h:ECX[17]` is present), `CR4.SMEP` (`CPUID.07h:EBX[7]`),
/// and `CR4.SMAP` (`CPUID.07h:EBX[20]`) on the calling CPU (BSP and APs).
pub fn init_cpu_features() {
    const CR4_PCIDE: u64 = 1 << 17;
    const CR4_OSXSAVE: u64 = 1 << 18;
    const CR4_SMEP: u64 = 1 << 20;
    const CR4_SMAP: u64 = 1 << 21;

    ensure_fpu_enabled();

    let (max_leaf, _, _, _) = super::smp::cpuid(0, 0);
    let (_, _, ecx1, _) = super::smp::cpuid(1, 0);

    // Enable XSAVE / AVX when CPUID.01h ECX bit 26 (XSAVE) is present.
    if (ecx1 & (1 << 26)) != 0 {
        unsafe {
            let cr4: u64;
            asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
            if (cr4 & CR4_OSXSAVE) == 0 {
                asm!("mov cr4, {}", in(reg) cr4 | CR4_OSXSAVE, options(nomem, nostack, preserves_flags));
            }
        }

        let supported_xcr0 = if max_leaf >= 0x0D {
            let (eax_d, _, _, edx_d) = super::smp::cpuid(0x0D, 0);
            (eax_d as u64) | ((edx_d as u64) << 32)
        } else {
            0x3
        };

        let want_avx = (ecx1 & (1 << 28)) != 0;
        let has_avx512f = if max_leaf >= 7 {
            let (_, ebx7, _, _) = super::smp::cpuid(7, 0);
            (ebx7 & (1 << 16)) != 0
        } else {
            false
        };

        let want_avx512 =
            want_avx && has_avx512f && (supported_xcr0 & XCR0_AVX512_MASK) == XCR0_AVX512_MASK;
        let desired_xcr0 = if want_avx512 {
            XCR0_AVX512_MASK
        } else if want_avx {
            0x7u64
        } else {
            0x3u64
        };
        let mut xcr0 = desired_xcr0 & supported_xcr0;
        let mut avx512_active = false;
        let mut active_size = XSAVE_AREA_SIZE;

        if (xcr0 & 0x3) == 0x3 {
            unsafe {
                asm!(
                    "xsetbv",
                    in("ecx") 0u32,
                    in("eax") xcr0 as u32,
                    in("edx") (xcr0 >> 32) as u32,
                    options(nomem, nostack, preserves_flags)
                );
            }
            if max_leaf >= 0x0D {
                let (_, ebx_d, _, _) = super::smp::cpuid(0x0D, 0);
                let sz = ebx_d as usize;
                if (xcr0 & XCR0_AVX512_MASK) == XCR0_AVX512_MASK {
                    if sz <= XSAVE_AVX512_AREA_SIZE {
                        avx512_active = true;
                        active_size = sz.max(XSAVE_AREA_SIZE);
                    } else {
                        // Fall back to AVX (0x7) if AVX-512 XSAVE area exceeds 2688 bytes.
                        xcr0 = 0x7u64 & supported_xcr0;
                        unsafe {
                            asm!(
                                "xsetbv",
                                in("ecx") 0u32,
                                in("eax") xcr0 as u32,
                                in("edx") 0u32,
                                options(nomem, nostack, preserves_flags)
                            );
                        }
                        let (_, ebx_fb, _, _) = super::smp::cpuid(0x0D, 0);
                        if (ebx_fb as usize) > XSAVE_AREA_SIZE && xcr0 != 0x3 {
                            xcr0 = 0x3;
                            unsafe {
                                asm!(
                                    "xsetbv",
                                    in("ecx") 0u32,
                                    in("eax") xcr0 as u32,
                                    in("edx") 0u32,
                                    options(nomem, nostack, preserves_flags)
                                );
                            }
                        }
                    }
                } else if sz > XSAVE_AREA_SIZE && xcr0 != 0x3 {
                    xcr0 = 0x3;
                    unsafe {
                        asm!(
                            "xsetbv",
                            in("ecx") 0u32,
                            in("eax") xcr0 as u32,
                            in("edx") 0u32,
                            options(nomem, nostack, preserves_flags)
                        );
                    }
                }
            }
            XSAVE_MASK.store(xcr0, Ordering::Release);
            XSAVE_ACTIVE_SIZE.store(active_size, Ordering::Release);
            AVX512_ENABLED.store(avx512_active, Ordering::Release);
            XSAVE_ENABLED.store(true, Ordering::Release);
        }
    }

    // Enable Process-Context Identifiers (`CR4.PCIDE`, bit 17) when `CPUID.01h:ECX[17]` is present.
    // Architecture requires `CR3[11:0] == 0` when transitioning `CR4.PCIDE` from 0 -> 1.
    if (ecx1 & (1 << 17)) != 0 {
        unsafe {
            let cr4: u64;
            asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
            if (cr4 & CR4_PCIDE) == 0 {
                let cr3 = super::cpu::read_cr3();
                if (cr3 & 0xFFF) != 0 {
                    super::cpu::write_cr3(cr3 & !0xFFF);
                }
                asm!("mov cr4, {}", in(reg) cr4 | CR4_PCIDE, options(nomem, nostack, preserves_flags));
            }
        }
        PCID_ENABLED.store(true, Ordering::Release);
    }

    // Enable SMEP (`CR4.SMEP`, bit 20), SMAP (`CR4.SMAP`, bit 21), and probe INVPCID (`EBX[10]`).
    if max_leaf >= 7 {
        let (_, ebx7, _, _) = super::smp::cpuid(7, 0);
        let mut cr4_add = 0u64;
        if (ebx7 & (1 << 7)) != 0 {
            cr4_add |= CR4_SMEP;
        }
        if (ebx7 & (1 << 20)) != 0 {
            cr4_add |= CR4_SMAP;
            SMAP_ENABLED.store(true, Ordering::Release);
        }
        if (ebx7 & (1 << 10)) != 0 && is_pcid_enabled() {
            INVPCID_ENABLED.store(true, Ordering::Release);
        }
        if cr4_add != 0 {
            unsafe {
                let cr4: u64;
                asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
                if (cr4 & cr4_add) != cr4_add {
                    asm!("mov cr4, {}", in(reg) cr4 | cr4_add, options(nomem, nostack, preserves_flags));
                }
            }
        }
        if is_smap_enabled() {
            unsafe { clac() };
        }
    }
}

/// Configures `IA32_EFER`, `IA32_STAR`, `IA32_LSTAR`, `IA32_CSTAR`, and `IA32_SFMASK`
/// for 64-bit Ring-3 `syscall` transitions into `cairn_syscall_entry`.
pub fn init_syscall() {
    // GDT selectors:
    //   Kernel CS = 0x08, Kernel DS = 0x10 -> STAR[47:32] = 0x0008
    //   User DS = 0x18|3 (0x1B), User CS = 0x20|3 (0x23) -> STAR[63:48] = 0x0010
    //   (SYSRET loads CS = (STAR[63:48] + 16) | 3 = 0x23, SS = (STAR[63:48] + 8) | 3 = 0x1B)
    let star: u64 = (0x0010u64 << 48) | (0x0008u64 << 32);
    let lstar: u64 = cairn_syscall_entry as *const () as u64;

    unsafe {
        let efer = rdmsr(IA32_EFER);
        wrmsr(IA32_EFER, efer | EFER_SCE | EFER_NXE);
        wrmsr(IA32_STAR, star);
        wrmsr(IA32_LSTAR, lstar);
        wrmsr(IA32_CSTAR, 0);
        wrmsr(IA32_SFMASK, SYSCALL_RFLAGS_MASK);
    }
}

global_asm!(
    ".section .text, \"ax\"",
    // extern "C" fn cairn_run_user_once(ctx: *mut UserContext) -> u64
    //   rdi = ctx
    ".balign 16",
    ".global cairn_run_user_once",
    "cairn_run_user_once:",
    // Save caller RFLAGS and mask interrupts during the kernel <-> Ring-3 transition.
    "    pushfq",
    "    cli",
    // Save callee-saved kernel registers.
    // On entry RSP % 16 == 8; pushfq + 6 pushes = 7 * 8 = 56 bytes -> RSP % 16 == 0.
    "    push rbx",
    "    push rbp",
    "    push r12",
    "    push r13",
    "    push r14",
    "    push r15",

    // Preserve ctx in callee-saved rbx and record kernel_rsp + active_user_ctx in CpuLocal.
    "    mov rbx, rdi",
    "    mov gs:[72], rsp",         // CpuLocal::kernel_rsp
    "    mov gs:[88], rbx",         // CpuLocal::active_user_ctx

    // Point TSS.rsp0 to this exact 16-byte-aligned kernel_rsp so Ring-3 IRQs/faults land here.
    "    mov rdi, rsp",
    "    call cairn_set_tss_rsp0",

    // Lazy FPU/SIMD: x87/SSE/AVX registers are NOT restored on syscall/IRQ return.
    // If CR0.TS=1, the first Ring-3 FPU/SIMD instruction raises #NM (vector 7) and restores lazily.

    // Build iretq frame on the kernel stack: [SS, RSP, RFLAGS, CS, RIP].
    // Sanitize RFLAGS: keep user flags (CF,PF,AF,ZF,SF,DF,OF,AC,ID), force IF=1 and bit 1=1.
    "    mov rax, [rbx + 136]",
    "    and rax, 0x00254dd5",
    "    or  rax, 0x00000202",
    "    push 0x1b",                // USER_DS (0x18 | 3)
    "    push qword ptr [rbx + 128]", // ctx.rsp
    "    push rax",                 // sanitized ctx.rflags
    "    push 0x23",                // USER_CS (0x20 | 3)
    "    push qword ptr [rbx + 120]", // ctx.rip

    // Restore all 15 user GPRs from ctx (rbx last).
    "    mov rax, [rbx + 0]",
    "    mov rcx, [rbx + 16]",
    "    mov rdx, [rbx + 24]",
    "    mov rsi, [rbx + 32]",
    "    mov rdi, [rbx + 40]",
    "    mov rbp, [rbx + 48]",
    "    mov r8,  [rbx + 56]",
    "    mov r9,  [rbx + 64]",
    "    mov r10, [rbx + 72]",
    "    mov r11, [rbx + 80]",
    "    mov r12, [rbx + 88]",
    "    mov r13, [rbx + 96]",
    "    mov r14, [rbx + 104]",
    "    mov r15, [rbx + 112]",
    "    mov rbx, [rbx + 8]",

    // Switch GS_BASE to user GS and enter Ring 3.
    "    swapgs",
    "    iretq",

    // Ring-3 `syscall` entry trampoline (`IA32_LSTAR`).
    // Hardware sets: RCX = user RIP, R11 = user RFLAGS, IF = 0, DF = 0, CS = 0x08, SS = 0x10.
    // RSP still holds user RSP; RDI/RSI/RDX hold ring_enter(flags, min_complete, deadline_ns).
    ".balign 16",
    ".global cairn_syscall_entry",
    "cairn_syscall_entry:",
    "    swapgs",
    "    cld",
    "    mov gs:[80], rsp",         // save user RSP without clobbering any GPR
    "    mov rsp, gs:[72]",         // restore kernel_rsp (16-byte aligned)

    "    push rax",
    "    mov rax, gs:[88]",         // rax = ctx (*mut UserContext)
    "    mov [rax + 8],   rbx",
    "    mov [rax + 16],  rcx",
    "    mov [rax + 24],  rdx",
    "    mov [rax + 32],  rsi",
    "    mov [rax + 40],  rdi",
    "    mov [rax + 48],  rbp",
    "    mov [rax + 56],  r8",
    "    mov [rax + 64],  r9",
    "    mov [rax + 72],  r10",
    "    mov [rax + 80],  r11",
    "    mov [rax + 88],  r12",
    "    mov [rax + 96],  r13",
    "    mov [rax + 104], r14",
    "    mov [rax + 112], r15",
    "    mov [rax + 120], rcx",     // ctx.rip = RCX (return RIP after syscall)
    "    mov [rax + 136], r11",     // ctx.rflags = R11 (saved user RFLAGS)
    "    mov rcx, gs:[80]",
    "    mov [rax + 128], rcx",     // ctx.rsp = user RSP
    "    pop rcx",                  // recover user RAX (rsp back to kernel_rsp)
    "    mov [rax + 0],   rcx",
    "    mov qword ptr [rax + 144], 0",
    "    mov qword ptr [rax + 152], 0",
    "    mov qword ptr [rax + 160], 0",
    "    mov qword ptr gs:[88], 0", // clear active_user_ctx (FPU stays live in hardware)

    // Return TRAP_SYSCALL (0) to cairn_run_user_once's caller.
    "    xor eax, eax",
    "    pop r15",
    "    pop r14",
    "    pop r13",
    "    pop r12",
    "    pop rbp",
    "    pop rbx",
    "    popfq",
    "    ret",

    // Ring-3 interrupt / exception exit trampoline jumped to from `cairn_isr_common`
    // when `(saved_cs & 3) == 3`. All 16 user GPRs are untouched on entry.
    // Stack layout on entry:
    //   [rsp + 0]  = vector
    //   [rsp + 8]  = error_code
    //   [rsp + 16] = user_rip
    //   [rsp + 24] = user_cs
    //   [rsp + 32] = user_rflags
    //   [rsp + 40] = user_rsp
    //   [rsp + 48] = user_ss
    ".balign 16",
    ".global cairn_user_trap_from_isr",
    "cairn_user_trap_from_isr:",
    "    swapgs",
    "    cld",
    // IDT interrupt/exception gates do not clear RFLAGS.AC; re-arm CR4.SMAP before Ring-0 code runs.
    "    cmp byte ptr [rip + SMAP_ENABLED], 0",
    "    je 10f",
    "    clac",
    "10:",
    "    push rax",
    "    mov rax, gs:[88]",         // rax = ctx (*mut UserContext)
    "    mov [rax + 8],   rbx",
    "    mov [rax + 16],  rcx",
    "    mov [rax + 24],  rdx",
    "    mov [rax + 32],  rsi",
    "    mov [rax + 40],  rdi",
    "    mov [rax + 48],  rbp",
    "    mov [rax + 56],  r8",
    "    mov [rax + 64],  r9",
    "    mov [rax + 72],  r10",
    "    mov [rax + 80],  r11",
    "    mov [rax + 88],  r12",
    "    mov [rax + 96],  r13",
    "    mov [rax + 104], r14",
    "    mov [rax + 112], r15",
    "    pop rcx",                  // recover user RAX (rsp back to ISR frame)
    "    mov [rax + 0],   rcx",

    // Save hardware-pushed RIP, RSP, RFLAGS, vector, error_code, and CR2.
    "    mov rcx, [rsp + 16]",
    "    mov [rax + 120], rcx",     // ctx.rip
    "    mov rcx, [rsp + 40]",
    "    mov [rax + 128], rcx",     // ctx.rsp
    "    mov rcx, [rsp + 32]",
    "    mov [rax + 136], rcx",     // ctx.rflags
    "    mov rbx, [rsp + 0]",       // rbx = vector (callee-saved across optional IRQ call)
    "    mov [rax + 144], rbx",     // ctx.trap_vector
    "    mov rcx, [rsp + 8]",
    "    mov [rax + 152], rcx",     // ctx.trap_error
    "    mov rcx, cr2",
    "    mov [rax + 160], rcx",     // ctx.trap_cr2
    "    mov qword ptr gs:[88], 0", // clear active_user_ctx (FPU stays live in hardware)

    // Restore 16-byte-aligned kernel_rsp before invoking Rust or returning.
    "    mov rsp, gs:[72]",

    // Hardware IRQs have vector >= 32; CPU exceptions have vector < 32.
    "    cmp rbx, 32",
    "    jb 2f",
    "    mov rdi, rbx",
    "    call cairn_handle_user_irq",
    "    mov eax, 1",               // TRAP_IRQ
    "    jmp 3f",

    "2:",
    "    mov eax, 2",               // TRAP_EXCEPTION

    "3:",
    "    pop r15",
    "    pop r14",
    "    pop r13",
    "    pop r12",
    "    pop rbp",
    "    pop rbx",
    "    popfq",
    "    ret",

    // Lazy FPU/SIMD restore helper: clears CR0.TS and loads 64-byte-aligned XSAVE/FXSAVE area in rdi.
    ".balign 16",
    ".global cairn_x86_fpu_restore",
    "cairn_x86_fpu_restore:",
    "    clts",
    "    cmp byte ptr [rip + XSAVE_ENABLED], 0",
    "    je 40f",
    "    mov eax, dword ptr [rip + XSAVE_MASK]",
    "    mov edx, dword ptr [rip + XSAVE_MASK + 4]",
    "    xrstor64 [rdi]",
    "    ret",
    "40:",
    "    fxrstor64 [rdi]",
    "    ret",

    // Lazy FPU/SIMD save helper: clears CR0.TS, saves hardware state to 64-byte-aligned rdi, resets MXCSR.
    ".balign 16",
    ".global cairn_x86_fpu_save",
    "cairn_x86_fpu_save:",
    "    clts",
    "    cmp byte ptr [rip + XSAVE_ENABLED], 0",
    "    je 50f",
    "    mov eax, dword ptr [rip + XSAVE_MASK]",
    "    mov edx, dword ptr [rip + XSAVE_MASK + 4]",
    "    xsave64 [rdi]",
    "    jmp 51f",
    "50:",
    "    fxsave64 [rdi]",
    "51:",
    "    ldmxcsr dword ptr [rip + CAIRN_DEFAULT_MXCSR]",
    "    ret",
);

unsafe extern "C" {
    fn cairn_run_user_once(ctx: *mut u8) -> u64;
    fn cairn_syscall_entry();
    fn cairn_x86_fpu_restore(xsave_buf: *const u8);
    fn cairn_x86_fpu_save(xsave_buf: *mut u8);
}

/// Flushes hardware-resident x87/SSE/AVX/AVX-512 state into `ctx` before switching out a VCore,
/// then sets `CR0.TS = 1` so the next VCore traps lazily on first FPU/SIMD use.
#[inline]
pub unsafe fn flush_fpu_on_switch_out(ctx: &mut UserContext, fpu_in_hw: &mut bool) {
    if *fpu_in_hw {
        let ptr = if is_avx512_enabled() {
            ctx.xsave_ext
                .get_or_insert_with(Avx512XsaveArea::new_boxed)
                .0
                .as_mut_ptr()
        } else {
            ctx.xsave.as_mut_ptr()
        };
        unsafe { cairn_x86_fpu_save(ptr) };
        set_cr0_ts();
        *fpu_in_hw = false;
    }
}

/// Discards hardware-resident x87/SSE/AVX state for a terminated VCore and arms `CR0.TS = 1`.
#[inline]
pub unsafe fn discard_fpu_on_switch_out(fpu_in_hw: &mut bool) {
    if *fpu_in_hw {
        set_cr0_ts();
        *fpu_in_hw = false;
    }
}

/// Handles a hardware IRQ (vector >= 32) that preempted Ring 3 before returning `TRAP_IRQ`.
#[unsafe(no_mangle)]
extern "C" fn cairn_handle_user_irq(vector: u64) {
    let vec = vector as u8;
    if vec == super::apic::SPURIOUS_VECTOR {
        return;
    }

    let cpu = super::cpu::current_cpu();
    cpu.irq_nesting.fetch_add(1, Ordering::Relaxed);
    if vec == super::apic::TIMER_VECTOR {
        super::apic::handle_timer_irq();
    } else if (super::apic::EXT_IRQ_VECTOR_BASE..super::apic::EXT_IRQ_VECTOR_END).contains(&vec) {
        super::apic::record_external_irq((vec - super::apic::EXT_IRQ_VECTOR_BASE) as u32);
        super::apic::eoi();
    } else if vec == super::smp::IPI_VECTOR {
        super::smp::handle_ipi();
        super::apic::eoi();
    } else if vec == super::smp::TLB_SHOOTDOWN_VECTOR {
        super::smp::handle_tlb_shootdown();
        super::apic::eoi();
    } else {
        super::apic::eoi();
    }
    cpu.irq_nesting.fetch_sub(1, Ordering::Relaxed);
}

/// Enters Ring 3 using `ctx`, runs until the next `syscall`, IRQ preemption, or fault,
/// and returns the decoded `UserExit`.
///
/// Implements lazy x87/SSE/AVX activation via `CR0.TS`: when `*fpu_in_hw == false`, `CR0.TS`
/// is set so integer-only VCores and same-VCore `ring_enter` syscalls execute zero
/// `xsave64`/`xrstor64` instructions. On the first Ring-3 FPU/SIMD instruction (`#NM`, vector 7),
/// `CR0.TS` is cleared, `ctx.xsave` is restored, `*fpu_in_hw` becomes `true`, and `iretq`
/// seamlessly re-executes the trapping instruction.
///
/// # Safety
/// - The target `VSpace` must already be active in `CR3`.
/// - GDT/TSS/IDT, `IA32_GS_BASE`, and `SYSCALL` MSRs must be initialized via `early_init`.
pub unsafe fn run_user(ctx: &mut UserContext, fpu_in_hw: &mut bool) -> UserExit {
    // Validate canonical lower-half user addresses before `wrmsr(IA32_FS_BASE, ...)` and
    // `swapgs; iretq` so unprivileged userspace cannot trigger a Ring-0 `#GP(0)` with user GS.
    if ctx.fs_base >= super::vspace::USER_VA_LIMIT {
        return UserExit::Exception {
            ec: VEC_GENERAL_PROTECTION,
            esr: 0,
            elr: ctx.rip,
            far: ctx.fs_base,
        };
    }
    if ctx.rip >= super::vspace::USER_VA_LIMIT {
        return UserExit::Exception {
            ec: VEC_GENERAL_PROTECTION,
            esr: 0,
            elr: ctx.rip,
            far: ctx.rip,
        };
    }
    if ctx.rsp >= super::vspace::USER_VA_LIMIT {
        return UserExit::Exception {
            ec: VEC_GENERAL_PROTECTION,
            esr: 0,
            elr: ctx.rip,
            far: ctx.rsp,
        };
    }

    if *fpu_in_hw {
        clear_cr0_ts();
    } else {
        set_cr0_ts();
    }
    unsafe {
        wrmsr(IA32_FS_BASE, ctx.fs_base);
    }

    loop {
        let trap_kind = unsafe { cairn_run_user_once((ctx as *mut UserContext).cast::<u8>()) };
        if trap_kind == TRAP_EXCEPTION
            && ctx.trap_vector == VEC_DEVICE_NOT_AVAILABLE
            && !*fpu_in_hw
        {
            let ptr = if is_avx512_enabled() {
                ctx.xsave_ext
                    .get_or_insert_with(Avx512XsaveArea::new_boxed)
                    .0
                    .as_ptr()
            } else {
                ctx.xsave.as_ptr()
            };
            unsafe { cairn_x86_fpu_restore(ptr) };
            *fpu_in_hw = true;
            continue;
        }

        ctx.fs_base = unsafe { rdmsr(IA32_FS_BASE) };
        return match trap_kind {
            TRAP_SYSCALL => UserExit::RingEnter {
                flags: ctx.rdi,
                min_complete: ctx.rsi,
                deadline_ns: ctx.rdx,
            },
            TRAP_IRQ => UserExit::Irq,
            TRAP_EXCEPTION if ctx.trap_vector == VEC_PAGE_FAULT => UserExit::PageFault {
                far: ctx.trap_cr2,
                pc: ctx.rip,
                esr: ctx.trap_error,
                is_write: (ctx.trap_error & PF_ERR_WRITE) != 0,
                is_exec: (ctx.trap_error & PF_ERR_EXEC) != 0,
            },
            _ => UserExit::Exception {
                ec: ctx.trap_vector,
                esr: ctx.trap_error,
                elr: ctx.rip,
                far: ctx.trap_cr2,
            },
        };
    }
}
