#![allow(dead_code)]
//! x86_64 Ring-3 user-mode transition (`iretq`) and `syscall` (`ring_enter`) trap interface.
//!
//! Uses `iretq` uniformly for initial Ring-3 entry, `syscall` return, and IRQ preemption
//! resume so all 16 GPRs, `rip`, `rsp`, and `rflags` are preserved without `rcx`/`r11`
//! clobber hazards on asynchronous preemption.

use core::arch::{asm, global_asm};
use core::mem::{align_of, offset_of, size_of};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::cpu::{
    EFER_NXE, EFER_SCE, IA32_CSTAR, IA32_EFER, IA32_FS_BASE, IA32_LSTAR, IA32_SFMASK, IA32_STAR,
    rdmsr, wrmsr,
};
pub use crate::arch::UserExit;

const TRAP_SYSCALL: u64 = 0;
const TRAP_IRQ: u64 = 1;
const TRAP_EXCEPTION: u64 = 2;

/// Page fault exception vector (`#PF`).
const VEC_PAGE_FAULT: u64 = 14;
/// `#PF` error code bit 1: write access caused the fault.
const PF_ERR_WRITE: u64 = 1 << 1;
/// `#PF` error code bit 4: instruction fetch caused the fault.
const PF_ERR_EXEC: u64 = 1 << 4;

/// `RFLAGS` bits cleared by hardware on `syscall`: TF(8) | IF(9) | DF(10) | NT(14).
const SYSCALL_RFLAGS_MASK: u64 = 0x4700;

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

/// Active `XCR0` feature mask (`0x7` for x87|SSE|AVX, or `0x3` for x87|SSE when AVX is absent).
#[used]
#[unsafe(no_mangle)]
static XSAVE_MASK: AtomicU64 = AtomicU64::new(0);

/// Size of the 64-byte-aligned XSAVE buffer: 512B legacy FXSAVE + 64B XSAVE header + 256B YMM_Hi128.
const XSAVE_AREA_SIZE: usize = 832;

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
    assert!(align_of::<UserContext>() == 64);
    assert!(size_of::<UserContext>() == 1024);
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
        }
    }

    /// Sets the `ring_enter` return value delivered to Ring 3 in `rax`.
    #[inline]
    pub fn set_return(&mut self, value: i64) {
        self.rax = value as u64;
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

/// Enables FPU/SSE, `CR4.OSXSAVE` + `XCR0` (`xsetbv`, up to `0x7` for x87|SSE|AVX),
/// and `CR4.SMEP` when supported by CPUID on the calling CPU (BSP and APs).
pub fn init_cpu_features() {
    const CR4_OSXSAVE: u64 = 1 << 18;
    const CR4_SMEP: u64 = 1 << 20;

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
        let desired_xcr0 = if want_avx { 0x7u64 } else { 0x3u64 };
        let mut xcr0 = desired_xcr0 & supported_xcr0;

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
            // Verify enabled XSAVE area fits inside our 832-byte buffer; fall back to 0x3 if not.
            if max_leaf >= 0x0D {
                let (_, ebx_d, _, _) = super::smp::cpuid(0x0D, 0);
                if (ebx_d as usize) > XSAVE_AREA_SIZE && xcr0 != 0x3 {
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
            XSAVE_ENABLED.store(true, Ordering::Release);
        }
    }

    // Enable Supervisor Mode Execution Prevention (`CR4.SMEP`) when supported by CPUID.07h.
    // Limine maps the higher-half kernel with supervisor-only PTEs and Cairn never executes
    // lower-half user pages in Ring 0 after `early_init`.
    if max_leaf >= 7 {
        let (_, ebx7, _, _) = super::smp::cpuid(7, 0);
        if (ebx7 & (1 << 7)) != 0 {
            unsafe {
                let cr4: u64;
                asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
                if (cr4 & CR4_SMEP) == 0 {
                    asm!("mov cr4, {}", in(reg) cr4 | CR4_SMEP, options(nomem, nostack, preserves_flags));
                }
            }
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
    // On entry RSP % 16 == 8; pushfq + 6 pushes = 7 * 8 = 56 bytes -> RSP % 16 == 0!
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

    // Restore user x87/MMX/SSE/AVX state (ctx.xsave at offset 192, 64-byte aligned).
    "    cmp byte ptr [rip + XSAVE_ENABLED], 0",
    "    je 10f",
    "    mov eax, dword ptr [rip + XSAVE_MASK]",
    "    xor edx, edx",
    "    xrstor64 [rbx + 192]",
    "    jmp 11f",
    "10:",
    "    fxrstor64 [rbx + 192]",
    "11:",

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
    "    mov rcx, rax",
    "    cmp byte ptr [rip + XSAVE_ENABLED], 0",
    "    je 20f",
    "    mov eax, dword ptr [rip + XSAVE_MASK]",
    "    xor edx, edx",
    "    xsave64 [rcx + 192]",
    "    jmp 21f",
    "20:",
    "    fxsave64 [rcx + 192]",
    "21:",
    "    ldmxcsr dword ptr [rip + CAIRN_DEFAULT_MXCSR]",
    "    mov qword ptr gs:[88], 0", // clear active_user_ctx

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
    // when `(saved_cs & 3) == 3`. All 16 user GPRs are untouched on entry!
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
    "    mov rcx, rax",
    "    cmp byte ptr [rip + XSAVE_ENABLED], 0",
    "    je 30f",
    "    mov eax, dword ptr [rip + XSAVE_MASK]",
    "    xor edx, edx",
    "    xsave64 [rcx + 192]",
    "    jmp 31f",
    "30:",
    "    fxsave64 [rcx + 192]",
    "31:",
    "    ldmxcsr dword ptr [rip + CAIRN_DEFAULT_MXCSR]",
    "    mov qword ptr gs:[88], 0", // clear active_user_ctx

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
);

unsafe extern "C" {
    fn cairn_run_user_once(ctx: *mut UserContext) -> u64;
    fn cairn_syscall_entry();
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
/// saves full Ring-3 state (GPRs, `IA32_FS_BASE`, and `fxsave64` SSE/XMM) back into `ctx`,
/// and returns the decoded `UserExit`.
///
/// # Safety
/// - The target `VSpace` must already be active in `CR3`.
/// - GDT/TSS/IDT, `IA32_GS_BASE`, and `SYSCALL` MSRs must be initialized via `early_init`.
pub unsafe fn run_user(ctx: &mut UserContext) -> UserExit {
    ensure_fpu_enabled();
    unsafe {
        wrmsr(IA32_FS_BASE, ctx.fs_base);
    }
    let trap_kind = unsafe { cairn_run_user_once(ctx as *mut UserContext) };
    ctx.fs_base = unsafe { rdmsr(IA32_FS_BASE) };

    match trap_kind {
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
    }
}
