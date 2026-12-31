//! AArch64 HAL backend (QEMU `virt`, GICv3, PL011 UART, ARMv8 Generic Timer, TPIDR_EL1).

pub mod cpu;
pub mod gic;
pub mod iommu;
pub mod mm;
pub mod smp;
pub mod timer;
pub mod uart;
pub mod user;
pub mod vectors;
pub mod vspace;

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicUsize, Ordering};

pub const ARCH_NAME: &str = "aarch64";
/// QEMU `virt` PL011 UART SPI 1 (`INTID 33`).
pub const PLATFORM_CONSOLE_IRQ: u32 = gic::PLATFORM_CONSOLE_IRQ;
/// QEMU `virt` PL011 UART physical MMIO base + controller kind for userspace `tty-svc`.
pub const PLATFORM_UART_MMIO: Option<(u64, u32)> =
    Some((0x0900_0000, cairn_abi::platform_mmio::UART_KIND_PL011));

pub use cpu::{
    current_cpu, disable_interrupts, enable_interrupts, reboot, shutdown, wait_for_interrupt,
    wait_for_interrupt_atomic,
};
pub use gic::{
    enable_external_irq, has_pending_external_irq, mask_external_irq, pop_pending_external_irq,
    unmask_external_irq,
};
pub use mm::map_kernel_mmio_region;
pub use smp::{
    monotonic_ns, online_cpu_count, send_ipi, start_secondary_cpus, tlb_shootdown_all,
    tlb_shootdown_asid, tlb_shootdown_asid_mask,
};
pub use timer::{arm_timer_deadline, timer_freq_hz};
pub use uart::{console_read_byte, console_write_byte};

/// `CPACR_EL1` FP/SIMD & SVE trap-control bitfields (ARMv8-A D13.2.29).
/// - `FPEN = 0b01`: allows EL1 FP/SIMD while trapping EL0 FP/SIMD with `ESR_EL1.EC = 0x07`.
/// - `FPEN = 0b11`: allows both EL1 and EL0 FP/SIMD.
/// - `ZEN = 0b00`: traps EL0/EL1 SVE instructions with `ESR_EL1.EC = 0x19` so SVE vector
///   registers (`z0..z31`, `p0..p15`) can never leak across domains while disabled.
const CPACR_ZEN_MASK: u64 = 0b11 << 16;
const CPACR_FPEN_MASK: u64 = 0b11 << 20;
const CPACR_FPEN_EL1_ONLY: u64 = 0b01 << 20;

/// Configures `CPACR_EL1` for lazy EL0 FP/SIMD (`FPEN = 0b01`, allowing EL1 NEON while
/// trapping EL0 on first FP/SIMD use) and disables SVE (`ZEN = 0b00`) on the current core.
#[inline]
pub fn enable_fpu() {
    unsafe {
        let cpacr: u64;
        asm!("mrs {0}, cpacr_el1", out(reg) cpacr, options(nomem, nostack));
        let desired = (cpacr & !(CPACR_FPEN_MASK | CPACR_ZEN_MASK)) | CPACR_FPEN_EL1_ONLY;
        if desired != cpacr {
            asm!(
                "msr cpacr_el1, {0}",
                "isb",
                in(reg) desired,
                options(nomem, nostack)
            );
        }
    }
}

/// Cached SVE vector length in bytes (`16..=256`, multiple of 16), or `0` if unsupported.
static SVE_VL_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Returns `true` if the CPU advertises SVE in `ID_AA64PFR0_EL1.SVE` (bits `[35:32] >= 1`).
#[inline]
pub fn hw_has_sve() -> bool {
    let pfr0: u64;
    unsafe {
        asm!("mrs {0}, id_aa64pfr0_el1", out(reg) pfr0, options(nomem, nostack));
    }
    ((pfr0 >> 32) & 0xF) >= 1
}

/// Returns the probed SVE vector length in bytes (`16..=256`), or `0` if SVE is unsupported.
#[inline]
pub fn sve_vl_bytes() -> usize {
    SVE_VL_BYTES.load(Ordering::Acquire)
}

/// Probes SVE presence via `ID_AA64PFR0_EL1.SVE` and measures the hardware vector length (`VL`)
/// by briefly setting `CPACR_EL1.FPEN = 0b11 | ZEN = 0b11`, executing `rdvl x0, #1` via raw
/// `.inst 0x04bf5020` (compiling cleanly on baseline `aarch64-unknown-none`), clamping/validating
/// `VL` in `16..=256` bytes, and restoring `CPACR_EL1.FPEN = 0b01 | ZEN = 0b00`.
fn probe_sve() {
    if !hw_has_sve() {
        SVE_VL_BYTES.store(0, Ordering::Release);
        return;
    }

    const CPACR_FPEN_BOTH: u64 = 0b11 << 20;
    const CPACR_ZEN_BOTH: u64 = 0b11 << 16;

    let mut vl: usize;
    unsafe {
        let orig_cpacr: u64;
        asm!("mrs {0}, cpacr_el1", out(reg) orig_cpacr, options(nomem, nostack));
        let sve_on = orig_cpacr | CPACR_FPEN_BOTH | CPACR_ZEN_BOTH;
        asm!(
            "msr cpacr_el1, {0}",
            "isb",
            in(reg) sve_on,
            options(nomem, nostack),
        );

        // `rdvl x0, #1` (0x04bf5020): reads current SVE vector length in bytes into x0.
        asm!(
            ".inst 0x04bf5020",
            lateout("x0") vl,
            options(nomem, nostack),
        );

        // Clamp VL to <= 256 bytes via ZCR_EL1.LEN = 15 (2048-bit architectural maximum).
        if vl > 256 {
            let max_len: u64 = 15;
            asm!(
                "msr S3_0_C1_C2_0, {0}",
                "isb",
                in(reg) max_len,
                options(nomem, nostack),
            );
            asm!(
                ".inst 0x04bf5020",
                lateout("x0") vl,
                options(nomem, nostack),
            );
        }

        let desired = (orig_cpacr & !(CPACR_FPEN_MASK | CPACR_ZEN_MASK)) | CPACR_FPEN_EL1_ONLY;
        asm!(
            "msr cpacr_el1, {0}",
            "isb",
            in(reg) desired,
            options(nomem, nostack),
        );
    }

    let valid_vl = if (16..=256).contains(&vl) && (vl % 16) == 0 {
        vl
    } else {
        0
    };
    SVE_VL_BYTES.store(valid_vl, Ordering::Release);
}

/// Microarchitectural speculation/serialization barrier executed on trust-tier transitions.
#[inline]
pub fn cross_tier_barrier() {
    unsafe {
        asm!("dsb ish", "isb", options(nomem, nostack));
    }
}

pub fn shutdown_with_code(_code: u32) -> ! {
    shutdown()
}

/// 64 KiB 16-byte-aligned early boot stack for BSP.
#[repr(C, align(16))]
struct BootStack([u8; 64 * 1024]);

#[unsafe(no_mangle)]
static mut BOOT_STACK: BootStack = BootStack([0; 64 * 1024]);

#[cfg(not(feature = "direct-boot"))]
global_asm!(
    ".section .text._start, \"ax\"",
    ".global _start",
    "_start:",
    // Mask DAIF interrupts until vectors + GICv3 are configured.
    "msr daifset, #0xf",
    // Switch from EL1t (SP_EL0) to EL1h (SP_EL1) so exceptions and kernel share BOOT_STACK.
    "msr spsel, #1",
    // Enable EL1 FP/SIMD (`CPACR_EL1.FPEN = 0b01`, trapping EL0 lazily) and trap SVE (`ZEN = 0b00`).
    "mrs x0, cpacr_el1",
    "bic x0, x0, #(3 << 16)",
    "bic x0, x0, #(3 << 20)",
    "orr x0, x0, #(1 << 20)",
    "msr cpacr_el1, x0",
    "isb",
    // Switch onto our own 64 KiB kernel boot stack.
    "adrp x0, BOOT_STACK",
    "add x0, x0, :lo12:BOOT_STACK",
    "add x0, x0, #65536",
    "mov sp, x0",
    // Clear frame pointer and enter Rust kernel main.
    "mov x29, xzr",
    "bl kmain",
    "1: wfi",
    "b 1b",
);

#[cfg(feature = "direct-boot")]
#[repr(C, align(4096))]
struct DirectBootPageTable([u64; 512]);

#[cfg(feature = "direct-boot")]
#[unsafe(no_mangle)]
static mut DIRECT_BOOT_ID_L0: DirectBootPageTable = DirectBootPageTable([0; 512]);
#[cfg(feature = "direct-boot")]
#[unsafe(no_mangle)]
static mut DIRECT_BOOT_ID_L1: DirectBootPageTable = DirectBootPageTable([0; 512]);
#[cfg(feature = "direct-boot")]
#[unsafe(no_mangle)]
static mut DIRECT_BOOT_TTBR1_L0: DirectBootPageTable = DirectBootPageTable([0; 512]);
#[cfg(feature = "direct-boot")]
#[unsafe(no_mangle)]
static mut DIRECT_BOOT_HHDM_L1: DirectBootPageTable = DirectBootPageTable([0; 512]);
#[cfg(feature = "direct-boot")]
#[unsafe(no_mangle)]
static mut DIRECT_BOOT_KERN_L1: DirectBootPageTable = DirectBootPageTable([0; 512]);
#[cfg(feature = "direct-boot")]
#[unsafe(no_mangle)]
static mut DIRECT_BOOT_KERN_L2: DirectBootPageTable = DirectBootPageTable([0; 512]);

#[cfg(feature = "direct-boot")]
#[unsafe(no_mangle)]
static mut DIRECT_BOOT_MAIR: u64 = 0;
#[cfg(feature = "direct-boot")]
#[unsafe(no_mangle)]
static mut DIRECT_BOOT_TCR: u64 = 0;
#[cfg(feature = "direct-boot")]
#[unsafe(no_mangle)]
static mut DIRECT_BOOT_TTBR0: u64 = 0;
#[cfg(feature = "direct-boot")]
#[unsafe(no_mangle)]
static mut DIRECT_BOOT_TTBR1: u64 = 0;

/// Returns the physical `[start, end)` range occupied by the direct-boot kernel image (incl. `.bss`).
#[cfg(feature = "direct-boot")]
pub fn direct_reserved_range(kernel_phys_base: u64, _kernel_virt_base: u64) -> (u64, u64) {
    unsafe extern "C" {
        static _kernel_start: u8;
        static _kernel_end: u8;
    }
    let start_v = (&raw const _kernel_start) as u64;
    let end_v = (&raw const _kernel_end) as u64;
    let image_size = end_v.saturating_sub(start_v);
    (kernel_phys_base, kernel_phys_base.saturating_add(image_size))
}

#[cfg(feature = "direct-boot")]
global_asm!(
    // 64-byte ARM64 Linux `Image` header at exact offset 0 of `.text.boot.head`.
    ".section .text.boot.head, \"ax\"",
    ".global _start",
    "_start:",
    "b _direct_start",                    // 0x00: code0
    "nop",                                // 0x04: code1
    ".quad 0x0000000000200000",           // 0x08: text_offset (2 MiB)
    ".quad _kernel_image_size",           // 0x10: image_size (includes .bss)
    ".quad 0x000000000000000a",           // 0x18: flags (LE, 4K pages, place anywhere)
    ".quad 0",                            // 0x20: res2
    ".quad 0",                            // 0x28: res3
    ".quad 0",                            // 0x30: res4
    ".long 0x644d5241",                   // 0x38: magic (\"ARM\\x64\")
    ".long 0",                            // 0x3c: res5

    ".balign 4",
    ".global _direct_start",
    "_direct_start:",
    // Mask DAIF interrupts and preserve x0 = dtb_phys in x20.
    "msr daifset, #0xf",
    "mov x20, x0",

    // If entered at EL2 (e.g., U-Boot booti or virtualization=on), drop cleanly to EL1h.
    "mrs x9, CurrentEL",
    "lsr x9, x9, #2",
    "cmp x9, #2",
    "b.ne 1f",
    "mov x9, #(1 << 31)",                 // HCR_EL2.RW = 1 (AArch64 EL1)
    "msr hcr_el2, x9",
    "mrs x9, cnthctl_el2",
    "orr x9, x9, #3",                     // EL1PCTEN | EL1PCEN
    "msr cnthctl_el2, x9",
    "msr cntvoff_el2, xzr",
    // Clear CPTR_EL2.TFP (bit 10) and CPTR_EL2.TZ (bit 8) while preserving RES1 bits (0x32ff)
    // so EL1 FP/SIMD and SVE accesses never trap back to EL2.
    "movz x9, #0x32ff",
    "msr cptr_el2, x9",
    "isb",
    // If SVE is implemented (ID_AA64PFR0_EL1.SVE != 0), unclamp ZCR_EL2.LEN for EL1.
    "mrs x9, id_aa64pfr0_el1",
    "ubfx x9, x9, #32, #4",
    "cbz x9, 9f",
    "movz x9, #0xf",
    "msr S3_4_C1_C2_0, x9",               // ZCR_EL2
    "isb",
    "9:",
    // If GICv3 system registers are implemented (ID_AA64PFR0_EL1.GIC != 0), enable
    // ICC_SRE_EL2.SRE | Enable so EL1 ICC_SRE_EL1 accesses do not trap to EL2.
    "mrs x9, id_aa64pfr0_el1",
    "ubfx x9, x9, #24, #4",
    "cbz x9, 10f",
    "mrs x9, S3_4_C12_C9_5",              // ICC_SRE_EL2
    "orr x9, x9, #1",                     // SRE = 1
    "orr x9, x9, #8",                     // Enable = 1
    "msr S3_4_C12_C9_5, x9",
    "isb",
    "msr S3_4_C12_C11_0, xzr",            // ICH_HCR_EL2 = 0
    "10:",
    // Initialize SCTLR_EL1 to a known clean MMU-off RES1 value before entering EL1.
    "movz x9, #0x0800",
    "movk x9, #0x30d0, lsl #16",
    "msr sctlr_el1, x9",
    "mov x9, #0x3c5",                     // EL1h, DAIF masked
    "msr spsr_el2, x9",
    "adr x9, 1f",
    "msr elr_el2, x9",
    "eret",

    "1:",
    // Switch to EL1h (SP_EL1), enable EL1 FP/SIMD (`FPEN = 0b01`), and trap SVE (`ZEN = 0b00`).
    "msr spsel, #1",
    "mrs x9, cpacr_el1",
    "bic x9, x9, #(3 << 16)",
    "bic x9, x9, #(3 << 20)",
    "orr x9, x9, #(1 << 20)",
    "msr cpacr_el1, x9",
    "isb",

    // Compute actual runtime physical load address of _kernel_start via PC-relative adrp.
    "adrp x19, _kernel_start",
    "add x19, x19, :lo12:_kernel_start",

    // Zero .bss [__bss_start, __bss_end) using physical addresses before building page tables.
    "adrp x9, __bss_start",
    "add x9, x9, :lo12:__bss_start",
    "adrp x10, __bss_end",
    "add x10, x10, :lo12:__bss_end",
    "2:",
    "cmp x9, x10",
    "b.hs 3f",
    "str xzr, [x9], #8",
    "b 2b",
    "3:",

    // Populate 512 x 1 GiB L1 block entries (0..512 GiB) for Identity (TTBR0) and HHDM (TTBR1).
    // ID flags:   UXN (1<<54) | AF (1<<10) | SH_ISH (3<<8) | AttrIdx=1 (1<<2) | BLOCK (0b01)
    // HHDM flags: UXN | PXN (1<<53) | AF | SH_ISH | AttrIdx=1 | BLOCK
    "adrp x9, DIRECT_BOOT_ID_L1",
    "add x9, x9, :lo12:DIRECT_BOOT_ID_L1",
    "adrp x10, DIRECT_BOOT_HHDM_L1",
    "add x10, x10, :lo12:DIRECT_BOOT_HHDM_L1",
    "movz x12, #0x0705",
    "movk x12, #0x0040, lsl #48",
    "movz x13, #0x0705",
    "movk x13, #0x0060, lsl #48",
    "mov x11, #0",
    "4:",
    "lsl x14, x11, #30",
    "orr x15, x14, x12",
    "str x15, [x9, x11, lsl #3]",
    "orr x15, x14, x13",
    "str x15, [x10, x11, lsl #3]",
    "add x11, x11, #1",
    "cmp x11, #512",
    "b.lt 4b",

    // Populate 64 x 2 MiB L2 block entries (128 MiB) mapping 0xffff_ffff_8000_0000 -> kernel_phys_base.
    "adrp x9, DIRECT_BOOT_KERN_L2",
    "add x9, x9, :lo12:DIRECT_BOOT_KERN_L2",
    "mov x11, #0",
    "5:",
    "lsl x14, x11, #21",
    "add x14, x14, x19",
    "orr x15, x14, x12",
    "str x15, [x9, x11, lsl #3]",
    "add x11, x11, #1",
    "cmp x11, #64",
    "b.lt 5b",

    // Link L0/L1 tables:
    //   DIRECT_BOOT_ID_L0[0]     -> DIRECT_BOOT_ID_L1
    //   DIRECT_BOOT_TTBR1_L0[0]  -> DIRECT_BOOT_HHDM_L1 (HHDM at 0xffff_0000_0000_0000)
    //   DIRECT_BOOT_TTBR1_L0[511]-> DIRECT_BOOT_KERN_L1
    //   DIRECT_BOOT_KERN_L1[510] -> DIRECT_BOOT_KERN_L2 (Kernel at 0xffff_ffff_8000_0000)
    "adrp x9, DIRECT_BOOT_ID_L0",
    "add x9, x9, :lo12:DIRECT_BOOT_ID_L0",
    "adrp x10, DIRECT_BOOT_ID_L1",
    "add x10, x10, :lo12:DIRECT_BOOT_ID_L1",
    "orr x10, x10, #3",
    "str x10, [x9]",

    "adrp x9, DIRECT_BOOT_TTBR1_L0",
    "add x9, x9, :lo12:DIRECT_BOOT_TTBR1_L0",
    "adrp x10, DIRECT_BOOT_HHDM_L1",
    "add x10, x10, :lo12:DIRECT_BOOT_HHDM_L1",
    "orr x10, x10, #3",
    "str x10, [x9]",

    "adrp x10, DIRECT_BOOT_KERN_L1",
    "add x10, x10, :lo12:DIRECT_BOOT_KERN_L1",
    "orr x11, x10, #3",
    "str x11, [x9, #4088]",

    "adrp x11, DIRECT_BOOT_KERN_L2",
    "add x11, x11, :lo12:DIRECT_BOOT_KERN_L2",
    "orr x11, x11, #3",
    "str x11, [x10, #4080]",

    // Configure MAIR_EL1: slot 0 = Device-nGnRnE (0x00), slot 1 = Normal WB-RWA (0xFF).
    "movz x9, #0xFF00",
    "msr mair_el1, x9",
    "adrp x10, DIRECT_BOOT_MAIR",
    "add x10, x10, :lo12:DIRECT_BOOT_MAIR",
    "str x9, [x10]",

    // Configure TCR_EL1: 48-bit TTBR0 + 48-bit TTBR1, 4 KiB granules, WB-RWA + ISH, IPS from MMFR0.
    "movz x9, #0x3510",
    "movk x9, #0xB510, lsl #16",
    "mrs x10, id_aa64mmfr0_el1",
    "and x11, x10, #0x7",
    "cmp x11, #5",
    "b.ls 6f",
    "mov x11, #5",
    "6:",
    "orr x9, x9, x11, lsl #32",
    "ubfx x11, x10, #4, #4",
    "cmp x11, #2",
    "b.ne 7f",
    "orr x9, x9, #(1 << 36)",
    "7:",
    "msr tcr_el1, x9",
    "adrp x10, DIRECT_BOOT_TCR",
    "add x10, x10, :lo12:DIRECT_BOOT_TCR",
    "str x9, [x10]",

    // Install TTBR0_EL1 (identity) and TTBR1_EL1 (HHDM + higher-half kernel).
    "adrp x9, DIRECT_BOOT_ID_L0",
    "add x9, x9, :lo12:DIRECT_BOOT_ID_L0",
    "msr ttbr0_el1, x9",
    "adrp x10, DIRECT_BOOT_TTBR0",
    "add x10, x10, :lo12:DIRECT_BOOT_TTBR0",
    "str x9, [x10]",

    "adrp x9, DIRECT_BOOT_TTBR1_L0",
    "add x9, x9, :lo12:DIRECT_BOOT_TTBR1_L0",
    "msr ttbr1_el1, x9",
    "adrp x10, DIRECT_BOOT_TTBR1",
    "add x10, x10, :lo12:DIRECT_BOOT_TTBR1",
    "str x9, [x10]",

    "dsb ishst",
    "tlbi vmalle1",
    "dsb ish",
    "isb",

    // Initialize SCTLR_EL1 cleanly: RES1 (0x30D0_0800) | M(0) | C(2) | I(12) | DZE(14) | UCT(15) | UCI(26).
    "movz x9, #0xd805",
    "movk x9, #0x34d0, lsl #16",
    "dsb ish",
    "isb",
    "msr sctlr_el1, x9",
    "isb",

    // Jump into higher-half virtual address space.
    "ldr x9, .Ldirect_higher_half_va",
    "br x9",

    ".balign 8",
    ".Ldirect_higher_half_va:",
    ".quad _direct_higher_half",

    ".section .text, \"ax\"",
    ".balign 4",
    ".global _direct_higher_half",
    "_direct_higher_half:",
    // Detach lower-half identity TTBR0 now that we are executing purely in TTBR1.
    "msr ttbr0_el1, xzr",
    "isb",
    // Switch onto our 64 KiB higher-half kernel boot stack.
    "adrp x9, BOOT_STACK",
    "add x9, x9, :lo12:BOOT_STACK",
    "add x9, x9, #65536",
    "mov sp, x9",
    // Call kmain_direct(dtb_phys, kernel_phys_base, kernel_virt_base, hhdm_offset, mpidr).
    "mov x0, x20",
    "mov x1, x19",
    "adrp x2, _kernel_start",
    "add x2, x2, :lo12:_kernel_start",
    "movz x3, #0xffff, lsl #48",
    "mrs x4, mpidr_el1",
    "mov x29, xzr",
    "bl kmain_direct",
    "8: wfi",
    "b 8b",
);

/// Detects AArch64 CPU ISA feature flags from `ID_AA64ISAR0_EL1` and `ID_AA64PFR0_EL1`.
pub fn detect_hwcap() -> u64 {
    use cairn_abi::hwcap;

    let isar0: u64;
    let pfr0: u64;
    unsafe {
        asm!(
            "mrs {isar0}, id_aa64isar0_el1",
            "mrs {pfr0}, id_aa64pfr0_el1",
            isar0 = out(reg) isar0,
            pfr0 = out(reg) pfr0,
            options(nomem, nostack)
        );
    }

    // Advanced SIMD (NEON) is mandatory in ARMv8-A.
    let mut cap = hwcap::AARCH64_NEON;

    let aes = (isar0 >> 4) & 0xF;
    if aes >= 1 {
        cap |= hwcap::AARCH64_AES;
    }
    if aes >= 2 {
        cap |= hwcap::AARCH64_PMULL;
    }
    if ((isar0 >> 12) & 0xF) >= 1 {
        cap |= hwcap::AARCH64_SHA2;
    }
    if ((isar0 >> 32) & 0xF) >= 1 {
        cap |= hwcap::AARCH64_SHA3;
    }
    if ((isar0 >> 60) & 0xF) >= 1 {
        cap |= hwcap::AARCH64_RNDR;
    }
    // Advertise SVE whenever hardware supports it and `probe_sve()` validated VL in `16..=256` bytes.
    if ((pfr0 >> 32) & 0xF) >= 1 && sve_vl_bytes() > 0 {
        cap |= hwcap::AARCH64_SVE;
    }

    cap
}

/// Initializes Device-nGnRnE MMIO, early PL011 serial, per-CPU `TPIDR_EL1`, FP/SIMD, SVE probe, user TCR, and EL1 vectors.
pub fn early_init(hhdm_offset: u64, kernel_phys_base: u64, kernel_virt_base: u64) {
    enable_fpu();
    probe_sve();
    smp::init_bsp_cpu();
    mm::init_early_mmio(hhdm_offset, kernel_phys_base, kernel_virt_base);
    vspace::init_user_tcr();
    uart::init();
    vectors::install();
}

/// Initializes GICv3 distributor/redistributor/CPU interface and arms the 10 ms generic timer tick.
pub fn init_irq_and_timer() {
    gic::init();
    timer::init(10); // 10 ms tick
}
