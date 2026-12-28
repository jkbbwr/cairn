//! RISC-V 64-bit HAL backend (QEMU `virt`, OpenSBI DBCN/TIME/SRST, Sv39/Sv48, `tp` per-CPU).

pub mod cpu;
pub mod iommu;
pub mod sbi;
pub mod smp;
pub mod trap;
pub mod user;
pub mod vspace;

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub const ARCH_NAME: &str = "riscv64";
/// QEMU `virt` 16550A UART0 PLIC external IRQ number.
#[allow(dead_code)]
pub const PLATFORM_CONSOLE_IRQ: u32 = 10;
/// QEMU `virt` NS16550A UART0 physical MMIO base + controller kind for userspace `tty-svc`.
pub const PLATFORM_UART_MMIO: Option<(u64, u32)> =
    Some((0x1000_0000, cairn_abi::platform_mmio::UART_KIND_NS16550A));

/// `sstatus.FS` mask (`0b11 << 13`) and `sstatus.VS` mask (`0b11 << 9`).
/// Keep both `FS = Off` (lazy FPU activation on first U-mode FP use) and `VS = Off`
/// (RVV trapped cleanly so vector registers cannot leak across domains) in S-mode.
const SSTATUS_FS_VS_MASK: u64 = (0b11 << 13) | (0b11 << 9);

pub use cpu::{
    current_cpu, disable_interrupts, enable_interrupts, reboot, shutdown, timer_freq_hz,
    wait_for_interrupt, wait_for_interrupt_atomic,
};
pub use sbi::{console_read_byte, console_write_byte};
#[allow(unused_imports)]
pub use smp::{
    monotonic_ns, online_cpu_count, send_ipi, start_secondary_cpus, tlb_shootdown_all,
    tlb_shootdown_asid, tlb_shootdown_asid_mask,
};
#[allow(unused_imports)]
pub use trap::{
    arm_timer_deadline, enable_external_irq, has_pending_external_irq, mask_external_irq,
    pop_pending_external_irq, unmask_external_irq,
};
pub use vspace::map_kernel_mmio_region;

/// Microarchitectural speculation/serialization barrier executed on trust-tier transitions.
#[inline]
pub fn cross_tier_barrier() {
    unsafe {
        asm!("fence rw, rw", "fence.i", options(nomem, nostack));
    }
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
    // Mask supervisor interrupts and clear sie until trap vector + timer are configured.
    "csrci sstatus, 2",
    "csrw sie, zero",
    // Maintain S-mode invariant: sscratch == 0 while executing in S-mode.
    "csrw sscratch, zero",
    // Ensure SUM=0 (S-mode cannot accidentally access U pages), FS=Off (lazy FPU), and VS=Off (RVV trapped).
    "li t0, (1 << 18) | (3 << 13) | (3 << 9)",
    "csrc sstatus, t0",
    // Switch onto our own 64 KiB kernel boot stack using PC-relative addressing.
    ".option push",
    ".option norelax",
    "lla sp, BOOT_STACK",
    ".option pop",
    "li t0, 65536",
    "add sp, sp, t0",
    // Clear frame pointer and enter Rust kernel main.
    "mv s0, zero",
    "call kmain",
    "1: wfi",
    "j 1b",
);

/// Returns the physical `[start, end)` range reserved for OpenSBI + boot trampoline + kernel.
#[cfg(feature = "direct-boot")]
pub fn direct_reserved_range(_kernel_phys_base: u64, _kernel_virt_base: u64) -> (u64, u64) {
    unsafe extern "C" {
        static DIRECT_RV_KERNEL_PHYS_END: u64;
    }
    let end = unsafe { DIRECT_RV_KERNEL_PHYS_END };
    // Reserve from OpenSBI base (0x8000_0000) through the end of kernel .bss.
    (0x8000_0000, end)
}

#[cfg(feature = "direct-boot")]
global_asm!(
    // Physical boot page tables placed in `.bss.boot` (VMA == LMA in 0x8020_xxxx).
    ".section .bss.boot, \"aw\", @nobits",
    ".balign 4096",
    "BOOT_RV_ROOT:",
    ".space 4096",
    ".balign 4096",
    "BOOT_RV_ID_L2:",
    ".space 4096",
    ".balign 4096",
    "BOOT_RV_HHDM_L2:",
    ".space 4096",
    ".balign 4096",
    "BOOT_RV_KERN_L2:",
    ".space 4096",
    ".balign 4096",
    "BOOT_RV_KERN_L1:",
    ".space 4096",
    ".balign 8",
    ".global BOOT_RV_SATP",
    "BOOT_RV_SATP:",
    ".space 8",

    // OpenSBI S-mode entry at exact physical 0x8020_0000: a0 = hartid, a1 = dtb_phys, satp = 0.
    ".section .text.boot.head, \"ax\"",
    ".option push",
    ".option norelax",
    ".balign 4",
    ".global _start",
    "_start:",
    "csrci sstatus, 2",
    "csrw sie, zero",
    "csrw sscratch, zero",
    "mv tp, zero",

    // Preserve boot hartid (s0) and dtb_phys (s1).
    "mv s0, a0",
    "mv s1, a1",

    // Zero physical boot page tables [__boot_bss_start, __boot_bss_end).
    "lla t0, __boot_bss_start",
    "lla t1, __boot_bss_end",
    "1:",
    "bgeu t0, t1, 2f",
    "sd zero, 0(t0)",
    "addi t0, t0, 8",
    "j 1b",
    "2:",

    // Populate BOOT_RV_KERN_L1[0..64]: 64 x 2 MiB megapages (128 MiB) mapping
    // 0xffff_ffff_8000_0000 -> 0x8040_0000 (_kernel_phys_start) with V|R|W|X|A|D (0xCF).
    "lla t0, BOOT_RV_KERN_L1",
    "ld t1, .Lrv_kernel_phys_start",
    "li t2, 0",
    "li t3, 64",
    "li t4, 0x200000",
    "3:",
    "srli t5, t1, 2",
    "ori t5, t5, 0xCF",
    "sd t5, 0(t0)",
    "addi t0, t0, 8",
    "add t1, t1, t4",
    "addi t2, t2, 1",
    "bltu t2, t3, 3b",

    // Populate BOOT_RV_ID_L2[0..512] (RWX gigapages) and BOOT_RV_HHDM_L2[0..512] (RW gigapages)
    // covering physical addresses 0..512 GiB.
    "lla t0, BOOT_RV_ID_L2",
    "lla t1, BOOT_RV_HHDM_L2",
    "li t2, 0",
    "li t3, 512",
    "4:",
    "slli t4, t2, 28",                // (i * 1 GiB) >> 2 = i << 28
    "ori t5, t4, 0xCF",               // V|R|W|X|A|D
    "sd t5, 0(t0)",
    "ori t5, t4, 0xC7",               // V|R|W|A|D (non-exec HHDM)
    "sd t5, 0(t1)",
    "addi t0, t0, 8",
    "addi t1, t1, 8",
    "addi t2, t2, 1",
    "bltu t2, t3, 4b",

    // Link Sv48 root table:
    //   BOOT_RV_ROOT[0]    -> BOOT_RV_ID_L2    (identity 0..512 GiB)
    //   BOOT_RV_ROOT[256]  -> BOOT_RV_HHDM_L2  (HHDM at 0xffff_8000_0000_0000)
    //   BOOT_RV_ROOT[511]  -> BOOT_RV_KERN_L2
    //   BOOT_RV_KERN_L2[510] -> BOOT_RV_KERN_L1 (Kernel at 0xffff_ffff_8000_0000)
    "lla t0, BOOT_RV_ROOT",
    "lla t1, BOOT_RV_ID_L2",
    "srli t1, t1, 2",
    "ori t1, t1, 1",
    "sd t1, 0(t0)",

    "lla t1, BOOT_RV_HHDM_L2",
    "srli t1, t1, 2",
    "ori t1, t1, 1",
    "li t2, 256 * 8",
    "add t3, t0, t2",
    "sd t1, 0(t3)",

    "lla t1, BOOT_RV_KERN_L2",
    "srli t2, t1, 2",
    "ori t2, t2, 1",
    "li t3, 511 * 8",
    "add t3, t0, t3",
    "sd t2, 0(t3)",

    "lla t2, BOOT_RV_KERN_L1",
    "srli t2, t2, 2",
    "ori t2, t2, 1",
    "li t3, 510 * 8",
    "add t3, t1, t3",
    "sd t2, 0(t3)",

    // Attempt Sv48 activation (MODE = 9).
    "srli t1, t0, 12",
    "li t2, 9",
    "slli t2, t2, 60",
    "or t1, t1, t2",
    "csrw satp, t1",
    "sfence.vma",

    // Verify hardware accepted Sv48; otherwise fall back cleanly to Sv39 (MODE = 8).
    "csrr t3, satp",
    "srli t3, t3, 60",
    "li t4, 9",
    "bne t3, t4, 5f",

    // Sv48 active: hhdm_offset = 0xffff_8000_0000_0000.
    "ld s2, .Lrv_hhdm_sv48",
    "lla t3, BOOT_RV_SATP",
    "sd t1, 0(t3)",
    "j 7f",

    // Sv39 fallback: rebuild BOOT_RV_ROOT as 3-level Sv39 root.
    "5:",
    "lla t0, BOOT_RV_ROOT",
    "li t1, 0",
    "li t2, 512",
    "6:",
    "sd zero, 0(t0)",
    "addi t0, t0, 8",
    "addi t1, t1, 1",
    "bltu t1, t2, 6b",

    "lla t0, BOOT_RV_ROOT",
    // Identity 1 GiB gigapage at 0x8000_0000 (slot 2).
    "li t1, 2",
    "slli t1, t1, 28",
    "ori t1, t1, 0xCF",
    "sd t1, 16(t0)",
    // HHDM 1 GiB gigapages at slots 256..506 (0xffff_ffc0_0000_0000 .. +250 GiB).
    "li t2, 0",
    "li t3, 250",
    "li t4, 256 * 8",
    "add t5, t0, t4",
    "61:",
    "slli t1, t2, 28",
    "ori t1, t1, 0xC7",
    "sd t1, 0(t5)",
    "addi t5, t5, 8",
    "addi t2, t2, 1",
    "bltu t2, t3, 61b",
    // Higher-half kernel at slot 510 -> BOOT_RV_KERN_L1 (0xffff_ffff_8000_0000).
    "lla t1, BOOT_RV_KERN_L1",
    "srli t1, t1, 2",
    "ori t1, t1, 1",
    "li t2, 510 * 8",
    "add t2, t0, t2",
    "sd t1, 0(t2)",

    "srli t1, t0, 12",
    "li t2, 8",
    "slli t2, t2, 60",
    "or t1, t1, t2",
    "csrw satp, t1",
    "sfence.vma",
    "ld s2, .Lrv_hhdm_sv39",
    "lla t3, BOOT_RV_SATP",
    "sd t1, 0(t3)",

    // Jump to higher-half virtual address via 64-bit literal.
    "7:",
    "ld t0, .Lrv_higher_half_va",
    "jr t0",

    ".balign 8",
    ".Lrv_kernel_phys_start:",
    ".quad _kernel_phys_start",
    ".Lrv_hhdm_sv48:",
    ".quad 0xffff800000000000",
    ".Lrv_hhdm_sv39:",
    ".quad 0xffffffc000000000",
    ".Lrv_higher_half_va:",
    ".quad _direct_rv_higher_half",
    ".option pop",

    // Higher-half rodata pointers to physical boot symbols (avoids R_RISCV_PCREL_HI20 overflow).
    ".section .rodata, \"a\"",
    ".balign 8",
    ".global DIRECT_RV_KERNEL_PHYS_END",
    "DIRECT_RV_KERNEL_PHYS_END:",
    ".quad _kernel_phys_end",
    ".global DIRECT_RV_KERNEL_PHYS_START",
    "DIRECT_RV_KERNEL_PHYS_START:",
    ".quad _kernel_phys_start",
    ".global DIRECT_RV_KERNEL_VIRT_START",
    "DIRECT_RV_KERNEL_VIRT_START:",
    ".quad _kernel_virt_start",

    ".section .text, \"ax\"",
    ".option push",
    ".option norelax",
    ".balign 4",
    ".global _direct_rv_higher_half",
    "_direct_rv_higher_half:",
    // Zero higher-half kernel .bss [__bss_start, __bss_end).
    "lla t0, __bss_start",
    "lla t1, __bss_end",
    "8:",
    "bgeu t0, t1, 9f",
    "sd zero, 0(t0)",
    "addi t0, t0, 8",
    "j 8b",
    "9:",
    // Clear SUM=0, FS=Off (lazy FPU), and VS=Off (RVV trapped).
    "li t0, (1 << 18) | (3 << 13) | (3 << 9)",
    "csrc sstatus, t0",
    // Switch onto our 64 KiB higher-half kernel boot stack.
    "lla sp, BOOT_STACK",
    "li t0, 65536",
    "add sp, sp, t0",
    // Call kmain_direct(dtb_phys, kernel_phys_base, kernel_virt_base, hhdm_offset, boot_hartid).
    "mv a0, s1",
    "lla t0, DIRECT_RV_KERNEL_PHYS_START",
    "ld a1, 0(t0)",
    "lla t0, DIRECT_RV_KERNEL_VIRT_START",
    "ld a2, 0(t0)",
    "mv a3, s2",
    "mv a4, s0",
    "mv s0, zero",
    "call kmain_direct",
    "10: wfi",
    "j 10b",
    ".option pop",
);

/// Cached RISC-V Vector `vlenb` (`VLEN / 8` in bytes, power of 2 in `16..=256`), or `0` if unsupported.
static RVV_VLENB: AtomicUsize = AtomicUsize::new(0);
static RVV_PROBED: AtomicBool = AtomicBool::new(false);

/// Probes RISC-V Vector extension (`V`) presence from the FDT ISA string and reads `vlenb`
/// by briefly setting `sstatus.VS = Initial`, reading CSR `vlenb` (`0xC22`), and restoring
/// `sstatus.VS = Off`. Returns the validated `vlenb` in bytes (`16..=256`), or `0` if absent.
pub fn rvv_vlenb() -> usize {
    if RVV_PROBED.load(Ordering::Acquire) {
        return RVV_VLENB.load(Ordering::Acquire);
    }

    let mut vlenb: usize = 0;
    if (crate::hw::dtb::riscv_isa_hwcap() & cairn_abi::hwcap::RISCV_RVV) != 0 {
        const SSTATUS_VS_MASK: u64 = 0b11 << 9;
        const SSTATUS_VS_INITIAL: u64 = 0b01 << 9;
        const SSTATUS_SIE: u64 = 1 << 1;

        let saved_sstatus: u64;
        let raw_vlenb: usize;
        unsafe {
            asm!(
                "csrrci {saved}, sstatus, 2",
                "csrc sstatus, {vs_mask}",
                "csrs sstatus, {vs_init}",
                "csrr {vlenb}, 0xC22",
                "csrc sstatus, {vs_mask}",
                saved = out(reg) saved_sstatus,
                vlenb = out(reg) raw_vlenb,
                vs_mask = in(reg) SSTATUS_VS_MASK,
                vs_init = in(reg) SSTATUS_VS_INITIAL,
                options(nomem, nostack),
            );
            if (saved_sstatus & SSTATUS_SIE) != 0 {
                asm!("csrsi sstatus, 2", options(nomem, nostack));
            }
        }
        if raw_vlenb.is_power_of_two() && (16..=256).contains(&raw_vlenb) {
            vlenb = raw_vlenb;
        }
    }

    RVV_VLENB.store(vlenb, Ordering::Release);
    RVV_PROBED.store(true, Ordering::Release);
    vlenb
}

/// Detects RISC-V 64-bit ISA extension flags parsed from the FDT (`riscv,isa` /
/// `riscv,isa-extensions`), returning `0` when unavailable.
///
/// Unmasks `RISCV_RVV` whenever FDT advertises `V` and hardware `vlenb` probes cleanly
/// (`16..=256` bytes, power of 2), backed by per-VCore lazy RVV context save/restore.
pub fn detect_hwcap() -> u64 {
    let mut cap = crate::hw::dtb::riscv_isa_hwcap();
    if rvv_vlenb() > 0 {
        cap |= cairn_abi::hwcap::RISCV_RVV;
    } else {
        cap &= !cairn_abi::hwcap::RISCV_RVV;
    }
    cap
}

/// Initializes BSP per-CPU `tp`, disables `sstatus.FS`/`VS` (lazy FPU + trapped RVV), permits
/// U-mode `rdtime` (`scounteren.TM = 1`), captures boot `satp` paging mode (Sv39/Sv48), and installs `stvec`.
pub fn early_init(hhdm_offset: u64, kernel_phys_base: u64, kernel_virt_base: u64) {
    const SCOUNTEREN_TM: u64 = 1 << 1;
    unsafe {
        asm!("csrc sstatus, {0}", in(reg) SSTATUS_FS_VS_MASK, options(nomem, nostack));
        asm!("csrs scounteren, {0}", in(reg) SCOUNTEREN_TM, options(nomem, nostack));
    }
    smp::init_bsp_cpu();
    vspace::init(hhdm_offset, kernel_phys_base, kernel_virt_base);
    trap::install();
}

/// Arms the 10 ms OpenSBI supervisor timer tick, enables `sie.STIE`, and maps UART RX MMIO.
pub fn init_irq_and_timer() {
    sbi::init_uart_rx();
    trap::init_timer(10);
}

pub fn shutdown_with_code(_code: u32) -> ! {
    shutdown()
}
