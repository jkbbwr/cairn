//! AArch64 SMP bring-up via Limine `MP_REQUEST`, per-CPU GICv3 redistributors & SGI IPIs,
//! Inner-Shareable cross-core TLB shootdowns, and monotonic nanosecond clock.

#![allow(dead_code)]

use core::arch::{asm, global_asm};
use core::mem::{align_of, size_of};
#[cfg(not(feature = "direct-boot"))]
use core::mem::offset_of;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering, fence};

use crate::arch::{MAX_CPUS, PerCpu};
#[cfg(not(feature = "direct-boot"))]
use crate::boot::MpInfo;

/// GICv3 Software Generated Interrupt (SGI) INTID used for cross-core kernel IPIs.
pub const IPI_SGI_INTID: u32 = 0;

/// Per-AP boot stack size (32 KiB, 16-byte aligned).
const AP_STACK_SIZE: usize = 32 * 1024;
/// Shift matching `AP_STACK_SIZE` (`1 << 15 == 32768`).
const AP_STACK_SHIFT: usize = 15;

/// GICv3 Redistributor MMIO layout on QEMU `virt`.
const GICR_PHYS_BASE: u64 = 0x080a_0000;
const GICR_STRIDE: u64 = 0x2_0000;
const GICR_TYPER: usize = 0x0008;
const GICR_TYPER_LAST: u64 = 1 << 4;
const GICR_WAKER: usize = 0x0014;
/// SGI_base frame is 64 KiB after RD_base for each redistributor.
const GICR_SGI_BASE: usize = 0x1_0000;
const GICR_IGROUPR0: usize = GICR_SGI_BASE + 0x0080;
const GICR_ISENABLER0: usize = GICR_SGI_BASE + 0x0100;
const GICR_IPRIORITYR: usize = GICR_SGI_BASE + 0x0400;

/// Bounded wait timeout when bringing each secondary core online (500 ms).
const AP_START_TIMEOUT_NS: u64 = 500_000_000;
/// Fallback spin bound if `cntfrq_el0` reports 0.
const AP_START_MAX_SPINS: u64 = 50_000_000;

/// Static per-CPU state array indexed by logical `cpu_id` (`0..MAX_CPUS`).
static CPUS: [PerCpu; MAX_CPUS] = {
    let mut arr = [const { PerCpu::new(0) }; MAX_CPUS];
    let mut i = 0;
    while i < MAX_CPUS {
        arr[i] = PerCpu::new(i as u32);
        i += 1;
    }
    arr
};

/// Hardware `MPIDR_EL1` affinity values indexed by logical `cpu_id`.
static CPU_MPIDR: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// BSP's `MAIR_EL1` snapshot synchronized onto secondary CPUs before MMIO access.
static BSP_MAIR_EL1: AtomicU64 = AtomicU64::new(0);

/// Rust entry point invoked by each secondary core once arch bring-up completes.
static AP_ENTRY_FN: AtomicUsize = AtomicUsize::new(0);

#[repr(C, align(16))]
struct ApStack([u8; AP_STACK_SIZE]);

/// 32 KiB 16-byte-aligned boot stacks for secondary CPUs (`AP_STACKS[cpu_id]`).
#[unsafe(no_mangle)]
static mut AP_STACKS: [ApStack; MAX_CPUS] = [const { ApStack([0u8; AP_STACK_SIZE]) }; MAX_CPUS];

const _: () = {
    #[cfg(not(feature = "direct-boot"))]
    assert!(offset_of!(MpInfo, extra_argument) == 32);
    assert!(size_of::<ApStack>() == AP_STACK_SIZE);
    assert!(AP_STACK_SIZE == (1usize << AP_STACK_SHIFT));
    assert!(align_of::<ApStack>() == 16);
};

#[cfg(not(feature = "direct-boot"))]
global_asm!(
    ".section .text, \"ax\"",
    ".balign 4",
    ".global cairn_ap_entry",
    "cairn_ap_entry:",
    // Mask DAIF interrupts until vectors + GICv3 redistributor are initialized.
    "msr daifset, #0xf",
    // Switch to EL1h (SP_EL1).
    "msr spsel, #1",
    // Enable EL1 FP/SIMD (`CPACR_EL1.FPEN = 0b01`, trapping EL0 lazily) and trap SVE (`ZEN = 0b00`).
    "mrs x1, cpacr_el1",
    "bic x1, x1, #(3 << 16)",
    "bic x1, x1, #(3 << 20)",
    "orr x1, x1, #(1 << 20)",
    "msr cpacr_el1, x1",
    "isb",
    // Load logical cpu_id from MpInfo.extra_argument (byte offset 32).
    "ldr x1, [x0, #32]",
    // Compute SP = &AP_STACKS[cpu_id] top = &AP_STACKS + (cpu_id + 1) * 32768.
    "add x2, x1, #1",
    "lsl x2, x2, #15",
    "adrp x3, AP_STACKS",
    "add x3, x3, :lo12:AP_STACKS",
    "add x3, x3, x2",
    "mov sp, x3",
    // Clear frame pointer and enter Rust AP bring-up with x0 = cpu_id.
    "mov x29, xzr",
    "mov x0, x1",
    "bl cairn_ap_rust_entry",
    "1: wfi",
    "b 1b",
);

#[cfg(not(feature = "direct-boot"))]
unsafe extern "C" {
    fn cairn_ap_entry(mp_info: *const MpInfo) -> !;
}

#[cfg(feature = "direct-boot")]
global_asm!(
    ".section .text.boot, \"ax\"",
    ".balign 4",
    ".global cairn_direct_ap_entry",
    "cairn_direct_ap_entry:",
    // Entered via PSCI CPU_ON with MMU off and x0 = logical cpu_id (context_id).
    "msr daifset, #0xf",
    "mov x19, x0",

    // Drop EL2 -> EL1h if PSCI started this secondary core in EL2.
    "mrs x9, CurrentEL",
    "lsr x9, x9, #2",
    "cmp x9, #2",
    "b.ne 1f",
    "mov x9, #(1 << 31)",
    "msr hcr_el2, x9",
    "mrs x9, cnthctl_el2",
    "orr x9, x9, #3",
    "msr cnthctl_el2, x9",
    "msr cntvoff_el2, xzr",
    // Clear CPTR_EL2.TFP (bit 10) and CPTR_EL2.TZ (bit 8) while preserving RES1 bits (0x32ff).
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
    "mov x9, #0x3c5",
    "msr spsr_el2, x9",
    "adr x9, 1f",
    "msr elr_el2, x9",
    "eret",

    "1:",
    "msr spsel, #1",
    "mrs x9, cpacr_el1",
    "bic x9, x9, #(3 << 16)",
    "bic x9, x9, #(3 << 20)",
    "orr x9, x9, #(1 << 20)",
    "msr cpacr_el1, x9",
    "isb",

    // Load BSP's MAIR, TCR, TTBR0 (identity), and TTBR1 (HHDM + kernel) via physical PC-relative addressing.
    "adrp x9, DIRECT_BOOT_MAIR",
    "add x9, x9, :lo12:DIRECT_BOOT_MAIR",
    "ldr x9, [x9]",
    "msr mair_el1, x9",

    "adrp x9, DIRECT_BOOT_TCR",
    "add x9, x9, :lo12:DIRECT_BOOT_TCR",
    "ldr x9, [x9]",
    "msr tcr_el1, x9",

    "adrp x9, DIRECT_BOOT_TTBR0",
    "add x9, x9, :lo12:DIRECT_BOOT_TTBR0",
    "ldr x9, [x9]",
    "msr ttbr0_el1, x9",

    "adrp x9, DIRECT_BOOT_TTBR1",
    "add x9, x9, :lo12:DIRECT_BOOT_TTBR1",
    "ldr x9, [x9]",
    "msr ttbr1_el1, x9",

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

    "ldr x9, .Ldirect_ap_higher_half_va",
    "br x9",

    ".balign 8",
    ".Ldirect_ap_higher_half_va:",
    ".quad cairn_direct_ap_higher_half",

    ".section .text, \"ax\"",
    ".balign 4",
    ".global cairn_direct_ap_higher_half",
    "cairn_direct_ap_higher_half:",
    "msr ttbr0_el1, xzr",
    "isb",
    // Compute SP = &AP_STACKS[cpu_id] top = &AP_STACKS + (cpu_id + 1) * 32768.
    "add x2, x19, #1",
    "lsl x2, x2, #15",
    "adrp x3, AP_STACKS",
    "add x3, x3, :lo12:AP_STACKS",
    "add x3, x3, x2",
    "mov sp, x3",
    "mov x29, xzr",
    "mov x0, x19",
    "bl cairn_ap_rust_entry",
    "2: wfi",
    "b 2b",
);

#[cfg(feature = "direct-boot")]
unsafe extern "C" {
    fn cairn_direct_ap_entry(cpu_id: u64) -> !;
}

#[cfg(feature = "direct-boot")]
fn psci_cpu_on(target_mpidr: u64, entry_phys: u64, context_id: u64) -> i64 {
    const PSCI_CPU_ON_SMC64: u64 = 0xC400_0003;
    let ret: i64;
    unsafe {
        asm!("dsb sy", options(nomem, nostack));
        if crate::boot::direct::psci_use_smc() {
            asm!(
                "smc #0",
                inout("x0") PSCI_CPU_ON_SMC64 => ret,
                in("x1") target_mpidr,
                in("x2") entry_phys,
                in("x3") context_id,
                options(nomem, nostack)
            );
        } else {
            asm!(
                "hvc #0",
                inout("x0") PSCI_CPU_ON_SMC64 => ret,
                in("x1") target_mpidr,
                in("x2") entry_phys,
                in("x3") context_id,
                options(nomem, nostack)
            );
        }
    }
    ret
}

#[inline]
unsafe fn mmio_read32(addr: usize) -> u32 {
    unsafe { (addr as *const u32).read_volatile() }
}

#[inline]
unsafe fn mmio_read64(addr: usize) -> u64 {
    unsafe { (addr as *const u64).read_volatile() }
}

#[inline]
unsafe fn mmio_write32(addr: usize, val: u32) {
    unsafe { (addr as *mut u32).write_volatile(val) }
}

#[inline]
fn read_mpidr() -> u64 {
    let mpidr: u64;
    unsafe {
        asm!("mrs {0}, mpidr_el1", out(reg) mpidr, options(nomem, nostack));
    }
    mpidr
}

#[inline]
fn mpidr_to_gic_aff(mpidr: u64) -> u32 {
    let aff0 = (mpidr & 0xFF) as u32;
    let aff1 = ((mpidr >> 8) & 0xFF) as u32;
    let aff2 = ((mpidr >> 16) & 0xFF) as u32;
    let aff3 = ((mpidr >> 32) & 0xFF) as u32;
    (aff3 << 24) | (aff2 << 16) | (aff1 << 8) | aff0
}

/// Locates this CPU's GICv3 Redistributor virtual base via `GICR_TYPER` affinity matching,
/// falling back to `GICR_PHYS_BASE + cpu_id * 0x2_0000`.
fn gicr_virt_for_cpu(cpu_id: usize, mpidr: u64) -> usize {
    let target_aff = mpidr_to_gic_aff(mpidr);
    for idx in 0..MAX_CPUS {
        let base = super::mm::mmio_virt(GICR_PHYS_BASE + (idx as u64) * GICR_STRIDE);
        let typer = unsafe { mmio_read64(base + GICR_TYPER) };
        if ((typer >> 32) as u32) == target_aff {
            return base;
        }
        if (typer & GICR_TYPER_LAST) != 0 {
            break;
        }
    }
    super::mm::mmio_virt(GICR_PHYS_BASE + (cpu_id as u64) * GICR_STRIDE)
}

/// Wakes the calling CPU's GICv3 Redistributor, enables ICC system registers,
/// and unmasks SGI 0 (`IPI_SGI_INTID`) and EL1 Virtual Timer PPI 27.
fn init_ap_gic(cpu_id: usize, mpidr: u64) {
    let gicr = gicr_virt_for_cpu(cpu_id, mpidr);
    unsafe {
        // Wake Redistributor: clear ProcessorSleep (bit 1), wait for ChildrenAsleep (bit 2) == 0.
        let waker = mmio_read32(gicr + GICR_WAKER);
        mmio_write32(gicr + GICR_WAKER, waker & !(1 << 1));
        while (mmio_read32(gicr + GICR_WAKER) & (1 << 2)) != 0 {
            core::hint::spin_loop();
        }

        // Route all SGIs/PPIs (0..31) to Non-Secure Group 1.
        mmio_write32(gicr + GICR_IGROUPR0, 0xFFFF_FFFF);

        // Set default priority (0x80) for SGIs/PPIs 0..31.
        for i in 0..8 {
            mmio_write32(gicr + GICR_IPRIORITYR + i * 4, 0x8080_8080);
        }

        // Enable SGI 0 (IPI) and EL1 Virtual Timer PPI 27.
        mmio_write32(
            gicr + GICR_ISENABLER0,
            (1u32 << IPI_SGI_INTID) | (1u32 << super::timer::TIMER_PPI_INTID),
        );

        // Enable ICC system register interface (ICC_SRE_EL1.SRE = 1).
        let mut sre: u64;
        asm!("mrs {0}, icc_sre_el1", out(reg) sre, options(nomem, nostack));
        sre |= 1;
        asm!(
            "msr icc_sre_el1, {0}",
            "isb",
            in(reg) sre,
            options(nomem, nostack)
        );

        // Allow all interrupt priorities (PMR = 0xFF), binary point = 0, enable Group 1 IRQs.
        asm!(
            "msr icc_pmr_el1, {pmr}",
            "msr icc_bpr1_el1, {bpr}",
            "msr icc_igrpen1_el1, {en}",
            "isb",
            pmr = in(reg) 0xFFu64,
            bpr = in(reg) 0u64,
            en = in(reg) 1u64,
            options(nomem, nostack)
        );
    }
}

/// Ensures SGI 0 (`IPI_SGI_INTID`) is enabled on BSP's GICv3 redistributor so APs can IPI BSP.
fn enable_bsp_sgi() {
    let mpidr = read_mpidr();
    let gicr = gicr_virt_for_cpu(0, mpidr);
    unsafe {
        mmio_write32(gicr + GICR_ISENABLER0, 1u32 << IPI_SGI_INTID);
    }
}

/// Rust secondary-CPU initialization invoked from `cairn_ap_entry`.
#[unsafe(no_mangle)]
extern "C" fn cairn_ap_rust_entry(cpu_id: u64) -> ! {
    let cpu_idx = cpu_id as usize;
    if cpu_idx == 0 || cpu_idx >= MAX_CPUS {
        loop {
            super::cpu::wait_for_interrupt();
        }
    }

    // Mirror BSP's MAIR_EL1 (ensuring Device-nGnRnE MMIO index matches) and flush local TLB.
    let bsp_mair = BSP_MAIR_EL1.load(Ordering::Acquire);
    if bsp_mair != 0 {
        unsafe {
            asm!(
                "msr mair_el1, {0}",
                "isb",
                "tlbi vmalle1",
                "dsb nsh",
                "isb",
                in(reg) bsp_mair,
                options(nomem, nostack)
            );
        }
    }

    // Configure TCR_EL1 for 48-bit TTBR0 user walks to match BSP.
    super::vspace::init_user_tcr();

    // Bind &CPUS[cpu_id] into TPIDR_EL1.
    let percpu_ptr = (&CPUS[cpu_idx] as *const PerCpu) as u64;
    unsafe {
        asm!(
            "msr tpidr_el1, {0}",
            "isb",
            in(reg) percpu_ptr,
            options(nomem, nostack)
        );
    }

    let mpidr = read_mpidr();
    CPU_MPIDR[cpu_idx].store(mpidr, Ordering::Release);

    super::vectors::install();

    // Wake this CPU's GICv3 redistributor and enable ICC + SGI 0 + PPI 27.
    init_ap_gic(cpu_idx, mpidr);

    // Arm this AP's local virtual timer (10 ms periodic tick) so EL0 VCores get preemptive IRQs.
    super::timer::init(10);
    super::cpu::enable_interrupts();

    CPUS[cpu_idx].online.store(1, Ordering::Release);

    let entry_addr = AP_ENTRY_FN.load(Ordering::Acquire);
    if entry_addr != 0 {
        let entry: fn(u32) -> ! = unsafe { core::mem::transmute(entry_addr) };
        entry(cpu_id as u32);
    }

    loop {
        super::cpu::wait_for_interrupt();
    }
}

/// Binds `&CPUS[0]` into `TPIDR_EL1`, records BSP's `MPIDR_EL1`, and marks `CPUS[0]` online.
pub fn init_bsp_cpu() {
    let ptr = (&CPUS[0] as *const PerCpu) as u64;
    let mpidr = read_mpidr();
    unsafe {
        asm!(
            "msr tpidr_el1, {0}",
            "isb",
            in(reg) ptr,
            options(nomem, nostack)
        );
    }
    CPU_MPIDR[0].store(mpidr, Ordering::Release);
    CPUS[0].online.store(1, Ordering::Release);
}

/// Returns a reference to logical CPU `cpu_id`'s `PerCpu` record, if in range.
#[inline]
pub fn cpu_by_id(cpu_id: usize) -> Option<&'static PerCpu> {
    CPUS.get(cpu_id)
}

/// Returns the total number of CPUs currently marked online (including BSP).
pub fn online_cpu_count() -> u32 {
    let mut count = 0u32;
    for cpu in &CPUS {
        if cpu.online.load(Ordering::Acquire) != 0 {
            count += 1;
        }
    }
    count
}

/// Brings up all secondary CPUs reported by Limine's `MP_REQUEST` and invokes `ap_entry_fn(cpu_id)`
/// on each launched core.
///
/// Returns the number of secondary CPUs that came online (excluding BSP).
pub fn start_secondary_cpus(ap_entry_fn: fn(u32) -> !) -> u32 {
    if CPUS[0].online.load(Ordering::Acquire) == 0 {
        init_bsp_cpu();
    }

    // Ensure BSP can also receive SGI 0 IPIs from secondary cores.
    enable_bsp_sgi();

    // Snapshot BSP MAIR_EL1 and publish AP entry function before waking any core.
    let mair: u64;
    unsafe {
        asm!("mrs {0}, mair_el1", out(reg) mair, options(nomem, nostack));
    }
    BSP_MAIR_EL1.store(mair, Ordering::Release);
    AP_ENTRY_FN.store(ap_entry_fn as usize, Ordering::Release);

    #[cfg(not(feature = "direct-boot"))]
    {
        let Some(resp) = crate::boot::MP_REQUEST.response() else {
            return 0;
        };

        let bsp_mpidr = resp.bsp_id;
        let mut next_cpu_id = 1usize;
        let mut started = 0u32;

        for mp in resp.cpus() {
            if mp.mpidr == bsp_mpidr {
                continue;
            }
            if next_cpu_id >= MAX_CPUS {
                break;
            }

            let cpu_id = next_cpu_id;
            next_cpu_id += 1;

            CPU_MPIDR[cpu_id].store(mp.mpidr, Ordering::Release);
            mp.extra_argument.store(cpu_id as u64, Ordering::Release);
            fence(Ordering::SeqCst);
            mp.goto_addr
                .store(cairn_ap_entry as *const () as *mut (), Ordering::Release);

            // Wait with a bounded timeout for the AP to complete arch init and set online = 1.
            let start_ns = monotonic_ns();
            let use_timer = start_ns != 0 || super::timer::timer_freq_hz() != 0;
            let mut spins = 0u64;
            while CPUS[cpu_id].online.load(Ordering::Acquire) == 0 {
                core::hint::spin_loop();
                spins += 1;
                if use_timer {
                    if monotonic_ns().saturating_sub(start_ns) >= AP_START_TIMEOUT_NS {
                        break;
                    }
                } else if spins >= AP_START_MAX_SPINS {
                    break;
                }
            }

            if CPUS[cpu_id].online.load(Ordering::Acquire) != 0 {
                started += 1;
            }
        }

        started
    }

    #[cfg(feature = "direct-boot")]
    {
        const MPIDR_AFF_MASK: u64 = 0x0000_00FF_00FF_FFFF;
        let bsp_aff = read_mpidr() & MPIDR_AFF_MASK;
        let (kphys, kvirt) = crate::boot::direct::kernel_phys_virt_base();
        let entry_phys = kphys + ((cairn_direct_ap_entry as *const () as u64) - kvirt);

        let mut next_cpu_id = 1usize;
        let mut started = 0u32;

        for &target_mpidr in crate::boot::direct::cpu_hw_ids() {
            if (target_mpidr & MPIDR_AFF_MASK) == bsp_aff {
                continue;
            }
            if next_cpu_id >= MAX_CPUS {
                break;
            }

            let cpu_id = next_cpu_id;
            next_cpu_id += 1;

            CPU_MPIDR[cpu_id].store(target_mpidr, Ordering::Release);
            fence(Ordering::SeqCst);

            let rc = psci_cpu_on(target_mpidr, entry_phys, cpu_id as u64);
            if rc != 0 {
                continue;
            }

            let start_ns = monotonic_ns();
            let use_timer = start_ns != 0 || super::timer::timer_freq_hz() != 0;
            let mut spins = 0u64;
            while CPUS[cpu_id].online.load(Ordering::Acquire) == 0 {
                core::hint::spin_loop();
                spins += 1;
                if use_timer {
                    if monotonic_ns().saturating_sub(start_ns) >= AP_START_TIMEOUT_NS {
                        break;
                    }
                } else if spins >= AP_START_MAX_SPINS {
                    break;
                }
            }

            if CPUS[cpu_id].online.load(Ordering::Acquire) != 0 {
                started += 1;
            }
        }

        started
    }
}

/// Sends a GICv3 Group 1 SGI 0 (`IPI_SGI_INTID`) to logical CPU `target_cpu_id`
/// via `ICC_SGI1R_EL1` targeting its recorded `MPIDR_EL1` affinity.
pub fn send_ipi(target_cpu_id: u32) {
    let idx = target_cpu_id as usize;
    if idx >= MAX_CPUS || CPUS[idx].online.load(Ordering::Acquire) == 0 {
        return;
    }

    let mpidr = CPU_MPIDR[idx].load(Ordering::Acquire);
    let aff0 = mpidr & 0xFF;
    let aff1 = (mpidr >> 8) & 0xFF;
    let aff2 = (mpidr >> 16) & 0xFF;
    let aff3 = (mpidr >> 32) & 0xFF;
    let target_list = 1u64 << (aff0 & 0xF);
    let range_sel = (aff0 >> 4) & 0xF;

    let sgi1r = (aff3 << 48)
        | (range_sel << 44)
        | (aff2 << 32)
        | (((IPI_SGI_INTID as u64) & 0xF) << 24)
        | (aff1 << 16)
        | target_list;

    unsafe {
        asm!(
            "dsb ishst",
            "msr icc_sgi1r_el1, {0}",
            "isb",
            in(reg) sgi1r,
            options(nomem, nostack)
        );
    }
}

/// Records receipt of an `IPI_SGI_INTID` interrupt on the current CPU.
#[inline]
pub fn handle_ipi() {
    super::cpu::current_cpu()
        .ipi_count
        .fetch_add(1, Ordering::Release);
}

/// Broadcasts an Inner-Shareable EL1/EL0 TLB invalidation across all AArch64 cores.
#[inline]
pub fn tlb_shootdown_all() {
    unsafe {
        asm!(
            "dsb ishst",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nomem, nostack)
        );
    }
}

/// Broadcasts an Inner-Shareable ASID-targeted EL1/EL0 TLB invalidation across all AArch64 cores
/// via hardware `tlbi aside1is`.
#[inline]
pub fn tlb_shootdown_asid(asid: u16) {
    if asid == 0 {
        tlb_shootdown_all();
        return;
    }
    let asid_shifted = (asid as u64) << 48;
    unsafe {
        asm!(
            "dsb ishst",
            "tlbi aside1is, {0}",
            "dsb ish",
            "isb",
            in(reg) asid_shifted,
            options(nomem, nostack)
        );
    }
}

/// Invalidates EL1/EL0 TLB entries for `asid` using AArch64 hardware Inner-Shareable
/// `tlbi aside1is` broadcast (covers CPUs that retain ASID-tagged entries without software IPIs).
#[inline]
pub fn tlb_shootdown_asid_mask(asid: u16, _cpu_mask: u64) {
    tlb_shootdown_asid(asid);
}

/// Cached fixed-point `(1_000_000_000 << 32) / cntfrq_el0` multiplier (`0` = uninitialized,
/// `u64::MAX` = fallback to `u128` division) to avoid `mrs cntfrq_el0` and 128-bit division
/// on every `monotonic_ns()` call.
static CNT_MULT_SHIFT32: AtomicU64 = AtomicU64::new(0);

/// Returns monotonic elapsed nanoseconds from `CNTVCT_EL0` / `CNTFRQ_EL0`
/// using precomputed fixed-point `(cnt * mult) >> 32` multiplication (zero `u128` division).
#[inline]
pub fn monotonic_ns() -> u64 {
    let cnt: u64;
    unsafe {
        asm!(
            "mrs {cnt}, cntvct_el0",
            cnt = out(reg) cnt,
            options(nomem, nostack)
        );
    }
    let mut mult = CNT_MULT_SHIFT32.load(Ordering::Relaxed);
    if mult == 0 {
        let freq: u64;
        unsafe {
            asm!("mrs {freq}, cntfrq_el0", freq = out(reg) freq, options(nomem, nostack));
        }
        if freq == 0 {
            return 0;
        }
        let m = ((1_000_000_000u128 << 32) + ((freq as u128) >> 1)) / (freq as u128);
        mult = if m > 0 && m < (u64::MAX as u128) {
            m as u64
        } else {
            u64::MAX
        };
        CNT_MULT_SHIFT32.store(mult, Ordering::Relaxed);
    }
    if mult != u64::MAX {
        return (((cnt as u128) * (mult as u128)) >> 32) as u64;
    }
    let freq: u64;
    unsafe {
        asm!("mrs {freq}, cntfrq_el0", freq = out(reg) freq, options(nomem, nostack));
    }
    if freq == 0 {
        return 0;
    }
    (((cnt as u128) * 1_000_000_000u128) / (freq as u128)) as u64
}
