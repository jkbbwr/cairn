//! RISC-V 64-bit SMP bring-up via Limine `MP_REQUEST`, per-hart `tp` locals,
//! OpenSBI IPI (`sPI`) and remote TLB shootdown (`RFNC`), and monotonic nanosecond clock.

#![allow(dead_code)]

use core::arch::{asm, global_asm};
use core::mem::{align_of, size_of};
#[cfg(not(feature = "direct-boot"))]
use core::mem::offset_of;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering, fence};

use crate::arch::{MAX_CPUS, PerCpu};
#[cfg(not(feature = "direct-boot"))]
use crate::boot::MpInfo;

/// Per-AP boot stack size (32 KiB, 16-byte aligned).
const AP_STACK_SIZE: usize = 32 * 1024;
/// Shift matching `AP_STACK_SIZE` (`1 << 15 == 32768`).
const AP_STACK_SHIFT: usize = 15;

/// Bounded wait timeout when bringing each secondary hart online (500 ms in `rdtime` ticks).
const AP_START_TIMEOUT_TICKS: u64 = super::cpu::TIMER_FREQ_HZ / 2;

/// Static per-hart state array indexed by logical `cpu_id` (`0..MAX_CPUS`).
static CPUS: [PerCpu; MAX_CPUS] = {
    let mut arr = [const { PerCpu::new(0) }; MAX_CPUS];
    let mut i = 0;
    while i < MAX_CPUS {
        arr[i] = PerCpu::new(i as u32);
        i += 1;
    }
    arr
};

/// Hardware RISC-V `hartid` values indexed by logical `cpu_id`.
static CPU_HARTID: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Rust entry point invoked by each secondary hart once arch bring-up completes.
static AP_ENTRY_FN: AtomicUsize = AtomicUsize::new(0);

#[repr(C, align(16))]
struct ApStack([u8; AP_STACK_SIZE]);

/// 32 KiB 16-byte-aligned boot stacks for secondary harts (`AP_STACKS[cpu_id]`).
#[unsafe(no_mangle)]
static mut AP_STACKS: [ApStack; MAX_CPUS] = [const { ApStack([0u8; AP_STACK_SIZE]) }; MAX_CPUS];

const _: () = {
    assert!(MAX_CPUS <= 32);
    #[cfg(not(feature = "direct-boot"))]
    {
        assert!(offset_of!(MpInfo, processor_id) == 0);
        assert!(offset_of!(MpInfo, hartid) == 8);
        assert!(offset_of!(MpInfo, _resvd1) == 16);
        assert!(offset_of!(MpInfo, goto_addr) == 24);
        assert!(offset_of!(MpInfo, extra_argument) == 32);
    }
    assert!(size_of::<ApStack>() == AP_STACK_SIZE);
    assert!(AP_STACK_SIZE == (1usize << AP_STACK_SHIFT));
    assert!(align_of::<ApStack>() == 16);
};

#[cfg(not(feature = "direct-boot"))]
global_asm!(
    ".section .text, \"ax\"",
    ".balign 4",
    ".global cairn_riscv64_ap_entry",
    "cairn_riscv64_ap_entry:",
    // Mask sstatus.SIE, zero sie, and establish S-mode invariant sscratch == 0.
    "csrci sstatus, 2",
    "csrw sie, zero",
    "csrw sscratch, zero",
    "mv tp, zero",
    // Clear sstatus.SUM (bit 18), sstatus.FS (bits 14:13, lazy FPU), and sstatus.VS (bits 10:9, RVV Off).
    "li t0, (1 << 18) | (3 << 13) | (3 << 9)",
    "csrc sstatus, t0",
    // Load logical cpu_id from MpInfo.extra_argument (byte offset 32).
    "ld t0, 32(a0)",
    // Compute SP = &AP_STACKS[cpu_id] top = &AP_STACKS + (cpu_id + 1) * 32768.
    "addi t1, t0, 1",
    "slli t1, t1, 15",
    ".option push",
    ".option norelax",
    "lla t2, AP_STACKS",
    ".option pop",
    "add sp, t2, t1",
    // Clear frame pointer and enter Rust AP bring-up with a0 = cpu_id.
    "mv s0, zero",
    "mv a0, t0",
    "call cairn_riscv64_ap_rust_entry",
    "1: wfi",
    "j 1b",
);

#[cfg(not(feature = "direct-boot"))]
unsafe extern "C" {
    fn cairn_riscv64_ap_entry(mp_info: *const MpInfo) -> !;
}

#[cfg(feature = "direct-boot")]
global_asm!(
    // Physical AP trampoline placed in `.text.boot` (VMA == LMA in 0x8020_xxxx).
    // Entered via OpenSBI HSM `hart_start` with satp = 0, a0 = hartid, a1 = opaque (cpu_id).
    ".section .text.boot, \"ax\"",
    ".option push",
    ".option norelax",
    ".balign 4",
    ".global cairn_direct_rv_ap_entry",
    "cairn_direct_rv_ap_entry:",
    "csrci sstatus, 2",
    "csrw sie, zero",
    "csrw sscratch, zero",
    "mv tp, zero",
    // Enable BSP's Sv48/Sv39 page table before jumping to higher half.
    "lla t0, BOOT_RV_SATP",
    "ld t0, 0(t0)",
    "csrw satp, t0",
    "sfence.vma",
    "ld t1, .Lrv_ap_higher_half_va",
    "jr t1",
    ".balign 8",
    ".Lrv_ap_higher_half_va:",
    ".quad cairn_direct_rv_ap_higher_half",
    ".option pop",

    // Higher-half rodata pointer to physical AP trampoline (avoids R_RISCV_PCREL_HI20 overflow).
    ".section .rodata, \"a\"",
    ".balign 8",
    ".global DIRECT_RV_AP_ENTRY_PA",
    "DIRECT_RV_AP_ENTRY_PA:",
    ".quad cairn_direct_rv_ap_entry",

    ".section .text, \"ax\"",
    ".option push",
    ".option norelax",
    ".balign 4",
    ".global cairn_direct_rv_ap_higher_half",
    "cairn_direct_rv_ap_higher_half:",
    // Clear sstatus.SUM (bit 18), sstatus.FS (bits 14:13, lazy FPU), and sstatus.VS (bits 10:9, RVV Off).
    "li t0, (1 << 18) | (3 << 13) | (3 << 9)",
    "csrc sstatus, t0",
    // Logical cpu_id arrived in a1 (opaque from SBI HSM hart_start).
    "mv t0, a1",
    "addi t1, t0, 1",
    "slli t1, t1, 15",
    "lla t2, AP_STACKS",
    "add sp, t2, t1",
    "mv s0, zero",
    "mv a0, t0",
    "call cairn_riscv64_ap_rust_entry",
    "2: wfi",
    "j 2b",
    ".option pop",
);

#[cfg(feature = "direct-boot")]
unsafe extern "C" {
    static DIRECT_RV_AP_ENTRY_PA: u64;
}

/// Rust secondary-hart initialization invoked from `cairn_riscv64_ap_entry`.
#[unsafe(no_mangle)]
extern "C" fn cairn_riscv64_ap_rust_entry(cpu_id: u64) -> ! {
    let cpu_idx = cpu_id as usize;
    if cpu_idx == 0 || cpu_idx >= MAX_CPUS {
        loop {
            super::cpu::wait_for_interrupt();
        }
    }

    // Bind &CPUS[cpu_id] into tp (x4) and permit U-mode `rdtime` (`scounteren.TM = 1`).
    let percpu_ptr = (&CPUS[cpu_idx] as *const PerCpu) as u64;
    unsafe {
        asm!("mv tp, {0}", in(reg) percpu_ptr, options(nomem, nostack));
        asm!("csrs scounteren, {0}", in(reg) 1u64 << 1, options(nomem, nostack));
    }

    // Install S-mode trap vector (stvec) and enforce sscratch == 0.
    super::trap::install();

    // Clear any stale software interrupt pending bit, arm the local supervisor timer,
    // enable sie.SSIE (bit 1) + sie.STIE (bit 5), and unmask sstatus.SIE so this AP
    // receives both OpenSBI IPIs and preemptive timer ticks for U-mode VCores.
    super::sbi::set_timer(super::cpu::rdtime().wrapping_add(100_000));
    unsafe {
        asm!(
            "csrci sip, 2",
            "csrs sie, {0}",
            in(reg) (1u64 << 1) | (1u64 << 5),
            options(nomem, nostack)
        );
    }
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

/// Binds `&CPUS[0]` into `tp`, records BSP's `hartid` from Limine's `MP_REQUEST`,
/// and marks `CPUS[0]` online.
pub fn init_bsp_cpu() {
    let ptr = (&CPUS[0] as *const PerCpu) as u64;
    unsafe {
        asm!("mv tp, {0}", in(reg) ptr, options(nomem, nostack));
    }

    #[cfg(not(feature = "direct-boot"))]
    let bsp_hartid = crate::boot::MP_REQUEST
        .response()
        .map(|r| r.bsp_id)
        .unwrap_or(0);
    #[cfg(feature = "direct-boot")]
    let bsp_hartid = crate::boot::direct::bsp_hw_id();
    CPU_HARTID[0].store(bsp_hartid, Ordering::Release);
    CPUS[0].online.store(1, Ordering::Release);
}

/// Returns a reference to the BSP `PerCpu` record (`CPUS[0]`).
#[inline]
pub fn bsp_cpu() -> &'static PerCpu {
    &CPUS[0]
}

/// Returns a reference to logical CPU `cpu_id`'s `PerCpu` record, if in range.
#[inline]
pub fn cpu_by_id(cpu_id: usize) -> Option<&'static PerCpu> {
    CPUS.get(cpu_id)
}

/// Returns the total number of harts currently marked online (including BSP).
pub fn online_cpu_count() -> u32 {
    let mut count = 0u32;
    for cpu in &CPUS {
        if cpu.online.load(Ordering::Acquire) != 0 {
            count += 1;
        }
    }
    count
}

/// Brings up all secondary harts reported by Limine's `MP_REQUEST` and invokes `ap_entry_fn(cpu_id)`
/// on each launched hart.
///
/// Returns the number of secondary harts that came online (excluding BSP).
pub fn start_secondary_cpus(ap_entry_fn: fn(u32) -> !) -> u32 {
    if CPUS[0].online.load(Ordering::Acquire) == 0 {
        init_bsp_cpu();
    }

    // Ensure BSP can also receive OpenSBI Supervisor Software Interrupts (IPIs).
    unsafe {
        asm!("csrci sip, 2", "csrsi sie, 2", options(nomem, nostack));
    }

    AP_ENTRY_FN.store(ap_entry_fn as usize, Ordering::Release);

    #[cfg(not(feature = "direct-boot"))]
    {
        let Some(resp) = crate::boot::MP_REQUEST.response() else {
            return 0;
        };

        let bsp_hartid = resp.bsp_id;
        CPU_HARTID[0].store(bsp_hartid, Ordering::Release);

        let mut next_cpu_id = 1usize;
        let mut started = 0u32;

        for mp in resp.cpus() {
            if mp.hartid == bsp_hartid {
                continue;
            }
            if next_cpu_id >= MAX_CPUS {
                break;
            }

            let cpu_id = next_cpu_id;
            next_cpu_id += 1;

            CPU_HARTID[cpu_id].store(mp.hartid, Ordering::Release);
            mp.extra_argument.store(cpu_id as u64, Ordering::Release);
            fence(Ordering::SeqCst);
            mp.goto_addr.store(
                cairn_riscv64_ap_entry as *const () as *mut (),
                Ordering::Release,
            );

            // Wait with a bounded `rdtime` timeout for the AP to complete arch init and set online = 1.
            let start_ticks = super::cpu::rdtime();
            while CPUS[cpu_id].online.load(Ordering::Acquire) == 0 {
                core::hint::spin_loop();
                if super::cpu::rdtime().wrapping_sub(start_ticks) >= AP_START_TIMEOUT_TICKS {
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
        const EID_HSM: u64 = 0x0048_534D; // "HSM"
        const FID_HSM_HART_START: u64 = 0;

        let bsp_hartid = crate::boot::direct::bsp_hw_id();
        CPU_HARTID[0].store(bsp_hartid, Ordering::Release);
        let entry_pa = unsafe { DIRECT_RV_AP_ENTRY_PA };

        let mut next_cpu_id = 1usize;
        let mut started = 0u32;

        for &hartid in crate::boot::direct::cpu_hw_ids() {
            if hartid == bsp_hartid {
                continue;
            }
            if next_cpu_id >= MAX_CPUS {
                break;
            }

            let cpu_id = next_cpu_id;
            next_cpu_id += 1;

            CPU_HARTID[cpu_id].store(hartid, Ordering::Release);
            fence(Ordering::SeqCst);

            let ret = super::sbi::sbi_call(
                EID_HSM,
                FID_HSM_HART_START,
                hartid,
                entry_pa,
                cpu_id as u64,
            );
            if ret.error != super::sbi::SBI_SUCCESS {
                continue;
            }

            let start_ticks = super::cpu::rdtime();
            while CPUS[cpu_id].online.load(Ordering::Acquire) == 0 {
                core::hint::spin_loop();
                if super::cpu::rdtime().wrapping_sub(start_ticks) >= AP_START_TIMEOUT_TICKS {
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

/// Sends an OpenSBI Supervisor Software Interrupt (IPI) to logical CPU `target_cpu_id`.
pub fn send_ipi(target_cpu_id: u32) {
    let idx = target_cpu_id as usize;
    if idx >= MAX_CPUS || CPUS[idx].online.load(Ordering::Acquire) == 0 {
        return;
    }

    let hartid = CPU_HARTID[idx].load(Ordering::Acquire);
    let _ = super::sbi::send_ipi(1, hartid);
}

/// Clears `sip.SSIP` (bit 1) and records receipt of an OpenSBI IPI on the current hart.
#[inline]
pub fn handle_ipi() {
    unsafe {
        asm!("csrci sip, 2", options(nomem, nostack));
    }
    super::cpu::current_cpu()
        .ipi_count
        .fetch_add(1, Ordering::Release);
}

/// Issues a remote full-range `SFENCE.VMA` via OpenSBI `RFNC` across all other online harts
/// and flushes the local hart's TLB with `sfence.vma`.
pub fn tlb_shootdown_all() {
    let my_cpu_id = super::cpu::current_cpu().cpu_id as usize;

    // Batch other online harts into 64-hart base windows so contiguous hart IDs
    // (0..63 on QEMU virt) require only a single OpenSBI RFENCE ecall.
    let mut handled = 0u32;
    for i in 0..MAX_CPUS {
        if i == my_cpu_id || (handled & (1u32 << i)) != 0 {
            continue;
        }
        if CPUS[i].online.load(Ordering::Acquire) == 0 {
            continue;
        }

        let base = CPU_HARTID[i].load(Ordering::Acquire);
        let mut hart_mask = 1u64;
        handled |= 1u32 << i;

        for j in (i + 1)..MAX_CPUS {
            if j == my_cpu_id || (handled & (1u32 << j)) != 0 {
                continue;
            }
            if CPUS[j].online.load(Ordering::Acquire) == 0 {
                continue;
            }
            let h = CPU_HARTID[j].load(Ordering::Acquire);
            if let Some(delta) = h.checked_sub(base) {
                if delta < 64 {
                    hart_mask |= 1u64 << delta;
                    handled |= 1u32 << j;
                }
            }
        }

        let _ = super::sbi::remote_sfence_vma(hart_mask, base, 0, u64::MAX);
    }

    unsafe {
        asm!("sfence.vma", options(nomem, nostack));
    }
}

/// Issues a remote ASID-targeted `SFENCE.VMA` via OpenSBI `RFNC` only to the online remote
/// harts selected by `cpu_mask`, and always flushes the local hart's TLB for `asid`.
/// When `cpu_mask` selects no remote harts, executes no OpenSBI RFENCE ecalls.
pub fn tlb_shootdown_asid_mask(asid: u16, cpu_mask: u64) {
    let my_cpu_id = super::cpu::current_cpu().cpu_id as usize;
    let remote_mask = if my_cpu_id < 64 {
        cpu_mask & !(1u64 << my_cpu_id)
    } else {
        cpu_mask
    };

    if remote_mask != 0 {
        let mut handled = 0u32;
        for i in 0..MAX_CPUS {
            if i == my_cpu_id
                || (remote_mask & (1u64 << i)) == 0
                || (handled & (1u32 << i)) != 0
            {
                continue;
            }
            if CPUS[i].online.load(Ordering::Acquire) == 0 {
                continue;
            }

            let base = CPU_HARTID[i].load(Ordering::Acquire);
            let mut hart_mask = 1u64;
            handled |= 1u32 << i;

            for j in (i + 1)..MAX_CPUS {
                if j == my_cpu_id
                    || (remote_mask & (1u64 << j)) == 0
                    || (handled & (1u32 << j)) != 0
                {
                    continue;
                }
                if CPUS[j].online.load(Ordering::Acquire) == 0 {
                    continue;
                }
                let h = CPU_HARTID[j].load(Ordering::Acquire);
                if let Some(delta) = h.checked_sub(base) {
                    if delta < 64 {
                        hart_mask |= 1u64 << delta;
                        handled |= 1u32 << j;
                    }
                }
            }

            if asid == 0
                || super::sbi::remote_sfence_vma_asid(hart_mask, base, 0, u64::MAX, asid as u64)
                    .is_err()
            {
                let _ = super::sbi::remote_sfence_vma(hart_mask, base, 0, u64::MAX);
            }
        }
    }

    unsafe {
        if asid == 0 {
            asm!("sfence.vma", options(nomem, nostack));
        } else {
            asm!(
                "sfence.vma zero, {0}",
                in(reg) asid as u64,
                options(nomem, nostack),
            );
        }
    }
}

/// Issues a remote ASID-targeted `SFENCE.VMA zero, asid` via OpenSBI `RFNC` (`FID=2`, falling
/// back to full-range `remote_sfence_vma` if unsupported) across all other online harts and
/// flushes the matching ASID locally.
#[inline]
pub fn tlb_shootdown_asid(asid: u16) {
    if asid == 0 {
        tlb_shootdown_all();
    } else {
        tlb_shootdown_asid_mask(asid, u64::MAX);
    }
}

/// Returns monotonic elapsed nanoseconds derived from `rdtime()` / `TIMER_FREQ_HZ`
/// using compile-time fixed-point arithmetic (zero runtime 128-bit division).
#[inline]
pub fn monotonic_ns() -> u64 {
    const FREQ: u64 = super::cpu::TIMER_FREQ_HZ;
    if 1_000_000_000 % FREQ == 0 {
        super::cpu::rdtime().wrapping_mul(1_000_000_000 / FREQ)
    } else {
        const MULT: u128 = ((1_000_000_000u128 << 32) + ((FREQ as u128) >> 1)) / (FREQ as u128);
        (((super::cpu::rdtime() as u128) * MULT) >> 32) as u64
    }
}
