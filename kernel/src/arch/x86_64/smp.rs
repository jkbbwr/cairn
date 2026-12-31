//! x86_64 SMP bring-up via Limine `MP_REQUEST`, per-CPU `IA32_GS_BASE` locals,
//! Local APIC cross-core IPIs & TLB shootdowns, and monotonic TSC nanosecond clock.

#![allow(dead_code)]

use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::mem::{align_of, offset_of, size_of};
use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence};

use super::cpu::{CpuLocal, IA32_GS_BASE, IA32_KERNEL_GS_BASE, read_cr3, write_cr3, wrmsr};
use crate::arch::{MAX_CPUS, PerCpu};
use crate::boot::MpInfo;

/// IDT vector used for general cross-core kernel IPIs (above IOAPIC GSIs `0x30..0x48`).
pub const IPI_VECTOR: u8 = 0xF0;
/// IDT vector used for cross-core TLB shootdown IPIs.
pub const TLB_SHOOTDOWN_VECTOR: u8 = 0xF1;

/// Per-AP boot stack size (32 KiB, 16-byte aligned).
const AP_STACK_SIZE: usize = 32 * 1024;
/// Shift matching `AP_STACK_SIZE` (`1 << 15 == 32768`).
const AP_STACK_SHIFT: usize = 15;

/// Bounded wait timeout when bringing each secondary core online (500 ms).
const AP_START_TIMEOUT_NS: u64 = 500_000_000;
/// Fallback spin bound for AP bring-up wait loop.
const AP_START_MAX_SPINS: u64 = 50_000_000;

/// Bounded wait timeout for cross-core TLB shootdown acknowledgements (50 ms).
const SHOOTDOWN_TIMEOUT_NS: u64 = 50_000_000;
/// Fallback spin bound for TLB shootdown waits and lock acquisition.
const SHOOTDOWN_MAX_SPINS: u64 = 5_000_000;

/// Fallback TSC frequency (2000 MHz) when CPUID leaves `0x15` and `0x16` report 0.
const DEFAULT_TSC_FREQ_HZ: u64 = 2_000_000_000;

struct SyncCpuLocal(UnsafeCell<CpuLocal>);
unsafe impl Sync for SyncCpuLocal {}

/// Static per-CPU `CpuLocal` array indexed by logical `cpu_id` (`0..MAX_CPUS`).
static CPUS: [SyncCpuLocal; MAX_CPUS] = {
    let mut arr = [const { SyncCpuLocal(UnsafeCell::new(CpuLocal::new(0))) }; MAX_CPUS];
    let mut i = 0;
    while i < MAX_CPUS {
        arr[i] = SyncCpuLocal(UnsafeCell::new(CpuLocal::new(i as u32)));
        i += 1;
    }
    arr
};

/// Hardware Local APIC IDs indexed by logical `cpu_id`.
static CPU_LAPIC_ID: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

/// Rust entry point invoked by each secondary core once arch bring-up completes.
static AP_ENTRY_FN: AtomicUsize = AtomicUsize::new(0);

/// Serializes cross-core TLB shootdowns so concurrent initiators do not overlap generations.
static SHOOTDOWN_LOCK: AtomicBool = AtomicBool::new(false);
/// Monotonic TLB shootdown generation incremented on each cross-core broadcast.
static SHOOTDOWN_GEN: AtomicU64 = AtomicU64::new(0);
/// Target logical ASID for the active shootdown (`0` = all contexts).
static SHOOTDOWN_TARGET_ASID: AtomicU16 = AtomicU16::new(0);
/// Per-CPU latest acknowledged TLB shootdown generation so stale ACKs from a timed-out
/// shootdown can never prematurely satisfy a subsequent shootdown.
static CPU_SHOOTDOWN_ACK_GEN: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// Cached TSC frequency in Hz (`0` until detected).
static TSC_FREQ_HZ: AtomicU64 = AtomicU64::new(0);
/// Precomputed fixed-point `(1_000_000_000 << 32) / TSC_FREQ_HZ` multiplier (`0` = uninitialized).
static TSC_MULT_SHIFT32: AtomicU64 = AtomicU64::new(0);
/// `true` iff `TSC_FREQ_HZ` was reported by CPUID leaf `0x15` or `0x16` (calibrated).
static TSC_CALIBRATED: AtomicBool = AtomicBool::new(false);
/// High-water mark enforcing cross-core monotonic `monotonic_ns()` on uncalibrated TCG guests.
static LAST_MONOTONIC_NS: AtomicU64 = AtomicU64::new(0);

#[repr(C, align(16))]
struct ApStack([u8; AP_STACK_SIZE]);

/// 32 KiB 16-byte-aligned boot stacks for secondary CPUs (`AP_STACKS[cpu_id]`).
#[unsafe(no_mangle)]
static mut AP_STACKS: [ApStack; MAX_CPUS] = [const { ApStack([0u8; AP_STACK_SIZE]) }; MAX_CPUS];

const _: () = {
    assert!(offset_of!(MpInfo, extra_argument) == 24);
    assert!(size_of::<ApStack>() == AP_STACK_SIZE);
    assert!(AP_STACK_SIZE == (1usize << AP_STACK_SHIFT));
    assert!(align_of::<ApStack>() == 16);
};

global_asm!(
    ".section .text, \"ax\"",
    ".balign 16",
    ".global cairn_x86_64_ap_entry",
    "cairn_x86_64_ap_entry:",
    // Mask interrupts and clear DF before switching stacks or entering Rust.
    "    cli",
    "    cld",
    // Enable SSE/FXSR (CR0: clear EM[2], set MP[1]; CR4: set OSFXSR[9] | OSXMMEXCPT[10])
    // so compiler-emitted SSE2 instructions never trigger #UD.
    "    mov rax, cr0",
    "    and ax, 0xfffb",
    "    or  ax, 0x0002",
    "    mov cr0, rax",
    "    mov rax, cr4",
    "    or  ax, 0x0600",
    "    mov cr4, rax",
    // Load logical cpu_id from MpInfo.extra_argument (byte offset 24).
    "    mov rdi, [rdi + 24]",
    // Compute RSP = &AP_STACKS[cpu_id] top = &AP_STACKS + (cpu_id + 1) * 32768, 16-byte aligned.
    "    mov rax, rdi",
    "    add rax, 1",
    "    shl rax, 15",
    "    lea rsp, [rip + AP_STACKS]",
    "    add rsp, rax",
    "    and rsp, -16",
    // Clear frame pointer and enter Rust AP bring-up with rdi = cpu_id.
    "    xor rbp, rbp",
    "    call cairn_x86_64_ap_rust_entry",
    "1:  cli",
    "    hlt",
    "    jmp 1b",
);

unsafe extern "C" {
    fn cairn_x86_64_ap_entry(mp_info: *const MpInfo) -> !;
}

#[inline]
fn cpu_per_cpu(cpu_idx: usize) -> &'static PerCpu {
    unsafe { &(*CPUS[cpu_idx].0.get()).per_cpu }
}

/// Initializes `CPUS[cpu_idx].self_ptr` and binds `IA32_GS_BASE` on the calling CPU.
#[inline]
fn bind_cpu_local(cpu_idx: usize) {
    let raw = CPUS[cpu_idx].0.get();
    let ptr = raw as u64;
    unsafe {
        addr_of_mut!((*raw).self_ptr).write(ptr);
        wrmsr(IA32_GS_BASE, ptr);
        wrmsr(IA32_KERNEL_GS_BASE, 0);
    }
}

/// Executes `cpuid` for `(leaf, subleaf)` while preserving LLVM-reserved `rbx`.
#[inline]
pub fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let eax: u32;
    let ebx_64: u64;
    let ecx: u32;
    let edx: u32;
    unsafe {
        asm!(
            "mov {tmp}, rbx",
            "cpuid",
            "xchg {tmp}, rbx",
            inout("eax") leaf => eax,
            tmp = out(reg) ebx_64,
            inout("ecx") subleaf => ecx,
            out("edx") edx,
            options(nomem, nostack, preserves_flags)
        );
    }
    (eax, ebx_64 as u32, ecx, edx)
}

/// Detects TSC frequency in Hz from CPUID leaf `0x15` (TSC/crystal clock) or leaf `0x16`
/// (processor base MHz), returning `(hz, calibrated)`.
fn detect_tsc_freq_hz() -> (u64, bool) {
    let (max_leaf, _, _, _) = cpuid(0, 0);

    if max_leaf >= 0x15 {
        let (denom, numer, crystal_hz, _) = cpuid(0x15, 0);
        if denom != 0 && numer != 0 && crystal_hz != 0 {
            let hz = (((crystal_hz as u128) * (numer as u128)) / (denom as u128)) as u64;
            if hz != 0 {
                return (hz, true);
            }
        }
    }

    if max_leaf >= 0x16 {
        let (base_mhz, _, _, _) = cpuid(0x16, 0);
        let mhz = (base_mhz & 0xFFFF) as u64;
        if mhz != 0 {
            return (mhz * 1_000_000, true);
        }
    }

    (DEFAULT_TSC_FREQ_HZ, false)
}

#[inline]
fn tsc_freq_hz() -> u64 {
    let cached = TSC_FREQ_HZ.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    let (detected, calibrated) = detect_tsc_freq_hz();
    let m = ((1_000_000_000u128 << 32) + ((detected as u128) >> 1)) / (detected as u128);
    let mult = if m > 0 && m < (u64::MAX as u128) {
        m as u64
    } else {
        u64::MAX
    };
    TSC_MULT_SHIFT32.store(mult, Ordering::Relaxed);
    TSC_CALIBRATED.store(calibrated, Ordering::Release);
    TSC_FREQ_HZ.store(detected, Ordering::Release);
    detected
}

/// Returns the hardware-calibrated TSC frequency in Hz if CPUID leaf `0x15` or `0x16`
/// reported it, or `None` when using the uncalibrated fallback frequency.
#[inline]
pub fn tsc_calibrated_freq_hz() -> Option<u64> {
    let hz = tsc_freq_hz();
    if TSC_CALIBRATED.load(Ordering::Acquire) {
        Some(hz)
    } else {
        None
    }
}

#[inline]
pub fn read_tsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!(
            "lfence",
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// Rust secondary-CPU initialization invoked from `cairn_x86_64_ap_entry`.
#[unsafe(no_mangle)]
extern "C" fn cairn_x86_64_ap_rust_entry(cpu_id: u64) -> ! {
    let cpu_idx = cpu_id as usize;
    if cpu_idx == 0 || cpu_idx >= MAX_CPUS {
        loop {
            super::cpu::disable_interrupts();
            super::cpu::wait_for_interrupt();
        }
    }

    // Enable x87/SSE/FXSR, XSAVE/AVX (`CR4.OSXSAVE` + `xsetbv`), and `CR4.SMEP`.
    super::user::init_cpu_features();

    // Enable EFER.NXE before loading the kernel PML4 (which marks MMIO pages NX).
    super::vspace::ensure_nxe();
    let kcr3 = super::vspace::kernel_cr3();
    if kcr3 != 0 {
        unsafe {
            write_cr3(kcr3);
        }
    }

    // Load this AP's private GDT + 64-bit TSS (`ltr`) and shared kernel IDT.
    super::gdt_idt::init_ap(cpu_idx);

    // Must run after GDT segment reload so `mov gs, ax` does not clear `IA32_GS_BASE`.
    bind_cpu_local(cpu_idx);

    // Configure SYSCALL/SYSRET MSRs so Ring-3 VCores on this AP can invoke `ring_enter`.
    super::user::init_syscall();

    // Enable this AP's Local APIC (SVR = 0x1FF, TPR = 0) and periodic preemptive timer.
    super::apic::init_ap();
    super::apic::init_ap_timer();
    CPU_LAPIC_ID[cpu_idx].store(super::apic::lapic_id(), Ordering::Release);

    // Enable interrupts before announcing online so IPIs and TLB shootdowns are serviced immediately.
    super::cpu::enable_interrupts();
    cpu_per_cpu(cpu_idx).online.store(1, Ordering::Release);

    let entry_addr = AP_ENTRY_FN.load(Ordering::Acquire);
    if entry_addr != 0 {
        let entry: fn(u32) -> ! = unsafe { core::mem::transmute(entry_addr) };
        entry(cpu_id as u32);
    }

    loop {
        super::cpu::wait_for_interrupt();
    }
}

/// Binds `&CPUS[0]` into `IA32_GS_BASE`, records BSP's initial Local APIC ID, caches
/// TSC frequency, and marks `CPUS[0]` online.
///
/// Must be called after `gdt_idt::init()` so segment selector reloads cannot clobber `GS_BASE`.
pub fn init_bsp_cpu() {
    bind_cpu_local(0);
    let (_, ebx, _, _) = cpuid(1, 0);
    let initial_lapic_id = (ebx >> 24) & 0xFF;
    CPU_LAPIC_ID[0].store(initial_lapic_id, Ordering::Release);
    let _ = tsc_freq_hz();
    cpu_per_cpu(0).online.store(1, Ordering::Release);
}

/// Updates BSP's recorded hardware Local APIC ID once the Local APIC is active.
pub fn record_bsp_lapic_id(lapic_id: u32) {
    CPU_LAPIC_ID[0].store(lapic_id, Ordering::Release);
}

/// Returns a reference to logical CPU `cpu_id`'s `PerCpu` record, if in range.
#[inline]
pub fn cpu_by_id(cpu_id: usize) -> Option<&'static PerCpu> {
    CPUS.get(cpu_id)
        .map(|c| unsafe { &(*c.0.get()).per_cpu })
}

/// Returns the total number of CPUs currently marked online (including BSP).
pub fn online_cpu_count() -> u32 {
    let mut count = 0u32;
    for slot in &CPUS {
        let per_cpu = unsafe { &(*slot.0.get()).per_cpu };
        if per_cpu.online.load(Ordering::Acquire) != 0 {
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
    if cpu_per_cpu(0).online.load(Ordering::Acquire) == 0 {
        init_bsp_cpu();
    }

    AP_ENTRY_FN.store(ap_entry_fn as usize, Ordering::Release);

    let Some(resp) = crate::boot::MP_REQUEST.response() else {
        return 0;
    };

    let bsp_lapic_id = resp.bsp_id;
    CPU_LAPIC_ID[0].store(bsp_lapic_id, Ordering::Release);

    let mut next_cpu_id = 1usize;
    let mut started = 0u32;

    for mp in resp.cpus() {
        if mp.lapic_id == bsp_lapic_id {
            continue;
        }
        if next_cpu_id >= MAX_CPUS {
            break;
        }

        let cpu_id = next_cpu_id;
        next_cpu_id += 1;

        CPU_LAPIC_ID[cpu_id].store(mp.lapic_id, Ordering::Release);
        mp.extra_argument.store(cpu_id as u64, Ordering::Release);
        fence(Ordering::SeqCst);
        mp.goto_addr.store(
            cairn_x86_64_ap_entry as *const () as *mut (),
            Ordering::Release,
        );

        // Wait with a bounded timeout for the AP to finish arch init and set online = 1.
        let start_ns = monotonic_ns();
        let mut spins = 0u64;
        while cpu_per_cpu(cpu_id).online.load(Ordering::Acquire) == 0 {
            core::hint::spin_loop();
            spins += 1;
            if monotonic_ns().saturating_sub(start_ns) >= AP_START_TIMEOUT_NS
                || spins >= AP_START_MAX_SPINS
            {
                break;
            }
        }

        if cpu_per_cpu(cpu_id).online.load(Ordering::Acquire) != 0 {
            started += 1;
        }
    }

    started
}

/// Sends a cross-core `IPI_VECTOR` (`0x40`) interrupt to logical CPU `target_cpu_id`.
pub fn send_ipi(target_cpu_id: u32) {
    let idx = target_cpu_id as usize;
    if idx >= MAX_CPUS || cpu_per_cpu(idx).online.load(Ordering::Acquire) == 0 {
        return;
    }

    let lapic_id = CPU_LAPIC_ID[idx].load(Ordering::Acquire);
    super::apic::send_ipi_vector(lapic_id, IPI_VECTOR);
}

/// Records receipt of an `IPI_VECTOR` (`0x40`) interrupt on the current CPU.
#[inline]
pub fn handle_ipi() {
    super::cpu::current_cpu()
        .ipi_count
        .fetch_add(1, Ordering::Release);
}

/// Handles a `TLB_SHOOTDOWN_VECTOR` (`0xF1`) interrupt (or inline poll while spinning
/// with `IF = 0` on `SHOOTDOWN_LOCK`) by capturing the active shootdown generation,
/// flushing cached PCIDs/TLB, and publishing this CPU's ack generation.
#[inline]
pub fn handle_tlb_shootdown() {
    let me = super::cpu::current_cpu().cpu_id as usize;
    let prev_ack = if me < MAX_CPUS {
        CPU_SHOOTDOWN_ACK_GEN[me].load(Ordering::Acquire)
    } else {
        0
    };
    // Capture generation and target ASID BEFORE flushing CR3 so this flush is only credited to
    // shootdowns whose page-table updates were already visible when the invalidation executed.
    // Re-read generation afterward: if another shootdown overlapped or multiple generations
    // elapsed since `prev_ack`, perform a full PCID/TLB flush so no ASID flush is ever missed.
    let shootdown_gen = SHOOTDOWN_GEN.load(Ordering::Acquire);
    let target_asid = SHOOTDOWN_TARGET_ASID.load(Ordering::Acquire);
    let gen_after = SHOOTDOWN_GEN.load(Ordering::Acquire);
    let effective_asid = if gen_after != shootdown_gen || shootdown_gen > prev_ack.saturating_add(1)
    {
        0
    } else {
        target_asid
    };
    if super::user::is_pcid_enabled() {
        if effective_asid != 0 && super::user::is_invpcid_enabled() {
            let pcid = super::vspace::pcid_for_asid(effective_asid);
            unsafe { super::vspace::invpcid_single_context(pcid) };
        } else {
            super::vspace::clear_local_cpu_pcids();
            if super::user::is_invpcid_enabled() {
                unsafe { super::vspace::invpcid_all_context() };
            } else {
                let cr3 = read_cr3() & !super::vspace::CR3_NOFLUSH;
                unsafe {
                    write_cr3(cr3);
                }
            }
        }
    } else {
        let cr3 = read_cr3();
        unsafe {
            write_cr3(cr3);
        }
    }
    if me < MAX_CPUS {
        CPU_SHOOTDOWN_ACK_GEN[me].fetch_max(shootdown_gen, Ordering::Release);
    }
}

/// Sends `TLB_SHOOTDOWN_VECTOR` (`0xF1`) only to online remote CPUs whose bits are set in
/// `remote_mask` and waits (bounded) for those targets to acknowledge the generation.
///
/// While spinning for `SHOOTDOWN_LOCK` (potentially with `IF = 0` inside an `IrqSpinLock`),
/// services any pending incoming shootdown inline to guarantee deadlock freedom when two
/// CPUs initiate cross-core TLB shootdowns simultaneously.
fn send_targeted_shootdown_ipis(asid: u16, remote_mask: u64) {
    if remote_mask == 0 || online_cpu_count() <= 1 {
        return;
    }

    let me = super::cpu::current_cpu().cpu_id as usize;
    let mut lock_spins = 0u64;
    let mut locked = false;
    while lock_spins < SHOOTDOWN_MAX_SPINS {
        if SHOOTDOWN_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            locked = true;
            break;
        }
        // Service any incoming shootdown targeted at us while `IF` may be disabled.
        if me < MAX_CPUS
            && CPU_SHOOTDOWN_ACK_GEN[me].load(Ordering::Acquire)
                < SHOOTDOWN_GEN.load(Ordering::Acquire)
        {
            handle_tlb_shootdown();
        }
        core::hint::spin_loop();
        lock_spins += 1;
    }

    if !locked {
        return;
    }

    SHOOTDOWN_TARGET_ASID.store(asid, Ordering::Release);
    let shootdown_gen = SHOOTDOWN_GEN.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    let mut sent_mask = 0u32;

    for cpu_id in 0..MAX_CPUS {
        if cpu_id == me || (remote_mask & (1u64 << cpu_id)) == 0 {
            continue;
        }
        if cpu_per_cpu(cpu_id).online.load(Ordering::Acquire) != 0 {
            let lapic_id = CPU_LAPIC_ID[cpu_id].load(Ordering::Acquire);
            sent_mask |= 1u32 << cpu_id;
            super::apic::send_ipi_vector(lapic_id, TLB_SHOOTDOWN_VECTOR);
        }
    }

    if sent_mask != 0 {
        let start_ns = monotonic_ns();
        let mut spins = 0u64;
        loop {
            let mut all_acked = true;
            for cpu_id in 0..MAX_CPUS {
                if (sent_mask & (1u32 << cpu_id)) != 0
                    && CPU_SHOOTDOWN_ACK_GEN[cpu_id].load(Ordering::Acquire) < shootdown_gen
                {
                    all_acked = false;
                    break;
                }
            }
            if all_acked {
                break;
            }
            core::hint::spin_loop();
            spins += 1;
            if monotonic_ns().saturating_sub(start_ns) >= SHOOTDOWN_TIMEOUT_NS
                || spins >= SHOOTDOWN_MAX_SPINS
            {
                break;
            }
        }
    }

    SHOOTDOWN_LOCK.store(false, Ordering::Release);
}

/// Flushes local TLB (PCID-aware) and, when multiple CPUs are online, broadcasts
/// `TLB_SHOOTDOWN_VECTOR` (`0xF1`) to all other online CPUs and waits (bounded) until each
/// target acknowledges the current monotonic shootdown generation.
pub fn tlb_shootdown_all() {
    if super::user::is_pcid_enabled() {
        super::vspace::invalidate_all_pcids_all_cpus();
        if super::user::is_invpcid_enabled() {
            unsafe { super::vspace::invpcid_all_context() };
        } else {
            let cr3 = read_cr3() & !super::vspace::CR3_NOFLUSH;
            unsafe {
                write_cr3(cr3);
            }
        }
    } else {
        let cr3 = read_cr3();
        unsafe {
            write_cr3(cr3);
        }
    }

    let me = super::cpu::current_cpu().cpu_id as usize;
    let all_remote = if me < 64 { !(1u64 << me) } else { u64::MAX };
    send_targeted_shootdown_ipis(0, all_remote);
}

/// Performs an ASID/PCID-targeted TLB shootdown restricted to the CPUs in `cpu_mask`:
/// - Always invalidates `asid`'s PCID across all CPUs' clean bitmaps and flushes locally.
/// - Sends no cross-CPU shootdown IPIs when `cpu_mask` has no remote bits set.
/// - Otherwise sends `TLB_SHOOTDOWN_VECTOR` IPIs only to CPUs in `cpu_mask` (excluding self).
#[inline]
pub fn tlb_shootdown_asid_mask(asid: u16, cpu_mask: u64) {
    if asid == 0 {
        if cpu_mask == u64::MAX {
            tlb_shootdown_all();
            return;
        }
        if super::user::is_pcid_enabled() {
            super::vspace::invalidate_all_pcids_all_cpus();
            if super::user::is_invpcid_enabled() {
                unsafe { super::vspace::invpcid_all_context() };
            } else {
                let cr3 = read_cr3() & !super::vspace::CR3_NOFLUSH;
                unsafe {
                    write_cr3(cr3);
                }
            }
        } else {
            let cr3 = read_cr3();
            unsafe {
                write_cr3(cr3);
            }
        }
    } else {
        // Marks `pcid` dirty on all CPUs (so non-running CPUs flush automatically on next
        // `VSpace::activate()`) and invalidates locally via `invpcid` / `CR3`.
        super::vspace::VSpace::flush_asid(asid);
    }

    let me = super::cpu::current_cpu().cpu_id as usize;
    let remote_mask = if me < 64 {
        cpu_mask & !(1u64 << me)
    } else {
        cpu_mask
    };
    send_targeted_shootdown_ipis(asid, remote_mask);
}

/// Performs an ASID/PCID-targeted cross-core TLB shootdown on x86_64 across all other online CPUs.
#[inline]
pub fn tlb_shootdown_asid(asid: u16) {
    tlb_shootdown_asid_mask(asid, u64::MAX);
}

/// Returns monotonic elapsed nanoseconds derived from `rdtsc` and CPUID `0x15`/`0x16`
/// TSC frequency using fixed-point `(tsc * mult) >> 32` multiplication (zero `u128` division).
#[inline]
pub fn monotonic_ns() -> u64 {
    let tsc = read_tsc();
    let mut mult = TSC_MULT_SHIFT32.load(Ordering::Relaxed);
    if mult == 0 {
        let _ = tsc_freq_hz();
        mult = TSC_MULT_SHIFT32.load(Ordering::Relaxed);
    }
    let raw_ns = if mult != 0 && mult != u64::MAX {
        (((tsc as u128) * (mult as u128)) >> 32) as u64
    } else {
        let freq = tsc_freq_hz();
        (((tsc as u128) * 1_000_000_000u128) / (freq as u128)) as u64
    };
    if TSC_CALIBRATED.load(Ordering::Relaxed) {
        return raw_ns;
    }
    let prev = LAST_MONOTONIC_NS.fetch_max(raw_ns, Ordering::AcqRel);
    if raw_ns >= prev { raw_ns } else { prev }
}
