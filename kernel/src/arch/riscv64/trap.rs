//! RISC-V 64-bit S-mode trap vector (`stvec`) and SBI supervisor timer interrupt handler.
//!
//! # `sscratch` Invariant
//! - While executing in **S-mode** (kernel), `sscratch == 0`.
//! - While executing in **U-mode** (userspace), `sscratch` holds the non-zero pointer to
//!   the 144-byte kernel frame established by `cairn_run_u_once` in [`super::user`].
//!
//! Upon any trap into `cairn_trap_vector`, `csrrw sp, sscratch, sp` atomically swaps `sp`
//! and `sscratch`:
//! - Non-zero `sp` => trap originated in U-mode; branch immediately to `cairn_u_trap_exit`.
//! - Zero `sp` => trap originated in S-mode; swap back to restore kernel `sp` and `sscratch = 0`,
//!   then save a 288-byte `TrapFrame` and dispatch to `cairn_s_trap_handler`.

use core::arch::{asm, global_asm};
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::arch::common::PendingIrqBitmap;

/// `scause` interrupt flag bit (bit 63 on RV64).
pub const SCAUSE_INTERRUPT_BIT: u64 = 1u64 << 63;
/// `scause` value for Supervisor Software Interrupt (`interrupt=1, code=1`).
pub const SCAUSE_SUPERVISOR_SOFTWARE: u64 = SCAUSE_INTERRUPT_BIT | 1;
/// `scause` value for Supervisor Timer Interrupt (`interrupt=1, code=5`).
pub const SCAUSE_SUPERVISOR_TIMER: u64 = SCAUSE_INTERRUPT_BIT | 5;
/// `scause` value for Supervisor External Interrupt (`interrupt=1, code=9`).
pub const SCAUSE_SUPERVISOR_EXTERNAL: u64 = SCAUSE_INTERRUPT_BIT | 9;

/// `sstatus.SIE` (Supervisor Interrupt Enable, bit 1).
const SSTATUS_SIE: u64 = 1u64 << 1;
/// `sie.STIE` (Supervisor Timer Interrupt Enable, bit 5).
const SIE_STIE: u64 = 1u64 << 5;
/// `sie.SEIE` (Supervisor External Interrupt Enable, bit 9).
const SIE_SEIE: u64 = 1u64 << 9;

// QEMU `virt` / SiFive PLIC physical memory map (BSP S-mode context = `bsp_hartid * 2 + 1`).
const PLIC_PHYS_BASE: u64 = 0x0C00_0000;
const PLIC_CTRL_MIN_SIZE: usize = 0x3000;
const PLIC_ENABLE_BASE: usize = 0x2000;
const PLIC_ENABLE_STRIDE: usize = 0x80;
const PLIC_CTX_BASE_OFFSET: u64 = 0x0020_0000;
const PLIC_CTX_STRIDE: u64 = 0x1000;
const PLIC_CTX_SIZE: usize = 0x1000;
const PLIC_CTX_THRESHOLD_OFFSET: usize = 0x0000;
const PLIC_CTX_CLAIM_OFFSET: usize = 0x0004;

/// Maximum external IRQ ID supported by the lock-free pending bitmap (`4 * 64 = 256`).
const MAX_EXTERNAL_IRQS: u32 = 256;

static TICK_INTERVAL: AtomicU64 = AtomicU64::new(0);
static PLIC_CTRL_BASE: AtomicUsize = AtomicUsize::new(0);
static PLIC_CTX_BASE: AtomicUsize = AtomicUsize::new(0);
static PLIC_CTX_ENABLE_OFFSET: AtomicUsize = AtomicUsize::new(PLIC_ENABLE_BASE + PLIC_ENABLE_STRIDE);
static PLIC_LOCK: AtomicBool = AtomicBool::new(false);
static PENDING_EXT_IRQS: PendingIrqBitmap = PendingIrqBitmap::new();

/// Full S-mode trap frame saved on the kernel stack for S-mode interrupts and exceptions.
#[repr(C)]
pub struct TrapFrame {
    /// General-purpose registers `x1..x31` (`x[i]` corresponds to `x(i+1)`).
    pub x: [u64; 31],
    pub sepc: u64,
    pub sstatus: u64,
    pub scause: u64,
    pub stval: u64,
    pub _pad: u64,
}

const _: () = {
    assert!(offset_of!(TrapFrame, x) == 0);
    assert!(offset_of!(TrapFrame, sepc) == 248);
    assert!(offset_of!(TrapFrame, sstatus) == 256);
    assert!(offset_of!(TrapFrame, scause) == 264);
    assert!(offset_of!(TrapFrame, stval) == 272);
    assert!(size_of::<TrapFrame>() == 288);
};

global_asm!(
    ".section .text.trap, \"ax\"",
    ".balign 4",
    ".global cairn_trap_vector",
    "cairn_trap_vector:",
    // Atomically distinguish U-mode traps (sscratch != 0) from S-mode traps (sscratch == 0).
    "csrrw sp, sscratch, sp",
    "bnez sp, cairn_u_trap_exit",
    // S-mode trap: restore kernel sp and keep sscratch == 0.
    "csrrw sp, sscratch, sp",

    ".balign 4",
    "cairn_s_trap_entry:",
    "addi sp, sp, -288",
    "sd x1,    0(sp)",
    "sd x3,   16(sp)",
    "sd x4,   24(sp)",
    "sd x5,   32(sp)",
    "sd x6,   40(sp)",
    "sd x7,   48(sp)",
    "sd x8,   56(sp)",
    "sd x9,   64(sp)",
    "sd x10,  72(sp)",
    "sd x11,  80(sp)",
    "sd x12,  88(sp)",
    "sd x13,  96(sp)",
    "sd x14, 104(sp)",
    "sd x15, 112(sp)",
    "sd x16, 120(sp)",
    "sd x17, 128(sp)",
    "sd x18, 136(sp)",
    "sd x19, 144(sp)",
    "sd x20, 152(sp)",
    "sd x21, 160(sp)",
    "sd x22, 168(sp)",
    "sd x23, 176(sp)",
    "sd x24, 184(sp)",
    "sd x25, 192(sp)",
    "sd x26, 200(sp)",
    "sd x27, 208(sp)",
    "sd x28, 216(sp)",
    "sd x29, 224(sp)",
    "sd x30, 232(sp)",
    "sd x31, 240(sp)",
    // Save original pre-trap kernel sp into TrapFrame.x[1] (x2).
    "addi t0, sp, 288",
    "sd t0, 8(sp)",
    // Save trap CSRs.
    "csrr t0, sepc",
    "csrr t1, sstatus",
    "csrr t2, scause",
    "csrr t3, stval",
    "sd t0, 248(sp)",
    "sd t1, 256(sp)",
    "sd t2, 264(sp)",
    "sd t3, 272(sp)",

    "mv a0, sp",
    "call cairn_s_trap_handler",

    // Restore trap CSRs and S-mode GPRs, then return via sret.
    "ld t0, 248(sp)",
    "ld t1, 256(sp)",
    "csrw sepc, t0",
    "csrw sstatus, t1",

    "ld x1,    0(sp)",
    "ld x3,   16(sp)",
    "ld x4,   24(sp)",
    "ld x5,   32(sp)",
    "ld x6,   40(sp)",
    "ld x7,   48(sp)",
    "ld x8,   56(sp)",
    "ld x9,   64(sp)",
    "ld x10,  72(sp)",
    "ld x11,  80(sp)",
    "ld x12,  88(sp)",
    "ld x13,  96(sp)",
    "ld x14, 104(sp)",
    "ld x15, 112(sp)",
    "ld x16, 120(sp)",
    "ld x17, 128(sp)",
    "ld x18, 136(sp)",
    "ld x19, 144(sp)",
    "ld x20, 152(sp)",
    "ld x21, 160(sp)",
    "ld x22, 168(sp)",
    "ld x23, 176(sp)",
    "ld x24, 184(sp)",
    "ld x25, 192(sp)",
    "ld x26, 200(sp)",
    "ld x27, 208(sp)",
    "ld x28, 216(sp)",
    "ld x29, 224(sp)",
    "ld x30, 232(sp)",
    "ld x31, 240(sp)",
    "addi sp, sp, 288",
    "sret",
);

unsafe extern "C" {
    static cairn_trap_vector: u8;
}

/// Installs `cairn_trap_vector` into `stvec` (Direct mode) and clears `sscratch = 0`.
pub fn install() {
    let vec_addr = (&raw const cairn_trap_vector) as u64;
    debug_assert_eq!(vec_addr & 0x3, 0, "stvec vector must be 4-byte aligned");
    unsafe {
        asm!(
            "csrw sscratch, zero",
            "csrw stvec, {0}",
            in(reg) vec_addr,
            options(nomem, nostack),
        );
    }
}

/// Configures the periodic SBI supervisor timer tick and enables `sie.STIE` and `sie.SEIE`
/// on the boot hart (which receives PLIC external interrupts routed to its S-mode context).
pub fn init_timer(period_ms: u64) {
    let ticks = (super::cpu::timer_freq_hz() * period_ms / 1000).max(1);
    TICK_INTERVAL.store(ticks, Ordering::Release);

    let _ = ensure_plic_mapped();

    let next = super::cpu::rdtime().wrapping_add(ticks);
    super::sbi::set_timer(next);

    unsafe {
        asm!(
            "csrs sie, {0}",
            in(reg) SIE_STIE | SIE_SEIE,
            options(nomem, nostack)
        );
    }
}

/// Acknowledges/re-arms the Supervisor Timer Interrupt and advances per-CPU tick & QSBR counters.
pub fn handle_timer_irq() {
    let cpu = super::cpu::current_cpu();
    cpu.irq_nesting.fetch_add(1, Ordering::Relaxed);

    let ticks = TICK_INTERVAL.load(Ordering::Relaxed);
    if ticks != 0 {
        let next = super::cpu::rdtime().wrapping_add(ticks);
        super::sbi::set_timer(next);
    }

    cpu.tick_count.fetch_add(1, Ordering::Relaxed);
    cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
    crate::vdso::update_fallback_mono(super::smp::monotonic_ns());

    cpu.irq_nesting.fetch_sub(1, Ordering::Relaxed);
}

/// Runs `f` with local S-mode interrupts masked and the PLIC register spinlock held.
#[inline]
fn with_plic_lock<F: FnOnce()>(f: F) {
    let saved_sstatus: u64;
    unsafe {
        asm!("csrrci {0}, sstatus, 2", out(reg) saved_sstatus, options(nomem, nostack));
    }
    while PLIC_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        while PLIC_LOCK.load(Ordering::Relaxed) {
            core::hint::spin_loop();
        }
    }
    f();
    PLIC_LOCK.store(false, Ordering::Release);
    if (saved_sstatus & SSTATUS_SIE) != 0 {
        unsafe {
            asm!("csrsi sstatus, 2", options(nomem, nostack));
        }
    }
}

/// Returns the PLIC S-mode context index for the boot hart (`bsp_hartid * 2 + 1`).
#[inline]
fn bsp_plic_context() -> usize {
    #[cfg(not(feature = "direct-boot"))]
    let bsp_hartid = crate::boot::MP_REQUEST
        .response()
        .map(|r| r.bsp_id)
        .unwrap_or(0) as usize;
    #[cfg(feature = "direct-boot")]
    let bsp_hartid = crate::boot::direct::bsp_hw_id() as usize;
    bsp_hartid.saturating_mul(2).saturating_add(1)
}

/// Lazily maps the QEMU `virt` PLIC priority/enable (`0x0C00_0000`) and BSP S-mode
/// context threshold/claim (`0x0C20_0000 + ctx * 0x1000`) MMIO regions and caches their VAs.
fn ensure_plic_mapped() -> Option<(usize, usize)> {
    let mut ctrl = PLIC_CTRL_BASE.load(Ordering::Acquire);
    let mut ctx_va = PLIC_CTX_BASE.load(Ordering::Acquire);
    if ctrl != 0 && ctx_va != 0 {
        return Some((ctrl, ctx_va));
    }
    if crate::mm::frame::stats().0 == 0 {
        return None;
    }
    let ctx_idx = bsp_plic_context();
    let enable_off = PLIC_ENABLE_BASE + ctx_idx * PLIC_ENABLE_STRIDE;
    let ctrl_size = (enable_off + (MAX_EXTERNAL_IRQS as usize / 8))
        .next_multiple_of(0x1000)
        .max(PLIC_CTRL_MIN_SIZE);
    let ctx_phys = PLIC_PHYS_BASE + PLIC_CTX_BASE_OFFSET + (ctx_idx as u64) * PLIC_CTX_STRIDE;
    PLIC_CTX_ENABLE_OFFSET.store(enable_off, Ordering::Release);

    if ctrl == 0 {
        let ptr = super::vspace::map_kernel_mmio_region(PLIC_PHYS_BASE, ctrl_size).ok()?;
        match PLIC_CTRL_BASE.compare_exchange(
            0,
            ptr as usize,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => ctrl = ptr as usize,
            Err(existing) => ctrl = existing,
        }
    }
    if ctx_va == 0 {
        let ptr = super::vspace::map_kernel_mmio_region(ctx_phys, PLIC_CTX_SIZE).ok()?;
        match PLIC_CTX_BASE.compare_exchange(
            0,
            ptr as usize,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => ctx_va = ptr as usize,
            Err(existing) => ctx_va = existing,
        }
    }
    Some((ctrl, ctx_va))
}

#[inline]
unsafe fn plic_set_enable_unlocked(ctrl: usize, irq: u32, enable: bool) {
    let enable_off = PLIC_CTX_ENABLE_OFFSET.load(Ordering::Acquire);
    let reg = (ctrl + enable_off + ((irq as usize) / 32) * 4) as *mut u32;
    let bit = 1u32 << (irq % 32);
    unsafe {
        let cur = reg.read_volatile();
        let next = if enable { cur | bit } else { cur & !bit };
        reg.write_volatile(next);
    }
}

/// Enables PLIC external interrupt `irq` for the boot hart's S-mode context.
#[allow(dead_code)]
pub fn enable_external_irq(irq: u32) {
    if irq == 0 || irq >= MAX_EXTERNAL_IRQS {
        return;
    }
    let Some((ctrl, ctx_va)) = ensure_plic_mapped() else {
        return;
    };
    if irq == super::PLATFORM_CONSOLE_IRQ {
        super::sbi::set_rx_irq_enabled(true);
    }
    with_plic_lock(|| unsafe {
        // Set source priority to 1 (lowest non-zero enabled priority).
        let prio_reg = (ctrl + (irq as usize) * 4) as *mut u32;
        prio_reg.write_volatile(1);
        // Allow all non-zero priorities on the BSP S-mode context (threshold = 0).
        let thresh_reg = (ctx_va + PLIC_CTX_THRESHOLD_OFFSET) as *mut u32;
        thresh_reg.write_volatile(0);
        // Enable IRQ bit in the BSP S-mode context enable bitmap.
        plic_set_enable_unlocked(ctrl, irq, true);
    });
    // Ensure `sie.SEIE` is set if called on the boot hart (secondary harts do not receive PLIC IRQs).
    if super::cpu::current_cpu().cpu_id == 0 {
        unsafe {
            asm!("csrs sie, {0}", in(reg) SIE_SEIE, options(nomem, nostack));
        }
    }
}

/// Masks PLIC external interrupt `irq` for the boot hart's S-mode context.
#[allow(dead_code)]
pub fn mask_external_irq(irq: u32) {
    if irq == 0 || irq >= MAX_EXTERNAL_IRQS {
        return;
    }
    let Some((ctrl, _)) = ensure_plic_mapped() else {
        return;
    };
    with_plic_lock(|| unsafe {
        plic_set_enable_unlocked(ctrl, irq, false);
    });
}

/// Unmasks PLIC external interrupt `irq` for the boot hart's S-mode context.
#[allow(dead_code)]
pub fn unmask_external_irq(irq: u32) {
    if irq == 0 || irq >= MAX_EXTERNAL_IRQS {
        return;
    }
    let Some((ctrl, _)) = ensure_plic_mapped() else {
        return;
    };
    with_plic_lock(|| unsafe {
        plic_set_enable_unlocked(ctrl, irq, true);
    });
}

/// Pops one pending external IRQ number from the lock-free `PENDING_EXT_IRQS` bitmap.
#[allow(dead_code)]
pub fn pop_pending_external_irq() -> Option<u32> {
    PENDING_EXT_IRQS.take_next()
}

/// Lock-free check for whether any external IRQ is currently pending.
#[inline]
#[allow(dead_code)]
pub fn has_pending_external_irq() -> bool {
    !PENDING_EXT_IRQS.is_empty()
}

/// Shortens the current hart's SBI timer compare before `wfi` when an active timer or
/// `OP_WAIT_ANY` deadline is closer than the periodic 10 ms tick.
#[inline]
pub fn arm_timer_deadline(now_ns: u64, deadline_ns: u64) {
    let tick_interval = TICK_INTERVAL.load(Ordering::Relaxed);
    if tick_interval == 0 {
        return;
    }
    let delta_ns = deadline_ns.saturating_sub(now_ns).clamp(50_000, 10_000_000);
    let freq = super::cpu::timer_freq_hz();
    if freq == 0 {
        return;
    }
    let want_ticks = ((delta_ns as u128 * freq as u128) / 1_000_000_000)
        .clamp(1, tick_interval as u128) as u64;
    if want_ticks < tick_interval {
        let now_ticks: u64;
        unsafe {
            asm!("rdtime {0}", out(reg) now_ticks, options(nomem, nostack));
        }
        super::sbi::set_timer(now_ticks.wrapping_add(want_ticks));
    }
}

/// Claims, completes, masks, and records a Supervisor External Interrupt from the BSP PLIC context.
pub fn handle_external_irq() {
    let cpu = super::cpu::current_cpu();
    cpu.irq_nesting.fetch_add(1, Ordering::Relaxed);

    let ctrl = PLIC_CTRL_BASE.load(Ordering::Acquire);
    let ctx_va = PLIC_CTX_BASE.load(Ordering::Acquire);
    if ctx_va != 0 {
        let claim_reg = (ctx_va + PLIC_CTX_CLAIM_OFFSET) as *mut u32;
        let mut claimed_irq = 0u32;
        with_plic_lock(|| unsafe {
            let irq = claim_reg.read_volatile();
            if irq > 0 {
                // Per the RISC-V PLIC specification, completion writes for disabled sources
                // are silently ignored. Complete while the enable bit is still 1 (with
                // `sstatus.SIE == 0`), then immediately mask before publishing `PENDING_EXT_IRQS`.
                claim_reg.write_volatile(irq);
                if ctrl != 0 && irq < MAX_EXTERNAL_IRQS {
                    plic_set_enable_unlocked(ctrl, irq, false);
                }
                claimed_irq = irq;
            }
        });
        if claimed_irq > 0 && claimed_irq < MAX_EXTERNAL_IRQS {
            PENDING_EXT_IRQS.set(claimed_irq);
        }
    }

    cpu.irq_nesting.fetch_sub(1, Ordering::Relaxed);
}

#[unsafe(no_mangle)]
extern "C" fn cairn_s_trap_handler(tf: &mut TrapFrame) {
    if tf.scause == SCAUSE_SUPERVISOR_TIMER {
        handle_timer_irq();
        return;
    }

    if tf.scause == SCAUSE_SUPERVISOR_SOFTWARE {
        super::smp::handle_ipi();
        return;
    }

    if tf.scause == SCAUSE_SUPERVISOR_EXTERNAL {
        handle_external_irq();
        return;
    }

    if (tf.scause & SCAUSE_INTERRUPT_BIT) != 0 {
        // Ignore unexpected supervisor interrupts gracefully.
        return;
    }

    let kind = match tf.scause {
        2 => "RISC-V Illegal Instruction (S-mode)",
        12 => "RISC-V Instruction Page Fault (S-mode)",
        13 => "RISC-V Load Page Fault (S-mode)",
        15 => "RISC-V Store/AMO Page Fault (S-mode)",
        _ => "RISC-V Unhandled S-mode Sync Exception",
    };
    crate::topple::on_fatal_trap(crate::topple::FatalTrapInfo {
        kind,
        code_label: "SCAUSE",
        code_val: tf.scause,
        pc_label: "SEPC",
        pc: tf.sepc,
        fault_addr_label: "STVAL",
        fault_addr: tf.stval,
        sp: tf.x[1],
        flags_label: "SSTATUS",
        flags: tf.sstatus,
    });
}
