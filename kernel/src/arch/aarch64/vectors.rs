//! AArch64 EL1 exception vector table (`VBAR_EL1`).

use core::arch::{asm, global_asm};

#[repr(C)]
pub struct TrapFrame {
    pub x: [u64; 31],
    pub elr_el1: u64,
    pub spsr_el1: u64,
    pub esr_el1: u64,
    pub far_el1: u64,
    pub _pad: u64,
}

global_asm!(
    ".macro SAVE_CONTEXT",
    "sub sp, sp, #288",
    "stp x0,  x1,  [sp, #0]",
    "stp x2,  x3,  [sp, #16]",
    "stp x4,  x5,  [sp, #32]",
    "stp x6,  x7,  [sp, #48]",
    "stp x8,  x9,  [sp, #64]",
    "stp x10, x11, [sp, #80]",
    "stp x12, x13, [sp, #96]",
    "stp x14, x15, [sp, #112]",
    "stp x16, x17, [sp, #128]",
    "stp x18, x19, [sp, #144]",
    "stp x20, x21, [sp, #160]",
    "stp x22, x23, [sp, #176]",
    "stp x24, x25, [sp, #192]",
    "stp x26, x27, [sp, #208]",
    "stp x28, x29, [sp, #224]",
    "mrs x10, elr_el1",
    "stp x30, x10, [sp, #240]",
    "mrs x11, spsr_el1",
    "mrs x12, esr_el1",
    "stp x11, x12, [sp, #256]",
    "mrs x13, far_el1",
    "str x13, [sp, #272]",
    ".endm",

    ".macro RESTORE_CONTEXT",
    "ldp x11, x12, [sp, #256]",
    "msr spsr_el1, x11",
    "ldp x30, x10, [sp, #240]",
    "msr elr_el1, x10",
    "ldp x28, x29, [sp, #224]",
    "ldp x26, x27, [sp, #208]",
    "ldp x24, x25, [sp, #192]",
    "ldp x22, x23, [sp, #176]",
    "ldp x20, x21, [sp, #160]",
    "ldp x18, x19, [sp, #144]",
    "ldp x16, x17, [sp, #128]",
    "ldp x14, x15, [sp, #112]",
    "ldp x12, x13, [sp, #96]",
    "ldp x10, x11, [sp, #80]",
    "ldp x8,  x9,  [sp, #64]",
    "ldp x6,  x7,  [sp, #48]",
    "ldp x4,  x5,  [sp, #32]",
    "ldp x2,  x3,  [sp, #16]",
    "ldp x0,  x1,  [sp, #0]",
    "add sp, sp, #288",
    "eret",
    ".endm",

    ".macro VECTOR_ENTRY target",
    ".balign 0x80",
    "b \\target",
    ".endm",

    ".section .text.vectors, \"ax\"",
    ".balign 0x800",
    ".global CAIRN_VECTORS",
    "CAIRN_VECTORS:",
    // Current EL with SP0
    "VECTOR_ENTRY vec_sync_unhandled",
    "VECTOR_ENTRY vec_irq_el1",
    "VECTOR_ENTRY vec_sync_unhandled",
    "VECTOR_ENTRY vec_sync_unhandled",
    // Current EL with SPx
    "VECTOR_ENTRY vec_sync_el1",
    "VECTOR_ENTRY vec_irq_el1",
    "VECTOR_ENTRY vec_sync_unhandled",
    "VECTOR_ENTRY vec_sync_unhandled",
    // Lower EL using AArch64 (EL0 traps & ring_enter trampoline in user.rs)
    "VECTOR_ENTRY cairn_el0_sync_entry",
    "VECTOR_ENTRY cairn_el0_irq_entry",
    "VECTOR_ENTRY cairn_el0_fiq_entry",
    "VECTOR_ENTRY cairn_el0_serror_entry",
    // Lower EL using AArch32 (unused)
    "VECTOR_ENTRY vec_sync_unhandled",
    "VECTOR_ENTRY vec_sync_unhandled",
    "VECTOR_ENTRY vec_sync_unhandled",
    "VECTOR_ENTRY vec_sync_unhandled",

    "vec_sync_el1:",
    "SAVE_CONTEXT",
    "mov x0, sp",
    "bl el1_sync_handler",
    "RESTORE_CONTEXT",

    "vec_sync_el0:",
    "SAVE_CONTEXT",
    "mov x0, sp",
    "bl el0_sync_handler",
    "RESTORE_CONTEXT",

    "vec_irq_el1:",
    "SAVE_CONTEXT",
    "mov x0, sp",
    "bl el1_irq_handler",
    "RESTORE_CONTEXT",

    "vec_sync_unhandled:",
    "SAVE_CONTEXT",
    "mov x0, sp",
    "bl unhandled_exception_handler",
    "1: wfi",
    "b 1b",
);

unsafe extern "C" {
    static CAIRN_VECTORS: u8;
}

pub fn install() {
    let vbar = (&raw const CAIRN_VECTORS) as u64;
    unsafe {
        asm!(
            "msr vbar_el1, {0}",
            "isb",
            in(reg) vbar,
            options(nomem, nostack)
        );
    }
}

#[unsafe(no_mangle)]
extern "C" fn el1_sync_handler(tf: &TrapFrame) -> ! {
    crate::topple::on_fatal_trap(crate::topple::FatalTrapInfo {
        kind: "AArch64 EL1 Synchronous Fault",
        code_label: "ESR",
        code_val: tf.esr_el1,
        pc_label: "ELR",
        pc: tf.elr_el1,
        fault_addr_label: "FAR",
        fault_addr: tf.far_el1,
        sp: (tf as *const TrapFrame) as u64,
        flags_label: "SPSR",
        flags: tf.spsr_el1,
    })
}

#[unsafe(no_mangle)]
extern "C" fn el0_sync_handler(tf: &mut TrapFrame) {
    let ec = (tf.esr_el1 >> 26) & 0x3f;
    crate::kprintln!(
        "[TRAP] EL0 sync exception: EC={:#x} ELR={:#018x} FAR={:#018x}",
        ec,
        tf.elr_el1,
        tf.far_el1
    );
}

#[unsafe(no_mangle)]
extern "C" fn el1_irq_handler(_tf: &mut TrapFrame) {
    let cpu = super::cpu::current_cpu();
    cpu.irq_nesting
        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);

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

    cpu.irq_nesting
        .fetch_sub(1, core::sync::atomic::Ordering::Relaxed);
}

#[unsafe(no_mangle)]
extern "C" fn unhandled_exception_handler(tf: &TrapFrame) -> ! {
    crate::topple::on_fatal_trap(crate::topple::FatalTrapInfo {
        kind: "AArch64 Unhandled Kernel Exception",
        code_label: "ESR",
        code_val: tf.esr_el1,
        pc_label: "ELR",
        pc: tf.elr_el1,
        fault_addr_label: "FAR",
        fault_addr: tf.far_el1,
        sp: (tf as *const TrapFrame) as u64,
        flags_label: "SPSR",
        flags: tf.spsr_el1,
    })
}
