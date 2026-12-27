//! x86_64 GDT, 64-bit TSS, and 256-entry IDT setup + unified ISR dispatch.
//!
//! GDT layout (exact match for `IA32_STAR` `SYSCALL`/`SYSRET` and Ring-3 `iretq`):
//! - `0x00`: Null descriptor
//! - `0x08`: Kernel 64-bit Code (`KERNEL_CS = 0x08`)
//! - `0x10`: Kernel Data (`KERNEL_DS = 0x10`)
//! - `0x18`: User Data (`USER_DS = 0x18 | 3 = 0x1B`)
//! - `0x20`: User 64-bit Code (`USER_CS = 0x20 | 3 = 0x23`)
//! - `0x28`: 64-bit Available TSS (16-byte system descriptor, `TSS_SEL = 0x28`)

#![allow(dead_code)]

use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::mem::size_of;
use core::ptr::addr_of_mut;
use core::sync::atomic::Ordering;

use crate::arch::MAX_CPUS;

pub const KERNEL_CS: u16 = 0x08;
pub const KERNEL_DS: u16 = 0x10;
pub const USER_DS: u16 = 0x18 | 3; // 0x1B
pub const USER_CS: u16 = 0x20 | 3; // 0x23
pub const TSS_SEL: u16 = 0x28;

/// Dedicated 16 KiB IST1 stack for `#DF` (Double Fault, vector 8) per physical CPU.
#[repr(C, align(16))]
struct DoubleFaultStack([u8; 16 * 1024]);

static DF_STACKS: SyncCell<[DoubleFaultStack; MAX_CPUS]> =
    SyncCell(UnsafeCell::new([const { DoubleFaultStack([0; 16 * 1024]) }; MAX_CPUS]));

struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}

#[repr(C, packed)]
struct DescriptorTablePtr {
    limit: u16,
    base: u64,
}

/// 64-bit Task State Segment (104 bytes).
#[repr(C, packed)]
pub struct Tss64 {
    _reserved0: u32,
    pub rsp: [u64; 3],
    _reserved1: u64,
    pub ist: [u64; 7],
    _reserved2: u64,
    _reserved3: u16,
    pub iomap_base: u16,
}

const _: () = {
    assert!(size_of::<Tss64>() == 104);
};

impl Tss64 {
    const fn new() -> Self {
        Self {
            _reserved0: 0,
            rsp: [0; 3],
            _reserved1: 0,
            ist: [0; 7],
            _reserved2: 0,
            _reserved3: 0,
            iomap_base: size_of::<Tss64>() as u16,
        }
    }
}

const BASE_GDT_ENTRIES: [u64; 7] = [
    0x0000_0000_0000_0000, // 0x00: Null
    0x00AF_9A00_0000_FFFF, // 0x08: Kernel 64-bit Code (P=1, DPL=0, L=1)
    0x00CF_9200_0000_FFFF, // 0x10: Kernel Data (P=1, DPL=0)
    0x00CF_F200_0000_FFFF, // 0x18: User Data (P=1, DPL=3) -> 0x1B
    0x00AF_FA00_0000_FFFF, // 0x20: User 64-bit Code (P=1, DPL=3, L=1) -> 0x23
    0x0000_0000_0000_0000, // 0x28: TSS low  (filled at runtime)
    0x0000_0000_0000_0000, // 0x30: TSS high (filled at runtime)
];

#[repr(C, align(16))]
struct GdtTable([u64; 7]);

static GDTS: SyncCell<[GdtTable; MAX_CPUS]> =
    SyncCell(UnsafeCell::new([const { GdtTable(BASE_GDT_ENTRIES) }; MAX_CPUS]));

static TSSS: SyncCell<[Tss64; MAX_CPUS]> =
    SyncCell(UnsafeCell::new([const { Tss64::new() }; MAX_CPUS]));

/// 16-byte 64-bit IDT Gate Descriptor.
#[repr(C)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

const _: () = {
    assert!(size_of::<IdtEntry>() == 16);
};

impl IdtEntry {
    const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }

    const fn interrupt_gate(handler: u64, ist: u8) -> Self {
        Self {
            offset_low: handler as u16,
            selector: KERNEL_CS,
            ist: ist & 0x7,
            type_attr: 0x8E, // Present=1, DPL=0, 64-bit Interrupt Gate (clears IF)
            offset_mid: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            reserved: 0,
        }
    }
}

#[repr(C, align(16))]
struct IdtTable([IdtEntry; 256]);

static IDT: SyncCell<IdtTable> = SyncCell(UnsafeCell::new(IdtTable([IdtEntry::missing(); 256])));

/// Kernel-mode interrupt/exception frame passed to `cairn_x86_64_kernel_isr`.
#[repr(C)]
pub struct InterruptFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

/// Updates the calling CPU's `TSSS[cpu_id].rsp[0]` so hardware Ring-3 -> Ring-0 interrupts
/// switch to `rsp0`.
#[unsafe(no_mangle)]
pub extern "C" fn cairn_set_tss_rsp0(rsp0: u64) {
    let cpu_idx = (super::cpu::current_cpu().cpu_id as usize).min(MAX_CPUS - 1);
    unsafe {
        let tss = addr_of_mut!((*TSSS.0.get())[cpu_idx]);
        addr_of_mut!((*tss).rsp).cast::<u64>().write_unaligned(rsp0);
    }
}

/// Rust wrapper around [`cairn_set_tss_rsp0`] updating the current CPU's TSS `rsp0`.
#[inline]
pub fn set_tss_rsp0(rsp0: u64) {
    cairn_set_tss_rsp0(rsp0);
}

/// Ring-0 interrupt and exception dispatcher called from `cairn_isr_common`.
#[unsafe(no_mangle)]
extern "C" fn cairn_x86_64_kernel_isr(frame: &InterruptFrame) {
    let vec = frame.vector as u8;
    if vec == super::apic::TIMER_VECTOR {
        let cpu = super::cpu::current_cpu();
        cpu.irq_nesting.fetch_add(1, Ordering::Relaxed);
        super::apic::handle_timer_irq();
        cpu.irq_nesting.fetch_sub(1, Ordering::Relaxed);
        return;
    }

    if (super::apic::EXT_IRQ_VECTOR_BASE..super::apic::EXT_IRQ_VECTOR_END).contains(&vec) {
        let cpu = super::cpu::current_cpu();
        cpu.irq_nesting.fetch_add(1, Ordering::Relaxed);
        super::apic::record_external_irq((vec - super::apic::EXT_IRQ_VECTOR_BASE) as u32);
        super::apic::eoi();
        cpu.irq_nesting.fetch_sub(1, Ordering::Relaxed);
        return;
    }

    if vec == super::smp::IPI_VECTOR {
        let cpu = super::cpu::current_cpu();
        cpu.irq_nesting.fetch_add(1, Ordering::Relaxed);
        super::smp::handle_ipi();
        super::apic::eoi();
        cpu.irq_nesting.fetch_sub(1, Ordering::Relaxed);
        return;
    }

    if vec == super::smp::TLB_SHOOTDOWN_VECTOR {
        let cpu = super::cpu::current_cpu();
        cpu.irq_nesting.fetch_add(1, Ordering::Relaxed);
        super::smp::handle_tlb_shootdown();
        super::apic::eoi();
        cpu.irq_nesting.fetch_sub(1, Ordering::Relaxed);
        return;
    }

    if vec == super::apic::SPURIOUS_VECTOR {
        return;
    }

    if vec >= 32 {
        super::apic::eoi();
        return;
    }

    let cr2 = super::cpu::read_cr2();
    let kind = match frame.vector {
        0 => "x86_64 #DE Divide Error",
        6 => "x86_64 #UD Invalid Opcode",
        8 => "x86_64 #DF Double Fault",
        13 => "x86_64 #GP General Protection Fault",
        14 => "x86_64 #PF Ring-0 Page Fault",
        _ => "x86_64 Unhandled Ring-0 Exception",
    };
    crate::topple::on_fatal_trap(crate::topple::FatalTrapInfo {
        kind,
        code_label: "VEC/ERR",
        code_val: (frame.vector << 32) | (frame.error_code & 0xFFFF_FFFF),
        pc_label: "RIP",
        pc: frame.rip,
        fault_addr_label: "CR2",
        fault_addr: cr2,
        sp: frame.rsp,
        flags_label: "RFLAGS",
        flags: frame.rflags,
    });
}

global_asm!(
    ".section .text, \"ax\"",
    ".macro ISR_NOERR vec",
    ".balign 16",
    ".global cairn_isr_\\vec",
    "cairn_isr_\\vec:",
    "    push 0",
    "    push \\vec",
    "    jmp cairn_isr_common",
    ".endm",

    ".macro ISR_ERR vec",
    ".balign 16",
    ".global cairn_isr_\\vec",
    "cairn_isr_\\vec:",
    "    push \\vec",
    "    jmp cairn_isr_common",
    ".endm",

    "ISR_NOERR 0",
    "ISR_NOERR 1",
    "ISR_NOERR 2",
    "ISR_NOERR 3",
    "ISR_NOERR 4",
    "ISR_NOERR 5",
    "ISR_NOERR 6",
    "ISR_NOERR 7",
    "ISR_ERR   8",
    "ISR_NOERR 9",
    "ISR_ERR   10",
    "ISR_ERR   11",
    "ISR_ERR   12",
    "ISR_ERR   13",
    "ISR_ERR   14",
    "ISR_NOERR 15",
    "ISR_NOERR 16",
    "ISR_ERR   17",
    "ISR_NOERR 18",
    "ISR_NOERR 19",
    "ISR_NOERR 20",
    "ISR_ERR   21",
    "ISR_NOERR 22",
    "ISR_NOERR 23",
    "ISR_NOERR 24",
    "ISR_NOERR 25",
    "ISR_NOERR 26",
    "ISR_NOERR 27",
    "ISR_NOERR 28",
    "ISR_ERR   29",
    "ISR_ERR   30",
    "ISR_NOERR 31",
    "ISR_NOERR 32",
    "ISR_NOERR 48",
    "ISR_NOERR 49",
    "ISR_NOERR 50",
    "ISR_NOERR 51",
    "ISR_NOERR 52",
    "ISR_NOERR 53",
    "ISR_NOERR 54",
    "ISR_NOERR 55",
    "ISR_NOERR 56",
    "ISR_NOERR 57",
    "ISR_NOERR 58",
    "ISR_NOERR 59",
    "ISR_NOERR 60",
    "ISR_NOERR 61",
    "ISR_NOERR 62",
    "ISR_NOERR 63",
    "ISR_NOERR 64",
    "ISR_NOERR 65",
    "ISR_NOERR 66",
    "ISR_NOERR 67",
    "ISR_NOERR 68",
    "ISR_NOERR 69",
    "ISR_NOERR 70",
    "ISR_NOERR 71",
    "ISR_NOERR 240",
    "ISR_NOERR 241",
    "ISR_NOERR 254",
    "ISR_NOERR 255",

    // Common interrupt/exception dispatcher.
    // Stack on entry:
    //   [rsp + 0]  = vector
    //   [rsp + 8]  = error_code
    //   [rsp + 16] = rip
    //   [rsp + 24] = cs
    //   [rsp + 32] = rflags
    //   [rsp + 40] = rsp
    //   [rsp + 48] = ss
    ".balign 16",
    ".global cairn_isr_common",
    "cairn_isr_common:",
    "    test qword ptr [rsp + 24], 3",
    "    jnz cairn_user_trap_from_isr",

    // Ring-0 trap path (GS_BASE is already kernel CpuLocal).
    // Hardware aligns RSP to 16 bytes before pushing 5 qwords; +2 qwords (err, vec)
    // +15 GPRs = 22 qwords = 176 bytes -> RSP is 16-byte aligned before `call`.
    "    push rax",
    "    push rbx",
    "    push rcx",
    "    push rdx",
    "    push rsi",
    "    push rdi",
    "    push rbp",
    "    push r8",
    "    push r9",
    "    push r10",
    "    push r11",
    "    push r12",
    "    push r13",
    "    push r14",
    "    push r15",
    "    cld",
    "    mov rdi, rsp",
    "    call cairn_x86_64_kernel_isr",
    "    pop r15",
    "    pop r14",
    "    pop r13",
    "    pop r12",
    "    pop r11",
    "    pop r10",
    "    pop r9",
    "    pop r8",
    "    pop rbp",
    "    pop rdi",
    "    pop rsi",
    "    pop rdx",
    "    pop rcx",
    "    pop rbx",
    "    pop rax",
    "    add rsp, 16",
    "    iretq",
);

unsafe extern "C" {
    fn cairn_isr_0();
    fn cairn_isr_1();
    fn cairn_isr_2();
    fn cairn_isr_3();
    fn cairn_isr_4();
    fn cairn_isr_5();
    fn cairn_isr_6();
    fn cairn_isr_7();
    fn cairn_isr_8();
    fn cairn_isr_9();
    fn cairn_isr_10();
    fn cairn_isr_11();
    fn cairn_isr_12();
    fn cairn_isr_13();
    fn cairn_isr_14();
    fn cairn_isr_15();
    fn cairn_isr_16();
    fn cairn_isr_17();
    fn cairn_isr_18();
    fn cairn_isr_19();
    fn cairn_isr_20();
    fn cairn_isr_21();
    fn cairn_isr_22();
    fn cairn_isr_23();
    fn cairn_isr_24();
    fn cairn_isr_25();
    fn cairn_isr_26();
    fn cairn_isr_27();
    fn cairn_isr_28();
    fn cairn_isr_29();
    fn cairn_isr_30();
    fn cairn_isr_31();
    fn cairn_isr_32();
    fn cairn_isr_48();
    fn cairn_isr_49();
    fn cairn_isr_50();
    fn cairn_isr_51();
    fn cairn_isr_52();
    fn cairn_isr_53();
    fn cairn_isr_54();
    fn cairn_isr_55();
    fn cairn_isr_56();
    fn cairn_isr_57();
    fn cairn_isr_58();
    fn cairn_isr_59();
    fn cairn_isr_60();
    fn cairn_isr_61();
    fn cairn_isr_62();
    fn cairn_isr_63();
    fn cairn_isr_64();
    fn cairn_isr_65();
    fn cairn_isr_66();
    fn cairn_isr_67();
    fn cairn_isr_68();
    fn cairn_isr_69();
    fn cairn_isr_70();
    fn cairn_isr_71();
    fn cairn_isr_240();
    fn cairn_isr_241();
    fn cairn_isr_254();
    fn cairn_isr_255();
}

const _: () = {
    assert!(super::apic::EXT_IRQ_VECTOR_BASE == 0x30);
    assert!(super::apic::EXT_IRQ_VECTOR_END == 0x48);
    assert!(super::smp::IPI_VECTOR == 0xF0);
    assert!(super::smp::TLB_SHOOTDOWN_VECTOR == 0xF1);
    assert!(super::apic::EXT_IRQ_VECTOR_END <= super::smp::IPI_VECTOR);
};

fn init_gdt_and_tss_for_cpu(cpu_idx: usize, initial_rsp0: u64) {
    let idx = cpu_idx.min(MAX_CPUS - 1);
    unsafe {
        let tss = addr_of_mut!((*TSSS.0.get())[idx]);
        let df_stack = addr_of_mut!((*DF_STACKS.0.get())[idx]);
        let df_top = (df_stack as u64) + (size_of::<DoubleFaultStack>() as u64);
        addr_of_mut!((*tss).rsp)
            .cast::<u64>()
            .write_unaligned(initial_rsp0);
        addr_of_mut!((*tss).ist)
            .cast::<u64>()
            .write_unaligned(df_top);
        addr_of_mut!((*tss).iomap_base).write_unaligned(size_of::<Tss64>() as u16);

        let base = tss as u64;
        let limit = (size_of::<Tss64>() - 1) as u64;
        let tss_low = (limit & 0xFFFF)
            | ((base & 0x00FF_FFFF) << 16)
            | (0x89u64 << 40) // P=1, DPL=0, S=0, Type=0b1001 (64-bit available TSS)
            | (((limit >> 16) & 0xF) << 48)
            | (((base >> 24) & 0xFF) << 56);
        let tss_high = base >> 32;

        let gdt_ptr = addr_of_mut!((*GDTS.0.get())[idx]);
        let gdt = &mut (*gdt_ptr).0;
        gdt[5] = tss_low;
        gdt[6] = tss_high;

        let gdtr = DescriptorTablePtr {
            limit: (size_of::<GdtTable>() - 1) as u16,
            base: gdt_ptr as u64,
        };

        asm!(
            "lgdt [{gdtr}]",
            "push 0x08",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov ax, 0x10",
            "mov ds, ax",
            "mov es, ax",
            "mov ss, ax",
            "xor eax, eax",
            "mov fs, ax",
            "mov gs, ax",
            "mov ax, 0x28",
            "ltr ax",
            gdtr = in(reg) &gdtr,
            tmp = lateout(reg) _,
            out("ax") _,
            options(preserves_flags)
        );
    }
}

fn init_idt() {
    let exc_handlers: [u64; 33] = [
        cairn_isr_0 as *const () as u64,
        cairn_isr_1 as *const () as u64,
        cairn_isr_2 as *const () as u64,
        cairn_isr_3 as *const () as u64,
        cairn_isr_4 as *const () as u64,
        cairn_isr_5 as *const () as u64,
        cairn_isr_6 as *const () as u64,
        cairn_isr_7 as *const () as u64,
        cairn_isr_8 as *const () as u64,
        cairn_isr_9 as *const () as u64,
        cairn_isr_10 as *const () as u64,
        cairn_isr_11 as *const () as u64,
        cairn_isr_12 as *const () as u64,
        cairn_isr_13 as *const () as u64,
        cairn_isr_14 as *const () as u64,
        cairn_isr_15 as *const () as u64,
        cairn_isr_16 as *const () as u64,
        cairn_isr_17 as *const () as u64,
        cairn_isr_18 as *const () as u64,
        cairn_isr_19 as *const () as u64,
        cairn_isr_20 as *const () as u64,
        cairn_isr_21 as *const () as u64,
        cairn_isr_22 as *const () as u64,
        cairn_isr_23 as *const () as u64,
        cairn_isr_24 as *const () as u64,
        cairn_isr_25 as *const () as u64,
        cairn_isr_26 as *const () as u64,
        cairn_isr_27 as *const () as u64,
        cairn_isr_28 as *const () as u64,
        cairn_isr_29 as *const () as u64,
        cairn_isr_30 as *const () as u64,
        cairn_isr_31 as *const () as u64,
        cairn_isr_32 as *const () as u64,
    ];

    let ext_irq_handlers: [u64; 24] = [
        cairn_isr_48 as *const () as u64,
        cairn_isr_49 as *const () as u64,
        cairn_isr_50 as *const () as u64,
        cairn_isr_51 as *const () as u64,
        cairn_isr_52 as *const () as u64,
        cairn_isr_53 as *const () as u64,
        cairn_isr_54 as *const () as u64,
        cairn_isr_55 as *const () as u64,
        cairn_isr_56 as *const () as u64,
        cairn_isr_57 as *const () as u64,
        cairn_isr_58 as *const () as u64,
        cairn_isr_59 as *const () as u64,
        cairn_isr_60 as *const () as u64,
        cairn_isr_61 as *const () as u64,
        cairn_isr_62 as *const () as u64,
        cairn_isr_63 as *const () as u64,
        cairn_isr_64 as *const () as u64,
        cairn_isr_65 as *const () as u64,
        cairn_isr_66 as *const () as u64,
        cairn_isr_67 as *const () as u64,
        cairn_isr_68 as *const () as u64,
        cairn_isr_69 as *const () as u64,
        cairn_isr_70 as *const () as u64,
        cairn_isr_71 as *const () as u64,
    ];

    let unexpected = cairn_isr_254 as *const () as u64;
    let spurious = cairn_isr_255 as *const () as u64;

    unsafe {
        let idt = &mut (*IDT.0.get()).0;
        for (vec, &handler) in exc_handlers.iter().enumerate() {
            // Use IST1 dedicated stack for #DF (vector 8).
            let ist = if vec == 8 { 1 } else { 0 };
            idt[vec] = IdtEntry::interrupt_gate(handler, ist);
        }
        for slot in &mut idt[33..255] {
            *slot = IdtEntry::interrupt_gate(unexpected, 0);
        }
        for (i, &handler) in ext_irq_handlers.iter().enumerate() {
            idt[(super::apic::EXT_IRQ_VECTOR_BASE as usize) + i] =
                IdtEntry::interrupt_gate(handler, 0);
        }
        idt[super::smp::IPI_VECTOR as usize] =
            IdtEntry::interrupt_gate(cairn_isr_240 as *const () as u64, 0);
        idt[super::smp::TLB_SHOOTDOWN_VECTOR as usize] =
            IdtEntry::interrupt_gate(cairn_isr_241 as *const () as u64, 0);
        idt[255] = IdtEntry::interrupt_gate(spurious, 0);

        let idtr = DescriptorTablePtr {
            limit: (size_of::<IdtTable>() - 1) as u16,
            base: IDT.0.get() as u64,
        };

        asm!(
            "lidt [{idtr}]",
            idtr = in(reg) &idtr,
            options(readonly, nostack, preserves_flags)
        );
    }
}

/// Installs the GDT, 64-bit TSS, and 256-entry IDT on the BSP (CPU 0).
pub fn init(initial_rsp0: u64) {
    init_gdt_and_tss_for_cpu(0, initial_rsp0);
    init_idt();
}

/// Installs this AP core's private `GDTS[cpu_idx]` + `TSSS[cpu_idx]` (`ltr`) and loads the
/// shared 256-entry IDT so the AP can run Ring-3 VCores with its own `rsp0` and `#DF` stack.
///
/// Must be called before writing `IA32_GS_BASE` on the AP because `mov gs, ax` clears `GS_BASE`.
pub fn init_ap(cpu_idx: usize) {
    init_gdt_and_tss_for_cpu(cpu_idx, 0);
    unsafe {
        let idtr = DescriptorTablePtr {
            limit: (size_of::<IdtTable>() - 1) as u16,
            base: IDT.0.get() as u64,
        };

        asm!(
            "lidt [{idtr}]",
            idtr = in(reg) &idtr,
            options(readonly, nostack, preserves_flags)
        );
    }
}
