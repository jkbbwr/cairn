OUTPUT_FORMAT(elf64-littleriscv)
ENTRY(_start)

BOOT_PHYS_BASE   = 0x80200000;
KERNEL_PHYS_BASE = 0x80400000;
KERNEL_VIRT_BASE = 0xffffffff80000000;

PHDRS
{
    boot   PT_LOAD FLAGS(7); /* PF_R | PF_W | PF_X (physical entry for OpenSBI) */
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    . = BOOT_PHYS_BASE;
    __boot_phys_start = .;

    .text.boot : AT(BOOT_PHYS_BASE) {
        KEEP(*(.text.boot.head))
        KEEP(*(.text.boot))
    } :boot

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .bss.boot (NOLOAD) : AT(ADDR(.bss.boot)) {
        __boot_bss_start = .;
        KEEP(*(.bss.boot))
        . = ALIGN(8);
        __boot_bss_end = .;
    } :boot

    . = ALIGN(CONSTANT(MAXPAGESIZE));
    __boot_phys_end = .;

    . = KERNEL_VIRT_BASE;
    _kernel_virt_start = .;
    _kernel_phys_start = KERNEL_PHYS_BASE;

    .text : AT(ADDR(.text) - KERNEL_VIRT_BASE + KERNEL_PHYS_BASE) {
        *(.text .text.*)
    } :text

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .rodata : AT(ADDR(.rodata) - KERNEL_VIRT_BASE + KERNEL_PHYS_BASE) {
        *(.rodata .rodata.* .srodata .srodata.*)
    } :rodata

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .data : AT(ADDR(.data) - KERNEL_VIRT_BASE + KERNEL_PHYS_BASE) {
        *(.data.rel.ro .data.rel.ro.*)
        *(.data .data.* .sdata .sdata.*)
    } :data

    .got : AT(ADDR(.got) - KERNEL_VIRT_BASE + KERNEL_PHYS_BASE) {
        *(.got .got.*)
    } :data

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .bss (NOLOAD) : AT(ADDR(.bss) - KERNEL_VIRT_BASE + KERNEL_PHYS_BASE) {
        __bss_start = .;
        *(.bss .bss.* .sbss .sbss.*)
        *(COMMON)
        . = ALIGN(8);
        __bss_end = .;
    } :data

    . = ALIGN(CONSTANT(MAXPAGESIZE));
    _kernel_virt_end = .;
    _kernel_phys_end = KERNEL_PHYS_BASE + (_kernel_virt_end - KERNEL_VIRT_BASE);

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
        *(.comment*)
        *(.limine_requests*)
    }
}
