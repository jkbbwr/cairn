OUTPUT_FORMAT(elf64-littleaarch64)
ENTRY(_start)

KERNEL_VIRT_BASE = 0xffffffff80000000;
KERNEL_PHYS_BASE = 0x40200000;

PHDRS
{
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    . = KERNEL_VIRT_BASE;
    _kernel_start = .;

    .text.boot : AT(KERNEL_PHYS_BASE) {
        KEEP(*(.text.boot.head))
        KEEP(*(.text.boot))
    } :text

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .text : AT(ADDR(.text) - KERNEL_VIRT_BASE + KERNEL_PHYS_BASE) {
        *(.text .text.*)
    } :text

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .rodata : AT(ADDR(.rodata) - KERNEL_VIRT_BASE + KERNEL_PHYS_BASE) {
        *(.rodata .rodata.*)
    } :rodata

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .data : AT(ADDR(.data) - KERNEL_VIRT_BASE + KERNEL_PHYS_BASE) {
        *(.data.rel.ro .data.rel.ro.*)
        *(.data .data.*)
    } :data

    .got : AT(ADDR(.got) - KERNEL_VIRT_BASE + KERNEL_PHYS_BASE) {
        *(.got .got.*)
    } :data

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .bss (NOLOAD) : AT(ADDR(.bss) - KERNEL_VIRT_BASE + KERNEL_PHYS_BASE) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(8);
        __bss_end = .;
    } :data

    . = ALIGN(CONSTANT(MAXPAGESIZE));
    _kernel_end = .;
    _kernel_image_size = _kernel_end - _kernel_start;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
        *(.comment*)
        *(.limine_requests*)
    }
}
