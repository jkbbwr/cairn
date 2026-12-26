OUTPUT_FORMAT(elf64-littleriscv)
ENTRY(_start)

PHDRS
{
    limine_requests PT_LOAD FLAGS(6); /* PF_R | PF_W */
    text            PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata          PT_LOAD FLAGS(4); /* PF_R */
    data            PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    . = 0xffffffff80000000;

    .limine_requests : {
        KEEP(*(.limine_requests_start))
        KEEP(*(.limine_requests))
        KEEP(*(.limine_requests_end))
    } :limine_requests

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .text : {
        KEEP(*(.text._start))
        *(.text .text.*)
    } :text

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .rodata : {
        *(.rodata .rodata.* .srodata .srodata.*)
    } :rodata

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .data : {
        *(.data .data.* .sdata .sdata.*)
    } :data

    .bss : {
        *(.bss .bss.* .sbss .sbss.*)
        *(COMMON)
    } :data

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
        *(.comment*)
    }
}
