OUTPUT_FORMAT(elf64-littleriscv)
ENTRY(_start)

PHDRS
{
    limine_requests PT_LOAD    FLAGS(6); /* PF_R | PF_W */
    text            PT_LOAD    FLAGS(5); /* PF_R | PF_X */
    rodata          PT_LOAD    FLAGS(4); /* PF_R */
    data            PT_LOAD    FLAGS(6); /* PF_R | PF_W */
    dynamic         PT_DYNAMIC FLAGS(6); /* PF_R | PF_W */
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
        *(EXCLUDE_FILE(*core-*.rcgu.o *alloc-*.rcgu.o) .rodata .rodata.* .srodata .srodata.*)
    } :rodata

    .rela.dyn : {
        *(.rela .rela.*)
    } :rodata

    . = ALIGN(CONSTANT(MAXPAGESIZE));

    .data : {
        *core-*.rcgu.o(.rodata .rodata.* .srodata .srodata.* .Lanon.* .Lswitch.*)
        *alloc-*.rcgu.o(.rodata .rodata.* .srodata .srodata.* .Lanon.* .Lswitch.*)
        *(.data.rel.ro .data.rel.ro.*)
        *(.data .data.* .sdata .sdata.*)
    } :data

    .got : {
        *(.got .got.*)
    } :data

    .dynamic : {
        *(.dynamic)
    } :data :dynamic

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
