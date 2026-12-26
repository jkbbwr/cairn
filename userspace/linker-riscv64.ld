OUTPUT_FORMAT(elf64-littleriscv)
ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    . = 0x0000000000400000;

    .text : ALIGN(0x1000) {
        KEEP(*(.text._start))
        *(.text .text.*)
    } :text

    . = ALIGN(0x1000);

    .rodata : ALIGN(0x1000) {
        KEEP(*(.rodata.cairn.abi))
        *(.rodata .rodata.* .srodata .srodata.*)
    } :rodata

    . = ALIGN(0x1000);

    .data : ALIGN(0x1000) {
        *(.data .data.* .sdata .sdata.*)
    } :data

    .bss : ALIGN(0x1000) {
        __bss_start = .;
        *(.bss .bss.* .sbss .sbss.*)
        *(COMMON)
        __bss_end = .;
    } :data

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
        *(.comment*)
    }
}
