OUTPUT_FORMAT(elf64-littleriscv)
ENTRY(_start)

PHDRS
{
    text    PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata  PT_LOAD FLAGS(4); /* PF_R */
    data    PT_LOAD FLAGS(6); /* PF_R | PF_W */
    dynamic PT_DYNAMIC FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    . = 0x0000000000001000;

    .text : ALIGN(0x1000) {
        KEEP(*(.text._start))
        *(.text .text.*)
    } :text

    . = ALIGN(0x1000);

    .rodata : ALIGN(0x1000) {
        KEEP(*(.rodata.cairn.abi))
        *(EXCLUDE_FILE(*libcore-*.rlib *liballoc-*.rlib *libcompiler_builtins-*.rlib *libcairn_c_rt.a:core-*.rcgu.o *libcairn_c_rt.a:alloc-*.rcgu.o *libcairn_c_rt.a:compiler_builtins-*.rcgu.o) .rodata .rodata.* .srodata .srodata.*)
    } :rodata

    .rela.dyn : {
        *(.rela .rela.*)
    } :rodata

    . = ALIGN(0x1000);

    .data : ALIGN(0x1000) {
        *libcore-*.rlib(.rodata .rodata.* .srodata .srodata.* .Lanon.* .Lswitch.*)
        *liballoc-*.rlib(.rodata .rodata.* .srodata .srodata.* .Lanon.* .Lswitch.*)
        *libcompiler_builtins-*.rlib(.rodata .rodata.* .srodata .srodata.* .Lanon.* .Lswitch.*)
        *libcairn_c_rt.a:core-*.rcgu.o(.rodata .rodata.* .srodata .srodata.* .Lanon.* .Lswitch.*)
        *libcairn_c_rt.a:alloc-*.rcgu.o(.rodata .rodata.* .srodata .srodata.* .Lanon.* .Lswitch.*)
        *libcairn_c_rt.a:compiler_builtins-*.rcgu.o(.rodata .rodata.* .srodata .srodata.* .Lanon.* .Lswitch.*)
        *(.data.rel.ro .data.rel.ro.*)
        *(.data .data.* .sdata .sdata.*)
    } :data

    .got : {
        *(.got .got.*)
    } :data

    .dynamic : {
        *(.dynamic)
    } :data :dynamic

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
