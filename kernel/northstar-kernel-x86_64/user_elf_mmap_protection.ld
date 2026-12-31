OUTPUT_FORMAT(elf64-x86-64)
ENTRY(user_entry)
PHDRS
{
    text PT_LOAD FLAGS(5); /* PF_R | PF_X */
}
SECTIONS
{
    . = 0x40000000;
    .text : ALIGN(16) {
        KEEP(*(.text.entry))
        *(.text .text.*)
        *(.rodata .rodata.*)
    } :text
    /DISCARD/ : {
        *(.comment)
        *(.note .note.*)
        *(.eh_frame .eh_frame.*)
        *(.interp)
        *(.dynamic)
        *(.dynsym .dynstr)
        *(.rela .rela.*)
        *(.rel .rel.*)
        *(.data .data.*)
        *(.bss .bss.*)
        *(COMMON)
    }
}
