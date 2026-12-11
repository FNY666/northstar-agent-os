OUTPUT_FORMAT(elf64-x86-64)
ENTRY(user_entry)

PHDRS
{
    text PT_LOAD FLAGS(5); /* PF_R | PF_X: user text is never writable */
    data PT_LOAD FLAGS(6); /* PF_R | PF_W: user data is not executable */
}

SECTIONS
{
    . = 0x40000000;
    .text : ALIGN(16) {
        KEEP(*(.text.entry))
        *(.text .text.*)
        *(.rodata .rodata.*)
    } :text

    . = ALIGN(0x1000);
    .data : ALIGN(0x1000) {
        *(.data .data.*)
    } :data
    .bss : ALIGN(16) {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    /DISCARD/ : {
        *(.comment)
        *(.note .note.*)
        *(.eh_frame .eh_frame.*)
        *(.interp)
        *(.dynamic)
        *(.dynsym .dynstr)
        *(.rela .rela.*)
        *(.rel .rel.*)
    }
}
