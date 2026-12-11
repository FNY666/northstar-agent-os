OUTPUT_FORMAT(elf64-x86-64)
ENTRY(user_entry)

PHDRS
{
    text PT_LOAD FLAGS(5);   /* PF_R | PF_X: user text is read-only and executable */
    rodata PT_LOAD FLAGS(4); /* PF_R: read-only data is never executable */
    data PT_LOAD FLAGS(6);   /* PF_R | PF_W: user data is writable and non-executable */
}

SECTIONS
{
    . = 0x40000000;
    .text : ALIGN(16) {
        KEEP(*(.text.entry))
        *(.text .text.*)
    } :text

    . = ALIGN(0x1000);
    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
    } :rodata

    . = ALIGN(0x1000);
    .data : ALIGN(16) {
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
