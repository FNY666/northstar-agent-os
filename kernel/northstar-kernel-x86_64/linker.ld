OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)

SECTIONS
{
    . = 0xe000;
    __kernel_start = .;
    .text : ALIGN(16) {
        KEEP(*(.text.boot))
        *(.text .text.*)
        KEEP(*(.user_images))
    }
    .rodata : ALIGN(16) { *(.rodata .rodata.*) }
    .data : ALIGN(16) { *(.data .data.*) }
    __bss_start = .;
    .bss_early (NOLOAD) : ALIGN(16) {
        KEEP(*(.bss.early_scratch))
    }
    .bss (NOLOAD) : ALIGN(16) {
        KEEP(*(.bss.boot_tables))
        *(COMMON)
        *(.bss .bss.*)
    }
    __bss_end = .;
    __kernel_end = .;
    /DISCARD/ : {
        *(.comment)
        *(.note .note.*)
        *(.eh_frame .eh_frame.*)
    }
    ASSERT(((DEFINED(__northstar_bios_user_elf_staged) && __northstar_bios_user_elf_staged == 0)
        ? (__kernel_end <= 0x100000)
        : (__kernel_end <= 0x80000)),
        "kernel image/BSS overlaps the user ELF staging/load buffer")
}
