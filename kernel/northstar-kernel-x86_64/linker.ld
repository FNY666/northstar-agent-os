OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)
__kernel_boot_stack_bottom = 0x003e0000;
__kernel_boot_stack_top = 0x003f0000;

SECTIONS
{
    . = 0xe000;
    __kernel_start = .;
    .text : ALIGN(16) {
        KEEP(*(.text.boot))
        *(.text .text.*)
        KEEP(*(.user_images))
        . = ALIGN(64); KEEP(*(.northstar.hot.tcp_wait))
        . = ALIGN(64); KEEP(*(.northstar.hot.tcp_step))
        . = ALIGN(64); KEEP(*(.northstar.hot.net_poll))
        . = ALIGN(64); KEEP(*(.northstar.ata.pio .northstar.ata.pio.*))
    }
    .rodata : ALIGN(16) { *(.rodata .rodata.*) }
    .data : ALIGN(16) { *(.data .data.*) }
    /* FAT16 root-shell builds keep all mutable statics out of the VGA/MMIO hole. */
    . = (DEFINED(__northstar_bios_user_elf_staged)
        && __northstar_bios_user_elf_staged == 0) ? MAX(., 0x00100000) : .;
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
    ASSERT(!(DEFINED(__northstar_bios_user_elf_staged)
        && __northstar_bios_user_elf_staged == 0) || __bss_start >= 0x00100000,
        "FAT16 kernel BSS must remain above the low-memory/VGA aperture")
    /DISCARD/ : {
        *(.comment)
        *(.note .note.*)
        *(.eh_frame .eh_frame.*)
    }
    ASSERT(((DEFINED(__northstar_bios_user_elf_staged) && __northstar_bios_user_elf_staged == 0)
        ? (__kernel_end <= __kernel_boot_stack_bottom)
        : (__kernel_end <= 0x80000)),
        "kernel image/BSS overlaps the boot stack or user ELF staging/load buffer")
    ASSERT(__kernel_boot_stack_bottom < __kernel_boot_stack_top
        && __kernel_boot_stack_top <= 0x00400000,
        "protected-mode boot stack must remain below the FAT16 ELF buffer")
}
