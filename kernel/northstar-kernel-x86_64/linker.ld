OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)
__kernel_boot_stack_bottom = 0x003e0000;
__kernel_boot_stack_top = 0x003f0000;

SECTIONS
{
    . = 0xe000;
    __kernel_start = .;
    .text : ALIGN(4096) {
        __kernel_text_start = .;
        KEEP(*(.text.boot))
        *(.text .text.*)
        KEEP(*(.user_images))
        . = ALIGN(64); KEEP(*(.northstar.hot.tcp_wait))
        . = ALIGN(64); KEEP(*(.northstar.hot.tcp_step))
        . = ALIGN(64); KEEP(*(.northstar.hot.net_poll))
        . = ALIGN(64); KEEP(*(.northstar.ata.pio .northstar.ata.pio.*))
        . = ALIGN(4096);
        __kernel_text_end = .;
    }
    .rodata : ALIGN(4096) {
        __kernel_rodata_start = .;
        __northstar_kernel_extable_start = .;
        KEEP(*(SORT_BY_NAME(.rodata.northstar_exception_table*)))
        __northstar_kernel_extable_end = .;
        *(.rodata .rodata.*)
        . = ALIGN(4096);
        __kernel_rodata_end = .;
    }
    .data : ALIGN(4096) {
        __kernel_data_start = .;
        *(.data .data.*)
        . = ALIGN(4096);
        __kernel_data_end = .;
    }
    /* FAT16 root-shell builds keep all mutable statics out of the VGA/MMIO hole. */
    . = (DEFINED(__northstar_bios_user_elf_staged)
        && __northstar_bios_user_elf_staged == 0) ? MAX(., 0x00100000) : .;
    __bss_start = .;
    .bss_early (NOLOAD) : ALIGN(4096) {
        __kernel_bss_start = .;
        KEEP(*(.bss.early_scratch))
        . = ALIGN(4096);
    }
    .bss (NOLOAD) : ALIGN(4096) {
        KEEP(*(.bss.boot_tables))
        *(COMMON)
        *(.bss .bss.*)
        . = ALIGN(4096);
    }
    __kernel_bss_end = .;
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
    ASSERT((__kernel_text_start & 0xfff) == 0 && (__kernel_text_end & 0xfff) == 0
        && (__kernel_rodata_start & 0xfff) == 0 && (__kernel_rodata_end & 0xfff) == 0
        && (__kernel_data_start & 0xfff) == 0 && (__kernel_data_end & 0xfff) == 0
        && (__kernel_bss_start & 0xfff) == 0 && (__kernel_bss_end & 0xfff) == 0,
        "kernel permission section boundaries must be page-aligned")
    ASSERT(__kernel_text_start <= __kernel_text_end
        && __kernel_text_end <= __kernel_rodata_start
        && __kernel_rodata_start <= __kernel_rodata_end
        && __kernel_rodata_end <= __kernel_data_start
        && __kernel_data_start <= __kernel_data_end
        && __kernel_data_end <= __kernel_bss_start
        && __kernel_bss_start <= __kernel_bss_end,
        "kernel permission sections must be ordered and non-overlapping")
    ASSERT(__kernel_bss_end <= __kernel_boot_stack_bottom,
        "kernel BSS must not overlap the dedicated boot stack")
    ASSERT(((__northstar_kernel_extable_end - __northstar_kernel_extable_start) % 16) == 0,
        "Northstar exception table must contain complete 16-byte entries")
    ASSERT(__kernel_boot_stack_bottom <= 0x00400000
        && __kernel_boot_stack_top <= 0x00400000,
        "kernel boot stack must fit in the first two identity-map windows")
}
