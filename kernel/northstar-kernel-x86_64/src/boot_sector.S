.code16
.section .text
.global boot_sector_entry
.type boot_sector_entry,@function
boot_sector_entry:
    cli
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw $0x7c00, %sp
    movb %dl, boot_drive

    movw $0x00e9, %dx
    movb $'A', %al
    outb %al, %dx

    movb $2, disk_sector
    movb $0, disk_head
    movb $0, disk_cylinder
    movw $0x1000, destination_offset
    sti

read_next_sector:
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw destination_offset, %bx
    movb $1, %al
    movb $0x02, %ah
    movb disk_sector, %cl
    movb disk_cylinder, %ch
    movb disk_head, %dh
    movb boot_drive, %dl
    int $0x13
    jc boot_error

    addw $512, destination_offset
    decw remaining_sectors
    jz boot_loaded

    incb disk_sector
    cmpb $18, disk_sector
    jbe read_next_sector
    movb $1, disk_sector
    xorb $1, disk_head
    cmpb $0, disk_head
    jne read_next_sector
    incb disk_cylinder
    jmp read_next_sector

boot_loaded:
    /* Tiny boot-info handoff below the IVT/BDA: exact ELF byte count and the
       byte offset of its sector-padded position following the kernel payload. */
    movl user_elf_bytes, %eax
    movl %eax, 0x0600
    movw kernel_sector_count, %ax
    shlw $9, %ax
    addw $0x1000, %ax
    movw %ax, 0x0604

    movw $0x00e9, %dx
    movb $'B', %al
    outb %al, %dx
    cli
    ljmp $0x0000, $0x1000

boot_error:
    movw $0x00e9, %dx
    movb $'E', %al
    outb %al, %dx
    cli
1:
    hlt
    jmp 1b

.align 2
boot_drive:
    .byte 0
disk_sector:
    .byte 0
disk_head:
    .byte 0
disk_cylinder:
    .byte 0
destination_offset:
    .word 0
remaining_sectors:
    .word 0xb007
kernel_sector_count:
    .word 0x4b53
user_elf_bytes:
    .long 0xdeadbeef

.org 510
.word 0xaa55
