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

    /* Stage 2 occupies floppy LBAs 1..4 and is loaded below the kernel. */
    movb $2, disk_sector
    movb $0, disk_head
    movb $0, disk_cylinder
    movw $0x0800, destination_segment
    movb $4, sectors_left
    sti

read_stage2_sector:
    /* The BIOS may clobber DS, so re-establish it before every memory access. */
    xorw %ax, %ax
    movw %ax, %ds
    movw destination_segment, %ax
    movw %ax, %es
    xorw %bx, %bx
    movb $1, %al
    movb $0x02, %ah
    movb disk_sector, %cl
    movb disk_cylinder, %ch
    movb disk_head, %dh
    movb boot_drive, %dl
    int $0x13
    jc boot_error

    xorw %ax, %ax
    movw %ax, %ds
    movw destination_segment, %ax
    addw $0x20, %ax
    movw %ax, destination_segment
    decb sectors_left
    jz enter_stage2

    incb disk_sector
    cmpb $18, disk_sector
    jbe read_stage2_sector
    movb $1, disk_sector
    xorb $1, disk_head
    cmpb $0, disk_head
    jne read_stage2_sector
    incb disk_cylinder
    jmp read_stage2_sector

enter_stage2:
    xorw %ax, %ax
    movw %ax, %ds
    movb boot_drive, %dl
    cli
    ljmp $0x0800, $0x0000

boot_error:
    cli
    xorw %ax, %ax
    movw %ax, %ds
    movw $stage1_error, %si
print_error:
    lodsb
    testb %al, %al
    jz halt
    outb %al, $0xe9
    jmp print_error
halt:
    hlt
    jmp halt

.align 2
boot_drive:
    .byte 0
disk_sector:
    .byte 0
disk_head:
    .byte 0
disk_cylinder:
    .byte 0
destination_segment:
    .word 0
sectors_left:
    .byte 0
stage1_error:
    .asciz "NORTHSTAR_BOOT_FAIL stage1_bios_read\r\n"

.org 510
.word 0xaa55
