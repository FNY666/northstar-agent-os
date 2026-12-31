.code16
.section .text
.global stage2_entry
.type stage2_entry,@function
stage2_entry:
    cli
    cld
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw $0x7c00, %sp
    movb %dl, stage2_boot_drive

    /* Validate build-time metadata before issuing any disk reads. */
    movw stage2_kernel_sectors, %ax
    testw %ax, %ax
    jz invalid_size
    movl stage2_kernel_bytes, %eax
    testl %eax, %eax
    jz invalid_size
    movzwl stage2_kernel_sectors, %ecx
    shll $9, %ecx
    cmpl %ecx, %eax
    ja invalid_size

    movw stage2_user_sectors, %ax
    testw %ax, %ax
    jz no_staged_user
    cmpw $120, %ax
    ja invalid_size
    movl stage2_user_bytes, %edx
    testl %edx, %edx
    jz invalid_size
    movzwl %ax, %ecx
    shll $9, %ecx
    cmpl %ecx, %edx
    ja invalid_size
    jmp sizes_valid
no_staged_user:
    cmpl $0, stage2_user_bytes
    jne invalid_size
sizes_valid:
    movw stage2_kernel_sectors, %ax
    addw stage2_user_sectors, %ax
    jc invalid_size
    cmpw $896, %ax                 /* 0x0e000..0x7e000 load window */
    ja invalid_size
    movw %ax, stage2_payload_sectors
    movw %ax, stage2_original_payload_sectors
    movw $5, stage2_current_lba    /* four stage-2 sectors follow LBA 0 */
    movw $0x0e00, stage2_dest_segment
    movb $3, stage2_retries
    sti

read_payload_sector:
    xorw %ax, %ax
    movw %ax, %ds
    movw stage2_current_lba, %ax
    xorw %dx, %dx
    movw $36, %bx
    divw %bx                       /* AX=cylinder, DX=track within cylinder */
    movb %al, %ch
    movw %dx, %ax
    xorw %dx, %dx
    movw $18, %bx
    divw %bx                       /* AX=head, DX=zero-based sector */
    movb %al, %dh
    movb %dl, %cl
    incb %cl                       /* BIOS sectors are one-based */
    movw stage2_dest_segment, %ax
    movw %ax, %es
    xorw %bx, %bx                  /* one sector, never crosses DMA/track bounds */
    movb $1, %al
    movb $0x02, %ah
    movb stage2_boot_drive, %dl
    int $0x13
    jnc sector_read_ok

    /* Bounded recovery: reset the BIOS device and retry this same sector. */
    xorw %ax, %ax
    movw %ax, %ds
    movb stage2_boot_drive, %dl
    int $0x13                      /* AH=00 reset */
    xorw %ax, %ax
    movw %ax, %ds
    decb stage2_retries
    jnz read_payload_sector
    jmp bios_read_error

sector_read_ok:
    xorw %ax, %ax
    movw %ax, %ds                  /* BIOS may clobber DS even on success */
    incw stage2_current_lba
    addw $0x20, stage2_dest_segment
    movb $3, stage2_retries
    decw stage2_payload_sectors
    jnz read_payload_sector

    /* CRC-32 over the complete sector-padded payload catches corruption and
       zero-filled sectors returned by BIOS for a truncated raw floppy image.
       Walk it through real-mode 64 KiB segment windows instead of using a
       32-bit offset past the DS segment limit. */
    movl $0xffffffff, %eax
    movzwl stage2_original_payload_sectors, %edi
    shll $9, %edi
    movl stage2_payload_crc32, %ebp
    movw $0x0e00, %dx
    movw %dx, %ds
    xorw %si, %si
crc_byte:
    movb (%si), %dl
    xorb %dl, %al
    movb $8, %bl
crc_bit:
    shrl $1, %eax
    jnc crc_no_xor
    xorl $0xedb88320, %eax
crc_no_xor:
    decb %bl
    jnz crc_bit
    incw %si
    decl %edi
    jz crc_done
    testw %si, %si
    jnz crc_byte
    movw %ds, %dx
    addw $0x1000, %dx
    movw %dx, %ds
    jmp crc_byte
crc_done:
    notl %eax
    xorw %dx, %dx
    movw %dx, %ds
    cmpl %ebp, %eax
    jne payload_crc_error

    /* Preserve the existing low-memory handoff ABI consumed by boot.S. */
    movl stage2_user_bytes, %eax
    movl %eax, 0x0600
    movzwl stage2_kernel_sectors, %eax
    shll $9, %eax
    addl $0x0000e000, %eax
    movl %eax, 0x0604
    movb stage2_boot_drive, %al
    movb %al, 0x0608
    cli
    ljmp $0x0e00, $0x0000

invalid_size:
    movw $error_invalid_size, %si
    jmp print_error
bios_read_error:
    movw $error_bios_read, %si
    jmp print_error
payload_crc_error:
    movw $error_payload_crc, %si
print_error:
    cli
    xorw %ax, %ax
    movw %ax, %ds
print_error_byte:
    lodsb
    testb %al, %al
    jz halt
    outb %al, $0xe9
    jmp print_error_byte
halt:
    hlt
    jmp halt

.align 2
stage2_boot_drive:
    .byte 0
stage2_retries:
    .byte 0
stage2_current_lba:
    .word 0
stage2_dest_segment:
    .word 0
stage2_payload_sectors:
    .word 0
stage2_original_payload_sectors:
    .word 0
stage2_kernel_sectors:
    .word 0x4b53
stage2_user_sectors:
    .word 0x5553
stage2_kernel_bytes:
    .long 0xdeadbeef
stage2_user_bytes:
    .long 0xcafebabe
stage2_payload_crc32:
    .long 0x13579bdf
error_bios_read:
    .asciz "NORTHSTAR_BOOT_FAIL stage2_bios_read\r\n"
error_payload_crc:
    .asciz "NORTHSTAR_BOOT_FAIL payload_crc\r\n"
error_invalid_size:
    .asciz "NORTHSTAR_BOOT_FAIL invalid_size\r\n"
