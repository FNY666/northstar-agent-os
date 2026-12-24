.section .user_images,"ax",@progbits
.align 16
.globl user_b_image_start
.globl user_b_image_end
.type user_b_image_start,@function
user_b_image_start:
    /* A valid path with an inaccessible output must still fail authorization first. */
    movq $59, %rax
    leaq worker_file_path(%rip), %rdi
    movabsq $0x50002000, %rsi
    int $0x80
    cmpq $-13, %rax
    jne worker_stat_failed

    movq $60, %rax
    leaq worker_file_path(%rip), %rdi
    xorq %rsi, %rsi
    movabsq $0x50002000, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-13, %rax
    jne worker_pread_failed

    movq $61, %rax
    leaq worker_root_path(%rip), %rdi
    movabsq $0x50002000, %rsi
    movq $1, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-13, %rax
    jne worker_readdir_failed

    movq $62, %rax
    leaq worker_create_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne worker_create_failed

    movq $63, %rax
    leaq worker_file_path(%rip), %rdi
    xorq %rsi, %rsi
    movabsq $0x50002000, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-13, %rax
    jne worker_write_failed

    movq $64, %rax
    leaq worker_file_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne worker_unlink_failed

    movq $65, %rax
    leaq worker_directory_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne worker_mkdir_failed

    movq $66, %rax
    leaq worker_directory_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne worker_rmdir_failed

    movq $67, %rax
    leaq worker_directory_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne worker_remove_tree_failed

    movq $68, %rax
    leaq worker_file_path(%rip), %rdi
    leaq worker_rename_path(%rip), %rsi
    int $0x80
    cmpq $-13, %rax
    jne worker_rename_failed

    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
    jmp .

worker_stat_failed:
    movq $3, %rax
    movq $11, %rdi
    int $0x80
    jmp .
worker_pread_failed:
    movq $3, %rax
    movq $12, %rdi
    int $0x80
    jmp .
worker_readdir_failed:
    movq $3, %rax
    movq $13, %rdi
    int $0x80
    jmp .
worker_create_failed:
    movq $3, %rax
    movq $14, %rdi
    int $0x80
    jmp .
worker_write_failed:
    movq $3, %rax
    movq $15, %rdi
    int $0x80
    jmp .
worker_unlink_failed:
    movq $3, %rax
    movq $16, %rdi
    int $0x80
    jmp .
worker_mkdir_failed:
    movq $3, %rax
    movq $17, %rdi
    int $0x80
    jmp .
worker_rmdir_failed:
    movq $3, %rax
    movq $18, %rdi
    int $0x80
    jmp .
worker_remove_tree_failed:
    movq $3, %rax
    movq $19, %rdi
    int $0x80
    jmp .
worker_rename_failed:
    movq $3, %rax
    movq $20, %rdi
    int $0x80
    jmp .

worker_root_path:
    .byte 0
worker_file_path:
    .byte 0xe6,0x96,0x87,0xe6,0xa1,0xa3,0xf0,0x9f,0x98,0x80,0x2e,0x54,0x58,0x54,0
worker_create_path:
    .ascii "UNTRUST.TXT"
    .byte 0
worker_directory_path:
    .ascii "UNTRUSTED/DIRECTORY"
    .byte 0
worker_rename_path:
    .ascii "RENAMED.TXT"
    .byte 0
user_b_image_end:
