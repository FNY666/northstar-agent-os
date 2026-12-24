.section .user_images,"ax",@progbits
.align 16
.globl user_b_image_start
.globl user_b_image_end
.type user_b_image_start,@function
user_b_image_start:
    /* report marker 2: task B is a separately scheduled CPL3 image */
    movq $1, %rax
    movq $2, %rdi
    int $0x80
    movq $54, %rax
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $1, %rax
    movq $74, %rdi
    int $0x80

.Lreceive_message:
    movq $6, %rax
    int $0x80
    cmpq $-12, %rax
    je .Lreceive_message
    testq %rax, %rax
    jle user_b_unexpected_return
    movq %rax, %r12
    cmpq $2, %rdx
    jne user_b_unexpected_return
    cmpq $1, %rcx
    jne user_b_unexpected_return

    /* A's opaque handle is not usable from task B; root-only ABI denies first. */
    movq $55, %rax
    movq %r12, %rdi
    xorq %rsi, %rsi
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $57, %rax
    movq %r12, %rdi
    xorq %rsi, %rsi
    movabsq $0x50002000, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $58, %rax
    movq %r12, %rdi
    xorq %rsi, %rsi
    movabsq $0x50002000, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $11, %rax
    movq %r12, %rdi
    movabsq $0x401fd000, %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $12, %rax
    movq %r12, %rdi
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $10, %rax
    leaq user_b_probe_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $44, %rax
    xorq %rdi, %rdi
    xorq %rsi, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $79, %rax
    movabsq $0x50002000, %rdi
    movabsq $0x50002000, %rsi
    movq $1, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $56, %rax
    movabsq $0x50002000, %rdi
    movabsq $0x50002000, %rsi
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $75, %rax
    leaq user_b_probe_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $76, %rax
    movabsq $0x401fd000, %rdi
    movq $64, %rsi
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $19, %rax
    leaq user_b_probe_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $45, %rax
    leaq user_b_mkdir_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $46, %rax
    leaq user_b_delete_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $47, %rax
    leaq user_b_rmdir_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $48, %rax
    leaq user_b_delete_path(%rip), %rdi
    leaq user_b_rename_path(%rip), %rsi
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $49, %rax
    leaq user_b_probe_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $50, %rax
    leaq user_b_probe_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $51, %rax
    leaq user_b_probe_path(%rip), %rdi
    movq $1, %rsi
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $52, %rax
    leaq user_b_mkdir_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $53, %rax
    leaq user_b_mkdir_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $74, %rax
    leaq user_b_probe_path(%rip), %rdi
    leaq user_b_mkdir_path(%rip), %rsi
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $18, %rax
    movq %r12, %rdi
    movabsq $0x401fd000, %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-13, %rax
    jne user_b_unexpected_return
    movq $4, %rax
    movq $2, %rdi
    movq $77, %rsi
    int $0x80
    cmpq $-2, %rax
    jne user_b_unexpected_return
    movq $1, %rax
    movq $52, %rdi
    int $0x80
    movq $1, %rax
    movq $55, %rdi
    int $0x80

    movq $1, %rax
    movq $11, %rdi
    int $0x80
    movq $2, %rax
    int $0x80

    /* B owns this user page; A's address space deliberately has no such PTE. */
    movabsq $0x401fd000, %rbx
    movb $0x42, (%rbx)
    movq $1, %rax
    movq $4, %rdi
    int $0x80

    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80

user_b_unexpected_return:
    jmp user_b_unexpected_return
user_b_probe_path:
    .asciz "WEB/ASSETS/UNTRUST.TXT"
user_b_mkdir_path:
    .asciz "WEB/ASSETS/UNTRUSTED"
user_b_delete_path:
    .asciz "DELETE.TXT"
user_b_rmdir_path:
    .asciz "RECOVER"
user_b_rename_path:
    .asciz "RENAMED.TXT"
user_b_image_end:
