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

.Lreceive_message:
    movq $6, %rax
    int $0x80
    cmpq $-12, %rax
    je .Lreceive_message
    movabsq $0x0123456789abcdef, %rbx
    cmpq %rbx, %rax
    jne user_b_unexpected_return
    cmpq $2, %rdx
    jne user_b_unexpected_return
    cmpq $1, %rcx
    jne user_b_unexpected_return

    /* Task A still owns fd 0. Task B must see its independent table as empty. */
    movq $11, %rax
    xorq %rdi, %rdi
    movabsq $0x401fe000, %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-9, %rax
    jne user_b_unexpected_return
    /* This task can independently open fd 0; leave it live until SYS_EXIT. */
    movq $10, %rax
    leaq user_b_probe_path(%rip), %rdi
    int $0x80
    cmpq $0, %rax
    jne user_b_unexpected_return
    movq $1, %rax
    movq $52, %rdi
    int $0x80

    movq $1, %rax
    movq $11, %rdi
    int $0x80
    movq $2, %rax
    int $0x80

    /* B owns this user page; A's address space deliberately has no such PTE. */
    movabsq $0x401fe000, %rbx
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
    .asciz "PROBE.TXT"
user_b_image_end:
