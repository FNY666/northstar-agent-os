.section .user_images,"ax",@progbits
.align 16
.globl user_b_image_start
.globl user_b_image_end
.type user_b_image_start,@function
user_b_image_start:
    movq $1, %rax
    movq $2, %rdi
    int $0x80

.Lreceive:
    movq $6, %rax
    int $0x80
    cmpq $-12, %rax
    je .Lreceive
    movabsq $0x0123456789abcdef, %rbx
    cmpq %rbx, %rax
    jne .Lunexpected
    cmpq $2, %rdx
    jne .Lunexpected
    cmpq $2, %rcx
    jne .Lunexpected

    /* First yield lets child 4 execute #UD. */
    movq $2, %rax
    int $0x80
    movq $1, %rax
    movq $36, %rdi
    int $0x80

    /* Second yield lets child 5 execute #PF. */
    movq $2, %rax
    int $0x80
    movq $1, %rax
    movq $37, %rdi
    int $0x80

    /* Third yield lets child 6 execute #GP. */
    movq $2, %rax
    int $0x80
    movq $1, %rax
    movq $38, %rdi
    int $0x80
.Lwait_after_guard:
    movq $1, %rax
    movq $41, %rdi
    int $0x80
    cmpq $1, %rax
    je .Lguard_reaped
    testq %rax, %rax
    jne .Lunexpected
    movq $2, %rax
    int $0x80
    jmp .Lwait_after_guard
.Lguard_reaped:
    movq $2, %rax
    int $0x80
.Lwait_after_de:
    movq $1, %rax
    movq $42, %rdi
    int $0x80
    cmpq $1, %rax
    je .Lde_reaped
    testq %rax, %rax
    jne .Lunexpected
    movq $2, %rax
    int $0x80
    jmp .Lwait_after_de
.Lde_reaped:
    movq $2, %rax
    int $0x80
.Lwait_after_bp:
    movq $1, %rax
    movq $43, %rdi
    int $0x80
    cmpq $1, %rax
    je .Lbp_reaped
    testq %rax, %rax
    jne .Lunexpected
    movq $2, %rax
    int $0x80
    jmp .Lwait_after_bp
.Lbp_reaped:
    movq $2, %rax
    int $0x80
.Lwait_after_ac:
    movq $1, %rax
    movq $44, %rdi
    int $0x80
    cmpq $1, %rax
    je .Lac_reaped
    testq %rax, %rax
    jne .Lunexpected
    movq $2, %rax
    int $0x80
    jmp .Lwait_after_ac
.Lac_reaped:
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
.Lhalt:
    jmp .Lhalt

.Lunexpected:
    movq $1, %rax
    movq $39, %rdi
    int $0x80
    movq $3, %rax
    movq $99, %rdi
    int $0x80
    jmp .Lunexpected
user_b_image_end:
