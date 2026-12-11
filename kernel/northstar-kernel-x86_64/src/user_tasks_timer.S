.section .user_images,"ax",@progbits
.align 16
.globl user_b_image_start
.globl user_b_image_end
.type user_b_image_start,@function
user_b_image_start:
    /* Task B owns distinct x87, MXCSR, and XMM state across traps. */
    subq $16, %rsp
    movl $0x5f80, (%rsp)          /* MXCSR: round up */
    ldmxcsr (%rsp)
    movw $0x0b7f, 4(%rsp)         /* x87 control word: round up */
    fldcw 4(%rsp)
    movabsq $0x8877665544332211, %rax
    movq %rax, %xmm0
    punpcklqdq %xmm0, %xmm0
    movq $1, %rax
    movq $2, %rdi
    int $0x80

    movabsq $0x8877665544332211, %rax
    movq %rax, %xmm1
    punpcklqdq %xmm1, %xmm1
    movdqa %xmm0, %xmm2
    pcmpeqb %xmm1, %xmm2
    pmovmskb %xmm2, %eax
    cmpl $0xffff, %eax
    jne .Lfpu_fail
    stmxcsr (%rsp)
    cmpl $0x5f80, (%rsp)
    jne .Lfpu_fail
    fnstcw 4(%rsp)
    cmpw $0x0b7f, 4(%rsp)
    jne .Lfpu_fail

    movabsq $0x8877665544332211, %rax
    movq %rax, %xmm0
    punpcklqdq %xmm0, %xmm0
    movq $80000000, %rcx
1:
    decq %rcx
    jnz 1b

    movabsq $0x8877665544332211, %rax
    movq %rax, %xmm1
    punpcklqdq %xmm1, %xmm1
    movdqa %xmm0, %xmm2
    pcmpeqb %xmm1, %xmm2
    pmovmskb %xmm2, %eax
    cmpl $0xffff, %eax
    jne .Lfpu_fail
    stmxcsr (%rsp)
    cmpl $0x5f80, (%rsp)
    jne .Lfpu_fail
    fnstcw 4(%rsp)
    cmpw $0x0b7f, 4(%rsp)
    jne .Lfpu_fail

    addq $16, %rsp
    movq $1, %rax
    movq $7, %rdi
    int $0x80

    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
2:
    jmp 2b
.Lfpu_fail:
    movq $1, %rax
    movq $9, %rdi
    int $0x80
    movq $3, %rax
    movq $1, %rdi
    int $0x80
3:
    jmp 3b
user_b_image_end:
