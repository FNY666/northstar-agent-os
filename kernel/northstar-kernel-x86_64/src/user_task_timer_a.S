.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    /* Task A owns distinct x87, MXCSR, and XMM state across traps. */
    subq $16, %rsp
    movl $0x3f80, (%rsp)          /* MXCSR: round down */
    ldmxcsr (%rsp)
    movw $0x077f, 4(%rsp)         /* x87 control word: round down */
    fldcw 4(%rsp)
    movabsq $0x1122334455667788, %rax
    movq %rax, %xmm0
    punpcklqdq %xmm0, %xmm0
    movq $1, %rax
    movq $1, %rdi
    int $0x80

    movabsq $0x1122334455667788, %rax
    movq %rax, %xmm1
    punpcklqdq %xmm1, %xmm1
    movdqa %xmm0, %xmm2
    pcmpeqb %xmm1, %xmm2
    pmovmskb %xmm2, %eax
    cmpl $0xffff, %eax
    jne .Lfpu_fail
    stmxcsr (%rsp)
    cmpl $0x3f80, (%rsp)
    jne .Lfpu_fail
    fnstcw 4(%rsp)
    cmpw $0x077f, 4(%rsp)
    jne .Lfpu_fail

    movabsq $0x1122334455667788, %rax
    movq %rax, %xmm0
    punpcklqdq %xmm0, %xmm0
    movq $0x4e535454, timer_probe(%rip)
    movq $50000000, %rcx
1:
    decq %rcx
    jnz 1b

    movabsq $0x1122334455667788, %rax
    movq %rax, %xmm1
    punpcklqdq %xmm1, %xmm1
    movdqa %xmm0, %xmm2
    pcmpeqb %xmm1, %xmm2
    pmovmskb %xmm2, %eax
    cmpl $0xffff, %eax
    jne .Lfpu_fail
    stmxcsr (%rsp)
    cmpl $0x3f80, (%rsp)
    jne .Lfpu_fail
    fnstcw 4(%rsp)
    cmpw $0x077f, 4(%rsp)
    jne .Lfpu_fail

    /* Reaching this marker proves timer resume and XMM state preservation. */
    addq $16, %rsp
    movq $1, %rax
    movq $6, %rdi
    int $0x80

    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
2:
    jmp 2b
.Lfpu_fail:
    movq $1, %rax
    movq $8, %rdi
    int $0x80
    movq $3, %rax
    movq $1, %rdi
    int $0x80
3:
    jmp 3b
.size user_entry, .-user_entry

.section .data.probe,"aw",@progbits
.align 8
timer_probe:
    .quad 0
