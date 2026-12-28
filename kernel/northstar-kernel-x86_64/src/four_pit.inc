/* Test images only. Skip the top 128 bytes reserved for spawn arguments. */
.macro check_pit_context id
    subq $160, %rsp
    movq \id, %r8
    subq $2, %r8
    movq %r8, (%rsp)
    movq %r8, %r15
    addq $0x65432100, %r15
    movq %r15, %xmm15
    punpcklqdq %xmm15, %xmm15
    movl %r8d, %eax
    shll $13, %eax
    orl $0x1f80, %eax
    movl %eax, 8(%rsp)
    ldmxcsr 8(%rsp)
    movl %r8d, %eax
    shll $10, %eax
    orl $0x037f, %eax
    movw %ax, 12(%rsp)
    fldcw 12(%rsp)
    movq $1, %rax
    movq $90, %rdi
    int $0x80
.Lpoll\@:
    movq $10000, %rcx
.Lbusy\@:
    decq %rcx
    jnz .Lbusy\@
    movq $1, %rax
    movq $91, %rdi
    int $0x80
    movq (%rsp), %r9
    addq $0x65432100, %r9
    cmpq %r9, %r15
    jne .Lbad\@
    movq %r9, %xmm1
    punpcklqdq %xmm1, %xmm1
    pcmpeqb %xmm15, %xmm1
    pmovmskb %xmm1, %edx
    cmpl $65535, %edx
    jne .Lbad\@
    stmxcsr 16(%rsp)
    movl 16(%rsp), %edx
    cmpl 8(%rsp), %edx
    jne .Lbad\@
    fnstcw 20(%rsp)
    movw 20(%rsp), %dx
    cmpw 12(%rsp), %dx
    jne .Lbad\@
    testq %rax, %rax
    jz .Lpoll\@
    cmpq $1, %rax
    jne .Lbad\@
    movq $1, %rax
    movq $92, %rdi
    int $0x80
    addq $160, %rsp
    jmp .Ldone\@
.Lbad\@:
    ud2
.Ldone\@:
.endm
