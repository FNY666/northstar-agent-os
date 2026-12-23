.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    /* Child task starts with its own empty break, despite sharing the VA. */
    movq $9, %rax
    xorq %rdi, %rdi
    int $0x80
    movabsq $0x401ed000, %rbx
    cmpq %rbx, %rax
    jne brk_child_fail

    movq $9, %rax
    movabsq $0x401ee020, %rdi
    int $0x80
    movabsq $0x401ee020, %rbx
    cmpq %rbx, %rax
    jne brk_child_fail

    movabsq $0x401ed000, %r12
    movq (%r12), %rax
    testq %rax, %rax
    jne brk_child_fail
    movabsq $0x401ee000, %r13
    movq (%r13), %rax
    testq %rax, %rax
    jne brk_child_fail

    movabsq $0xa1a2a3a4a5a6a7a8, %rax
    movq %rax, 4092(%r12)
    cmpq %rax, 4092(%r12)
    jne brk_child_fail

    /* Map the parent's exact address range; this child must see independent zeros. */
    movq $20, %rax
    movabsq $0x40200000, %rdi
    movq $8192, %rsi
    int $0x80
    movabsq $0x40200000, %r12
    cmpq %r12, %rax
    jne brk_child_fail
    movq (%r12), %rax
    testq %rax, %rax
    jne brk_child_fail
    movabsq $0x40201000, %r13
    movq (%r13), %rax
    testq %rax, %rax
    jne brk_child_fail
    movabsq $0x0ddcba4433bbaa22, %rax
    movq %rax, (%r12)
    cmpq %rax, (%r12)
    jne brk_child_fail
    movabsq $0x0099887766ffeedd, %rax
    movq %rax, (%r13)
    cmpq %rax, (%r13)
    jne brk_child_fail

    /* Keep a second committed mapping so task-exit cleanup must reclaim it. */
    movq $20, %rax
    movabsq $0x40204000, %rdi
    movq $4096, %rsi
    int $0x80
    movabsq $0x40204000, %r14
    cmpq %r14, %rax
    jne brk_child_fail
    movq (%r14), %rax
    testq %rax, %rax
    jne brk_child_fail
    movabsq $0x7aa55aa5deadc0de, %rax
    movq %rax, (%r14)
    cmpq %rax, (%r14)
    jne brk_child_fail

    movq $1, %rax
    movq $41, %rdi
    int $0x80
    testq %rax, %rax
    jne brk_child_fail

    /* Only the exact first region can be removed; the adjacent region survives. */
    movq $21, %rax
    movq %r12, %rdi
    movq $8192, %rsi
    int $0x80
    testq %rax, %rax
    jne brk_child_fail
    movq $21, %rax
    movq %r12, %rdi
    movq $8192, %rsi
    int $0x80
    cmpq $-22, %rax
    jne brk_child_fail
    movq $1, %rax
    movq $42, %rdi
    int $0x80
    testq %rax, %rax
    jne brk_child_fail

    /* This unmapped access faults only task 4; region 2 remains for task cleanup. */
    movb $0x42, (%r12)

    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
1:
    jmp 1b

brk_child_fail:
    movq $1, %rax
    movq $99, %rdi
    int $0x80
    movq $3, %rax
    movq $99, %rdi
    int $0x80
2:
    jmp 2b
.size user_entry, .-user_entry

.section .data,"aw",@progbits
.align 8
.global brk_child_data_sentinel
brk_child_data_sentinel:
    .quad 0
