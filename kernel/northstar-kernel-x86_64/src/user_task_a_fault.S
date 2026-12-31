.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    movq $1, %rax
    movq $1, %rdi
    int $0x80

    /* Queue one message for child 4; a real fault must clear this mailbox. */
    movq $5, %rax
    movq $4, %rdi
    movabsq $0xfeedfacecafebeef, %rsi
    int $0x80
    testq %rax, %rax
    jne .Lunexpected_return
    cmpq $1, %rdx
    jne .Lunexpected_return

    /* Wake healthy sibling B, then let the blocked/ready schedule run. */
    movq $5, %rax
    movq $3, %rdi
    movabsq $0x0123456789abcdef, %rsi
    int $0x80
    testq %rax, %rax
    jne .Lunexpected_return
    cmpq $2, %rdx
    jne .Lunexpected_return
    movq $2, %rax
    int $0x80

    /* Resumes after child 4's #UD; the yield reaps it and spawns child 5. */
    movq $1, %rax
    movq $34, %rdi
    int $0x80
    movq $2, %rax
    int $0x80

    /* Resumes after child 5's #PF; this yield lets child 6 raise #GP. */
    movq $1, %rax
    movq $35, %rdi
    int $0x80

    /* Keep this healthy CPL3 task alive through the guard and sync faults. */
    movq $2, %rax
    int $0x80
.Lwait_for_all_fault_reaps:
    movq $1, %rax
    movq $40, %rdi
    int $0x80
    cmpq $1, %rax
    je .Lall_faults_reaped
    testq %rax, %rax
    jne .Lunexpected_return
    movq $2, %rax
    int $0x80
    jmp .Lwait_for_all_fault_reaps

.Lall_faults_reaped:
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
.Lhalt:
    jmp .Lhalt

.Lunexpected_return:
    movq $3, %rax
    movq $99, %rdi
    int $0x80
    jmp .Lunexpected_return
.size user_entry, .-user_entry
.section .data.fault_sibling,"aw",@progbits
.align 8
.quad 0
