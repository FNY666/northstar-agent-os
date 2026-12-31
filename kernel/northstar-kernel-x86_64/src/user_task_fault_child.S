.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    /* The kernel passes the task identity in RDI; it is not a fault selector. */
    movq %rdi, %r12
    movq $1, %rax
    movq $30, %rdi
    int $0x80

    cmpq $4, %r12
    je .Ltrigger_ud
    cmpq $5, %r12
    je .Ltrigger_pf
    cmpq $6, %r12
    je .Ltrigger_gp
    cmpq $7, %r12
    je .Ltrigger_stack_guard
    cmpq $8, %r12
    je .Lprepare_de
    cmpq $9, %r12
    je .Lprepare_bp
.Lunexpected_task:
    movq $3, %rax
    movq $99, %rdi
    int $0x80
    jmp .Lunexpected_task

.Ltrigger_ud:
    /* Real CPL3 invalid-opcode exception; the ISR must supply error_code=0. */
    ud2
    jmp .Lunexpected_task

.Ltrigger_pf:
    /* This page is inside the user window but has no present PTE. */
    movabsq $0x40005000, %rax
    movq (%rax), %rax
    jmp .Lunexpected_task

.Ltrigger_gp:
    /* Vector 129 is a present DPL0 gate: CPL3 INT must raise #GP. */
    int $0x81
    jmp .Lunexpected_task

.Ltrigger_stack_guard:
    /* Ordinary stack writes still work; the next page below it is the guard. */
    movabsq $0x535441434b4f4b31, %rax
    movq %rax, -8(%rsp)
    cmpq -8(%rsp), %rax
    jne .Lunexpected_task
    movq %rsp, %r10
    andq $-4096, %r10

    /* The private page below the guard remains writable and distinct. */
    leaq -8192(%r10), %r11
    movabsq $0x5052495641544531, %rax
    movq %rax, (%r11)
    cmpq (%r11), %rax
    jne .Lunexpected_task

    /* A CPL3 write to stack_base - PAGE_SIZE must fault as non-present. */
    leaq -4096(%r10), %r11
    movabsq $0x4755415244504147, %rax
    movq %rax, (%r11)
    jmp .Lunexpected_task

.Lprepare_de:
    leaq .Lde_faulting_instruction(%rip), %rsi
    movq $1, %rax
    movq $31, %rdi
    int $0x80
    xorl %edx, %edx
    xorl %ecx, %ecx
    movl $1, %eax
.Lde_faulting_instruction:
    divl %ecx
    jmp .Lunexpected_task

.Lprepare_bp:
    leaq .Lint3_resume(%rip), %rsi
    movq $1, %rax
    movq $31, %rdi
    int $0x80
.Ltrigger_int3:
    int3
.Lint3_resume:
    jmp .Lunexpected_task
.size user_entry, .-user_entry
.section .data.fault_probe,"aw",@progbits
.align 8
.quad 0
