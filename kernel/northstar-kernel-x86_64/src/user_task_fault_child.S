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
.size user_entry, .-user_entry
.section .data.fault_probe,"aw",@progbits
.align 8
.quad 0
