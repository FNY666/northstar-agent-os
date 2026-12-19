.section .text.entry,"ax",@progbits
.align 16
.globl user_entry
.type user_entry,@function
user_entry:
    /* task 2 runs after task 3 fills the final slot. */
    movq $27, %rax
    int $0x80
    cmpq $-5, %rax
    jne agent_contract_audit_full_fail

    /* A valid consume, wrong-holder consume, delegate, revoke and delete
       must all fail before validation because the ledger is full. */
    movq $24, %rax
    movq $1, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-5, %rax
    jne agent_contract_audit_full_fail

    movq $24, %rax
    movq $2, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-5, %rax
    jne agent_contract_audit_full_fail

    movq $28, %rax
    movq $3, %rdi
    movq $1, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-5, %rax
    jne agent_contract_audit_full_fail

    movq $23, %rax
    movq $1, %rdi
    int $0x80
    cmpq $-5, %rax
    jne agent_contract_audit_full_fail

    movq $29, %rax
    movq $1, %rdi
    int $0x80
    cmpq $-5, %rax
    jne agent_contract_audit_full_fail

    movq $24, %rax
    movq $99, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-5, %rax
    jne agent_contract_audit_full_fail

    movq $1, %rax
    movq $84, %rdi
    int $0x80
    ud2

agent_contract_audit_full_fail:
    ud2
.size user_entry, .-user_entry

.section .data.probe,"aw",@progbits
.align 8
.global user_data_probe
user_data_probe:
    .quad 0
