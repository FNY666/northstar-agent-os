.section .text.entry,"ax",@progbits
.align 16
.globl user_entry
.type user_entry,@function
user_entry:
    movq $27, %rax
    int $0x80
    cmpq $1, %rax
    jne agent_contract_fail
    cmpq $1000, %rdx
    jne agent_contract_fail
    cmpq $1048576, %rcx
    jne agent_contract_fail

    movq $1, %rax
    movq $60, %rdi
    int $0x80

    movq $26, %rax
    movq $1, %rdi
    movq $32, %rsi
    int $0x80
    cmpq $999, %rax
    jne agent_contract_fail
    cmpq $1048544, %rdx
    jne agent_contract_fail

    movq $1, %rax
    movq $61, %rdi
    int $0x80

    movq $24, %rax
    movq $1, %rdi
    movq $1, %rsi
    movq $16, %rdx
    int $0x80
    cmpq $1, %rax
    jne agent_contract_fail

    movq $1, %rax
    movq $63, %rdi
    int $0x80

    /* One-shot handle 1 must fail closed on its second use. */
    movq $24, %rax
    movq $1, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-2, %rax
    jne agent_contract_fail
    movq $1, %rax
    movq $67, %rdi
    int $0x80

    /* SYS_DELEGATE_CAPABILITY=28: exhausted one-shot parent must not delegate. */
    movq $28, %rax
    movq $3, %rdi
    movq $1, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-2, %rax
    jne agent_contract_fail
    movq $1, %rax
    movq $78, %rdi
    int $0x80

    /* SYS_CONSUME_CAPABILITY=24: deleted target handle 7 is gone. */
    movq $24, %rax
    movq $7, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-3, %rax
    jne agent_contract_fail
    movq $1, %rax
    movq $72, %rdi
    int $0x80

    /* SYS_DELETE_CAPABILITY=29: CPL3 task is not root-admin. */
    movq $29, %rax
    movq $7, %rdi
    int $0x80
    cmpq $-2, %rax
    jne agent_contract_fail
    movq $1, %rax
    movq $73, %rdi
    int $0x80

    /* Raw handle zero must remain invalid and must reach kernel audit. */
    movq $29, %rax
    xorq %rdi, %rdi
    int $0x80
    cmpq $-2, %rax
    jne agent_contract_fail

    movq $23, %rax
    movq $1, %rdi
    int $0x80
    cmpq $-2, %rax
    jne agent_contract_fail

    movq $1, %rax
    movq $65, %rdi
    int $0x80

    movq $28, %rax
    movq $2, %rdi
    movq $99, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-3, %rax
    jne agent_contract_fail

    movq $1, %rax
    movq $62, %rdi
    int $0x80

    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80

agent_contract_fail:
    movq $1, %rax
    movq $99, %rdi
    int $0x80
    jmp agent_contract_fail
.size user_entry, .-user_entry

.section .data.probe,"aw",@progbits
.align 8
.global user_data_probe
user_data_probe:
    .quad 0
