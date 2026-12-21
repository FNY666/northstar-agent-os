.section .user_images,"ax",@progbits
.align 16
.globl user_b_image_start
.globl user_b_image_end
.type user_b_image_start,@function
user_b_image_start:
    /* SYS_QUERY_CONTRACT=27: namespace=1, default step/io budgets. */
    movq $27, %rax
    int $0x80
    cmpq $1, %rax
    jne agent_contract_fail
    cmpq $1000, %rdx
    jne agent_contract_fail
    cmpq $1048576, %rcx
    jne agent_contract_fail

    /* SYS_REPORT=1, marker 60: query crossed the CPL3 int 0x80 trap. */
    movq $1, %rax
    movq $60, %rdi
    int $0x80

    /* SYS_CHARGE_BUDGET=26: consume one step and 32 IO units. */
    movq $26, %rax
    movq $1, %rdi
    movq $32, %rsi
    int $0x80
    cmpq $999, %rax
    jne agent_contract_fail
    cmpq $1048544, %rdx
    jne agent_contract_fail

    /* SYS_REPORT=1, marker 61: budget charge was kernel-accounted. */
    movq $1, %rax
    movq $61, %rdi
    int $0x80

    /* SYS_CONSUME_CAPABILITY=24: task 3 receives seeded handle 2. */
    movq $24, %rax
    movq $2, %rdi
    movq $1, %rsi
    movq $16, %rdx
    int $0x80
    cmpq $2, %rax
    jne agent_contract_fail

    /* SYS_REPORT=1, marker 64: capability use crossed the trap boundary. */
    movq $1, %rax
    movq $64, %rdi
    int $0x80

    /* SYS_DELEGATE_CAPABILITY=28: valid parent creates child handle 9 for task 2. */
    movq $28, %rax
    movq $2, %rdi
    movq $2, %rsi
    movq $1, %rdx
    movq $4294967295, %rcx
    int $0x80
    cmpq $9, %rax
    jne agent_contract_fail
    movq $1, %rax
    movq $74, %rdi
    int $0x80

    /* Delegate denial reasons: expired, revoked, and deleted parents. */
    movq $28, %rax
    movq $2, %rdi
    movq $3, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-2, %rax
    jne agent_contract_fail
    movq $1, %rax
    movq $75, %rdi
    int $0x80

    movq $28, %rax
    movq $2, %rdi
    movq $4, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-2, %rax
    jne agent_contract_fail
    movq $1, %rax
    movq $76, %rdi
    int $0x80

    movq $28, %rax
    movq $2, %rdi
    movq $7, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-3, %rax
    jne agent_contract_fail
    movq $1, %rax
    movq $77, %rdi
    int $0x80

    /* Handle 3 expires at the first logical step and is denied. */
    movq $24, %rax
    movq $3, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-2, %rax
    jne agent_contract_fail
    movq $1, %rax
    movq $68, %rdi
    int $0x80

    /* Handle 4 was revoked by root before CPL3 execution. */
    movq $24, %rax
    movq $4, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-2, %rax
    jne agent_contract_fail
    movq $1, %rax
    movq $69, %rdi
    int $0x80

    /* Handle 6 is a descendant of revoked handle 5 and must fail closed. */
    movq $24, %rax
    movq $6, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-2, %rax
    jne agent_contract_fail
    movq $1, %rax
    movq $70, %rdi
    int $0x80
    movq $1, %rax
    movq $80, %rdi
    int $0x80

    /* Deleting parent handle 7 reclaimed child handle 8 transitively. */
    movq $24, %rax
    movq $8, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-3, %rax
    jne agent_contract_fail
    movq $1, %rax
    movq $71, %rdi
    int $0x80

    /* SYS_REVOKE_CAPABILITY=23: CPL3 task must not administer caps. */
    movq $23, %rax
    movq $2, %rdi
    int $0x80
    cmpq $-2, %rax
    jne agent_contract_fail

    /* SYS_REPORT=1, marker 66: revoke remained root-admin-only. */
    movq $1, %rax
    movq $66, %rdi
    int $0x80

    /* SYS_DELEGATE_CAPABILITY=28: unknown handle 99 must fail closed. */
    movq $28, %rax
    movq $2, %rdi
    movq $99, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-3, %rax
    jne agent_contract_fail

    /* SYS_REPORT=1, marker 62: delegation could not forge authority. */
    movq $1, %rax
    movq $62, %rdi
    int $0x80

    /* SYS_CONSUME_CAPABILITY=24: unissued handle is invalid, not deleted. */
    movq $24, %rax
    movq $99, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-3, %rax
    jne agent_contract_fail
    movq $1, %rax
    movq $79, %rdi
    int $0x80

    /* Raw handle zero must be invalid, never an alias for handle 1. */
    movq $24, %rax
    xorq %rdi, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-3, %rax
    jne agent_contract_fail

    movq $28, %rax
    movq $2, %rdi
    xorq %rsi, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-3, %rax
    jne agent_contract_fail

    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80

agent_contract_fail:
    movq $1, %rax
    movq $99, %rdi
    int $0x80
    jmp agent_contract_fail

user_b_image_end:
