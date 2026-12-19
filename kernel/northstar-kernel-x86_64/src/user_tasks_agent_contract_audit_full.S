.section .user_images,"ax",@progbits
.align 16
.globl user_b_image_start
.globl user_b_image_end
.type user_b_image_start,@function
user_b_image_start:
    /* Initial audit count is 15 after kernel seed. 239 successful queries
       plus this yield leave the ledger at capacity-1 and switch to task 2. */
    movq $239, %r8
.fill_queries:
    movq $27, %rax
    int $0x80
    cmpq $1, %rax
    jne audit_full_fail
    decq %r8
    jnz .fill_queries

    movq $2, %rax
    int $0x80
    cmpq $0, %rax
    jne audit_full_fail

    /* task 2's query fills the final slot; task 3 now verifies that all
       capability validation paths are masked by deterministic AuditFull. */
    movq $24, %rax
    movq $1, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-5, %rax
    jne audit_full_fail

    movq $24, %rax
    movq $2, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-5, %rax
    jne audit_full_fail

    movq $28, %rax
    movq $2, %rdi
    movq $2, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-5, %rax
    jne audit_full_fail

    movq $23, %rax
    movq $2, %rdi
    int $0x80
    cmpq $-5, %rax
    jne audit_full_fail

    movq $29, %rax
    movq $2, %rdi
    int $0x80
    cmpq $-5, %rax
    jne audit_full_fail

    movq $24, %rax
    movq $99, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-5, %rax
    jne audit_full_fail

    movq $1, %rax
    movq $85, %rdi
    int $0x80
    ud2

audit_full_fail:
    ud2

user_b_image_end:
