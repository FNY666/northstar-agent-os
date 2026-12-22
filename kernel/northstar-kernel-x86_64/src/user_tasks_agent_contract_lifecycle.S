.section .user_images,"ax",@progbits
.align 16
.globl user_b_image_start
.globl user_b_image_end
.type user_b_image_start,@function
user_b_image_start:
    /* Start after task 2 has created child handle 9. */
    movq $2, %rax
    int $0x80

    /* A zero-use child credential request is invalid and must be rejected. */
    movq $28, %rax
    movq $2, %rdi
    movq $9, %rsi
    movq $1, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-4, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $103, %rdi
    int $0x80

    /* One use is strictly less than child 9's remaining two uses. */
    movq $28, %rax
    movq $2, %rdi
    movq $9, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $10, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $92, %rdi
    int $0x80

    /* A request larger than child 9's remaining one use is rejected. */
    movq $28, %rax
    movq $2, %rdi
    movq $9, %rsi
    movq $1, %rdx
    movq $2, %rcx
    int $0x80
    cmpq $-2, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $102, %rdi
    int $0x80

    /* A request equal to child 9's remaining one use is accepted. */
    movq $28, %rax
    movq $2, %rdi
    movq $9, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $11, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $108, %rdi
    int $0x80

    /* Build a separate live subtree for delete: parent 2 -> child 12. */
    movq $28, %rax
    movq $2, %rdi
    movq $2, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $12, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $117, %rdi
    int $0x80

    /* task 3 is not the holder of grandchild 10 and cannot delegate it. */
    movq $28, %rax
    movq $2, %rdi
    movq $10, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-2, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $104, %rdi
    int $0x80

    /* The same wrong-holder must also be denied on consume. */
    movq $24, %rax
    movq $10, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-2, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $93, %rdi
    int $0x80

    /* Seeded revoked parent 5 makes descendant 6 fail closed for delegate. */
    movq $28, %rax
    movq $2, %rdi
    movq $6, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-2, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $106, %rdi
    int $0x80

    /* The same revoked descendant must fail closed on consume. */
    movq $24, %rax
    movq $6, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-2, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $94, %rdi
    int $0x80

    /* Seeded deleted parent 7 makes descendant 8 not found for delegate. */
    movq $28, %rax
    movq $2, %rdi
    movq $8, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-3, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $107, %rdi
    int $0x80

    /* The same deleted descendant must fail closed on consume. */
    movq $24, %rax
    movq $8, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-3, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $95, %rdi
    int $0x80

    /* CPL3 cannot repeat root-only revoke/delete operations. */
    movq $23, %rax
    movq $5, %rdi
    int $0x80
    cmpq $-2, %rax
    jne lifecycle_fail
    movq $29, %rax
    movq $7, %rdi
    int $0x80
    cmpq $-2, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $96, %rdi
    int $0x80

    /* Leave exactly one step, consume the final control capability step, then
       prove the next consume is rejected at the zero-budget boundary. */
    movq $26, %rax
    movq $999, %rdi
    xorq %rsi, %rsi
    int $0x80
    cmpq $1, %rax
    jne lifecycle_fail

    movq $24, %rax
    movq $2, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $2, %rax
    jne lifecycle_fail

    movq $24, %rax
    movq $2, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-4, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $97, %rdi
    int $0x80

    /* Let task 2 finish child uses and perform the root revoke first. */
    movq $2, %rax
    int $0x80

    /* Root has now revoked parent 9; its holder and descendants fail closed. */
    movq $24, %rax
    movq $9, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-2, %rax
    jne lifecycle_fail
    movq $28, %rax
    movq $2, %rdi
    movq $9, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-2, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $112, %rdi
    int $0x80

    /* Wait for root delete, then deleted lineage parent 2/child 12 is not-found. */
    movq $2, %rax
    int $0x80
    movq $24, %rax
    movq $2, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-3, %rax
    jne lifecycle_fail
    movq $28, %rax
    movq $2, %rdi
    movq $2, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-3, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $115, %rdi
    int $0x80

    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80

lifecycle_fail:
    movq $1, %rax
    movq $99, %rdi
    int $0x80
    jmp lifecycle_fail

user_b_image_end:
