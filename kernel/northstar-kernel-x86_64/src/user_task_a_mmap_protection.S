.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    /* Mark entry, then reserve a two-page anonymous range. */
    movq $1, %rax
    movq $1, %rdi
    int $0x80

    movq $20, %rax
    movabsq $0x40200000, %rdi
    movq $8192, %rsi
    int $0x80
    movabsq $0x40200000, %rbx
    cmpq %rbx, %rax
    jne user_mmap_protection_fail

.if NORTHSTAR_MMAP_PROTECTION_SCENARIO == 0
    /* Warm a writable translation before the downgrade to test invlpg. */
    movabsq $0x1122334455667788, %rax
    movq %rax, (%rbx)
    cmpq %rax, (%rbx)
    jne user_mmap_protection_fail
.endif

    /* Partial protection is rejected without changing the full reservation. */
    movq $86, %rax
    movabsq $0x40201000, %rdi
    movq $4096, %rsi
    int $0x80
    cmpq $-22, %rax
    jne user_mmap_protection_fail

    /* The only supported transition covers the exact full reservation. */
    movq $86, %rax
    movabsq $0x40200000, %rdi
    movq $8192, %rsi
    int $0x80
    testq %rax, %rax
    jne user_mmap_protection_fail

    /* Protection is one-way; a duplicate request must be rejected. */
    movq $86, %rax
    movabsq $0x40200000, %rdi
    movq $8192, %rsi
    int $0x80
    cmpq $-22, %rax
    jne user_mmap_protection_fail

    /* Hand the kernel the precise instruction address expected to fault. */
    movq $1, %rax
    movq $16, %rdi
    leaq user_mmap_protection_fault_site(%rip), %rsi
    movabsq $0x40200000, %rdx
    int $0x80
    testq %rax, %rax
    jne user_mmap_protection_fail

    movabsq $0x40200000, %rbx
    movabsq $0xaabbccddeeff0011, %rax
user_mmap_protection_fault_site:
    movq %rax, (%rbx)

    /* Reaching this code means the protection or TLB invalidation failed. */
    movq $3, %rax
    movq $79, %rdi
    int $0x80
user_mmap_protection_fail:
    movq $3, %rax
    movq $79, %rdi
    int $0x80
    jmp user_mmap_protection_fail
.size user_entry, .-user_entry
