.section .text.entry,"ax",@progbits
.align 16
.globl user_entry
.type user_entry,@function
user_entry:
    /* task 2 delegates finite parent handle 1 to task 3. */
    movq $28, %rax
    movq $3, %rdi
    movq $1, %rsi
    movq $1, %rdx
    movq $2, %rcx
    int $0x80
    cmpq $9, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $90, %rdi
    int $0x80

    /* Let task 3 delegate handle 9 and create handle 10. */
    movq $2, %rax
    int $0x80

    /* Handle 10 is owned by task 2: last use succeeds. */
    movq $24, %rax
    movq $10, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $10, %rax
    jne lifecycle_fail

    /* The immediately following use is exhausted and must fail closed. */
    movq $24, %rax
    movq $10, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-2, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $91, %rdi
    int $0x80

    /* Equal attenuation created handle 11 for task 2; consume its only use. */
    movq $24, %rax
    movq $11, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $11, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $109, %rdi
    int $0x80

    /* The equal child is now exhausted and cannot be consumed again. */
    movq $24, %rax
    movq $11, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-2, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $110, %rdi
    int $0x80

    /* An exhausted capability cannot be delegated or create a child. */
    movq $28, %rax
    movq $3, %rdi
    movq $10, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-2, %rax
    jne lifecycle_fail
    movq $1, %rax
    movq $105, %rdi
    int $0x80

    /* Root revoke is performed only after the successful child uses above. */
    movq $1, %rax
    movq $111, %rdi
    int $0x80
    movq $1, %rax
    movq $113, %rdi
    int $0x80
    movq $1, %rax
    movq $114, %rdi
    int $0x80
    movq $1, %rax
    movq $116, %rdi
    int $0x80
    movq $2, %rax
    int $0x80

    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80

lifecycle_fail:
    movq $1, %rax
    movq $99, %rdi
    int $0x80
    jmp lifecycle_fail
.size user_entry, .-user_entry

.section .data,"aw",@progbits
.align 8
.byte 0
