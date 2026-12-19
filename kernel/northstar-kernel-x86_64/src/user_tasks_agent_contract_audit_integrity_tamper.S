.section .user_images,"ax",@progbits
.align 16
.globl user_b_image_start
.globl user_b_image_end
.type user_b_image_start,@function
user_b_image_start:
    movq $24, %rax
    movq $2, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-4, %rax
    jne tamper_b_fail

    movq $24, %rax
    movq $1, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-4, %rax
    jne tamper_b_fail

    movq $28, %rax
    movq $2, %rdi
    movq $1, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-4, %rax
    jne tamper_b_fail

    movq $23, %rax
    movq $2, %rdi
    int $0x80
    cmpq $-4, %rax
    jne tamper_b_fail

    movq $29, %rax
    movq $2, %rdi
    int $0x80
    cmpq $-4, %rax
    jne tamper_b_fail

    movq $24, %rax
    movq $99, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-4, %rax
    jne tamper_b_fail

    movq $1, %rax
    movq $87, %rdi
    int $0x80
    ud2

tamper_b_fail:
    ud2

user_b_image_end:
