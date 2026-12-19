.section .text.entry,"ax",@progbits
.align 16
.globl user_entry
.type user_entry,@function
user_entry:
    /* Every capability path must be masked by InvalidState after tamper. */
    movq $24, %rax
    movq $1, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-4, %rax
    jne tamper_fail

    movq $24, %rax
    movq $2, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-4, %rax
    jne tamper_fail

    movq $28, %rax
    movq $1, %rdi
    movq $2, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-4, %rax
    jne tamper_fail

    movq $23, %rax
    movq $1, %rdi
    int $0x80
    cmpq $-4, %rax
    jne tamper_fail

    movq $29, %rax
    movq $1, %rdi
    int $0x80
    cmpq $-4, %rax
    jne tamper_fail

    movq $24, %rax
    movq $99, %rdi
    movq $1, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-4, %rax
    jne tamper_fail

    movq $1, %rax
    movq $86, %rdi
    int $0x80
    ud2

tamper_fail:
    ud2
.size user_entry, .-user_entry

.section .data.probe,"aw",@progbits
.align 8
.global user_data_probe
user_data_probe:
    .quad 0
