.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    movq $1, %rax
    movq $1, %rdi
    int $0x80

    movq $5, %rax
    movq $3, %rdi
    movabsq $0x0123456789abcdef, %rsi
    int $0x80
    testq %rax, %rax
    jne process_unexpected_return
    cmpq $3, %rdx
    jne process_unexpected_return

    movq $2, %rax
    int $0x80

    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
1:
    jmp 1b

process_unexpected_return:
    movq $3, %rax
    movq $99, %rdi
    int $0x80
2:
    jmp 2b
.size user_entry, .-user_entry

.section .data.process_probe,"aw",@progbits
.align 8
.quad 0
