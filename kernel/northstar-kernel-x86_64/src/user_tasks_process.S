.section .user_images,"ax",@progbits
.align 16
.globl user_b_image_start
.globl user_b_image_end
.type user_b_image_start,@function
user_b_image_start:
    movq $1, %rax
    movq $2, %rdi
    int $0x80

    /* Child 4 receives the first message and must discard the queued second. */
    movq $5, %rax
    movq $4, %rdi
    movabsq $0x1111222233334444, %rsi
    int $0x80
    testq %rax, %rax
    jne process_b_unexpected_return
    cmpq $1, %rdx
    jne process_b_unexpected_return
    movq $5, %rax
    movq $4, %rdi
    movabsq $0x5555666677778888, %rsi
    int $0x80
    testq %rax, %rax
    jne process_b_unexpected_return
    cmpq $2, %rdx
    jne process_b_unexpected_return

.Lreceive_message:
    movq $6, %rax
    int $0x80
    cmpq $-12, %rax
    je .Lreceive_message
    movabsq $0x0123456789abcdef, %rbx
    cmpq %rbx, %rax
    jne process_b_unexpected_return
    cmpq $2, %rdx
    jne process_b_unexpected_return
    cmpq $3, %rcx
    jne process_b_unexpected_return

    movq $1, %rax
    movq $11, %rdi
    int $0x80
    movq $2, %rax
    int $0x80
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
1:
    jmp 1b

process_b_unexpected_return:
    movq $3, %rax
    movq $99, %rdi
    int $0x80
2:
    jmp 2b
user_b_image_end:
