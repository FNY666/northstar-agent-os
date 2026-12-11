.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    /* Kernel passes the opaque task ID in RDI; retain it across int 0x80. */
    movq %rdi, %r12
    movq $1, %rax
    movq $20, %rdi
    int $0x80

    /* An untrusted CPL3 caller requests a system-service child. */
    movq $8, %rax
    xorq %rdi, %rdi          /* requested class: SystemService */
    movq $77, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-2, %rax
    jne child_unexpected_return
    movq $1, %rax
    movq $21, %rdi
    int $0x80

    /* First incarnation consumes one queued message and leaves one behind.
       Exit must clear that remaining mailbox entry. The reused task has none. */
    cmpq $4, %r12
    jne child_exit
    movq $6, %rax
    int $0x80
    movabsq $0x1111222233334444, %rbx
    cmpq %rbx, %rax
    jne child_unexpected_return
    cmpq $3, %rdx
    jne child_unexpected_return
    cmpq $1, %rcx
    jne child_unexpected_return
    movq $1, %rax
    movq $23, %rdi
    int $0x80

child_exit:
    movq $3, %rax
    movq $68, %rdi
    int $0x80
1:
    jmp 1b

child_unexpected_return:
    movq $1, %rax
    movq $22, %rdi
    int $0x80
    movq $3, %rax
    movq $99, %rdi
    int $0x80
2:
    jmp 2b
.size user_entry, .-user_entry

.section .data.process_probe,"aw",@progbits
.align 8
.quad 0
