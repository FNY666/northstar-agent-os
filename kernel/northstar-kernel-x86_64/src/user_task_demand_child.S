.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    /* Each task owns its own break, initially at the empty heap base. */
    movq $9, %rax
    movabsq $0x401f0000, %rbx
    movq %rbx, %rdi
    int $0x80
    cmpq %rbx, %rax
    jne demand_child_unexpected_return

    /* The same heap virtual addresses used by task 2 must be zero and private. */
    movabsq $0x401ee000, %r12
    movq (%r12), %rax
    testq %rax, %rax
    jne demand_child_unexpected_return
    movabsq $0xa1a2a3a4a5a6a7a8, %rax
    movq %rax, (%r12)
    cmpq %rax, (%r12)
    jne demand_child_unexpected_return

    movabsq $0x401ef000, %r13
    movq (%r13), %rax
    testq %rax, %rax
    jne demand_child_unexpected_return
    movabsq $0xb1b2b3b4b5b6b7b8, %rax
    movq %rax, (%r13)
    cmpq %rax, (%r13)
    jne demand_child_unexpected_return

    movq $1, %rax
    movq $24, %rdi
    int $0x80
    testq %rax, %rax
    jne demand_child_unexpected_return
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
1:
    jmp 1b

demand_child_unexpected_return:
    movq $1, %rax
    movq $22, %rdi
    int $0x80
    movq $3, %rax
    movq $99, %rdi
    int $0x80
2:
    jmp 2b
.size user_entry, .-user_entry

.section .data,"aw",@progbits
.align 8
.global demand_child_data_sentinel
demand_child_data_sentinel:
    .quad 0
