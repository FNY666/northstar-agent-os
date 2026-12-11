.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    /* This marker is emitted before A enters a long, non-yielding CPL3 loop. */
    movq $1, %rax
    movq $1, %rdi
    int $0x80

    movq $0x4e535454, timer_probe(%rip)
    movq $50000000, %rcx
1:
    decq %rcx
    jnz 1b

    /* Reaching this marker proves the interrupted ELF resumed and progressed. */
    movq $1, %rax
    movq $6, %rdi
    int $0x80

    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
2:
    jmp 2b
.size user_entry, .-user_entry

.section .data.probe,"aw",@progbits
.align 8
timer_probe:
    .quad 0
