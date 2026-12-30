/*
 * Idle-task QEMU workload. Task B starts first and blocks in IPC receive;
 * task A then sleeps until a hardware timer deadline, forcing the scheduler through its
 * real CPL0 sti/hlt idle context before A resumes in CPL3.
 */
.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    /* report marker 1: the standalone ELF is executing at CPL3 */
    movq $1, %rax
    movq $1, %rdi
    int $0x80

    /* Block for five hardware timer ticks; a sibling remains IPC-blocked. */
    movq $7, %rax
    movq $5, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    /* Reaching here proves timer wake and restoration of this CPL3 frame. */
    movq $1, %rax
    movq $12, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    /* Wake task B through the existing, kernel-mediated sibling IPC path. */
    movq $5, %rax
    movq $3, %rdi
    movabsq $0x0123456789abcdef, %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    cmpq $1, %rdx
    jne user_a_unexpected_return
    movq $1, %rax
    movq $10, %rdi
    int $0x80

    /* Let the awakened sibling receive and run, then resume and exit. */
    movq $2, %rax
    int $0x80
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80

user_a_unexpected_return:
    jmp user_a_unexpected_return
.size user_entry, .-user_entry

/* Keep the ELF's second PT_LOAD non-empty and page-congruent. */
.section .data.probe,"aw",@progbits
.align 8
.quad 0
