.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    /* The heap starts empty; explicitly extend it before the first page fault. */
    movq $9, %rax
    movabsq $0x401f0000, %rbx
    movq %rbx, %rdi
    int $0x80
    cmpq %rbx, %rax
    jne user_a_unexpected_return

    /* First accesses must fault in two fresh zeroed pages in task A's CR3. */
    movabsq $0x401ee000, %r12
    movq (%r12), %rax
    testq %rax, %rax
    jne user_a_unexpected_return
    movabsq $0x1122334455667788, %rax
    movq %rax, (%r12)
    cmpq %rax, (%r12)
    jne user_a_unexpected_return

    movabsq $0x401ef000, %r13
    movq (%r13), %rax
    testq %rax, %rax
    jne user_a_unexpected_return
    movabsq $0x8877665544332211, %rax
    movq %rax, (%r13)
    cmpq %rax, (%r13)
    jne user_a_unexpected_return

    movq $1, %rax
    movq $13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    /* report marker 1: this standalone ELF entered at CPL3 */
    movq $1, %rax
    movq $1, %rdi
    int $0x80

    /* Prove the second PT_LOAD is mapped user-writable and not just parsed. */
    movq $0x4e535441, user_data_probe(%rip)
    cmpq $0x4e535441, user_data_probe(%rip)
    jne user_a_unexpected_return
    movq $1, %rax
    movq $5, %rdi
    int $0x80

    /* Send a scalar IPC message to sibling task 3; sequence is kernel-owned. */
    movq $5, %rax
    movq $3, %rdi
    movabsq $0x0123456789abcdef, %rsi
    int $0x80
    cmpq $0, %rax
    jne user_a_unexpected_return
    cmpq $1, %rdx
    jne user_a_unexpected_return
    movq $1, %rax
    movq $10, %rdi
    int $0x80

    /* Ask to terminate task B. The kernel policy core must deny the request. */
    movq $4, %rax
    movq $3, %rdi
    movq $77, %rsi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return

    /* Verify the permission denial returned to the loaded ELF in ring 3. */
    movq $1, %rax
    movq $3, %rdi
    int $0x80

    /* Cooperative yield; task B must run before task A resumes. */
    movq $2, %rax
    int $0x80

    /* A has no mapping for B's private virtual page and must fault here. */
    movabsq $0x401fe000, %rbx
    movb $0x42, (%rbx)

user_a_unexpected_return:
    movq $3, %rax
    movq $77, %rdi
    int $0x80
    jmp user_a_unexpected_return
.size user_entry, .-user_entry

.section .data.probe,"aw",@progbits
.align 8
.global user_data_probe
user_data_probe:
    .quad 0
