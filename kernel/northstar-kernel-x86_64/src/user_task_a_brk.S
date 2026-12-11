.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    /* brk(0) queries the OS-defined empty heap base. */
    movq $9, %rax
    xorq %rdi, %rdi
    int $0x80
    movabsq $0x401ee000, %rbx
    cmpq %rbx, %rax
    jne user_a_brk_fail

    /* Both ends are rejected atomically; each failed call returns old break. */
    movq $9, %rax
    movabsq $0x401fe001, %rdi
    int $0x80
    cmpq %rbx, %rax
    jne user_a_brk_fail
    movq $9, %rax
    xorq %rdi, %rdi
    int $0x80
    cmpq %rbx, %rax
    jne user_a_brk_fail

    movq $9, %rax
    movabsq $0x401edfff, %rdi
    int $0x80
    cmpq %rbx, %rax
    jne user_a_brk_fail
    movq $9, %rax
    xorq %rdi, %rdi
    int $0x80
    cmpq %rbx, %rax
    jne user_a_brk_fail

    /* Grow to a byte-granular break spanning two pages. */
    movabsq $0x401ef020, %r14
    movq $9, %rax
    movq %r14, %rdi
    int $0x80
    cmpq %r14, %rax
    jne user_a_brk_fail

    movabsq $0x401ee000, %r12
    movq (%r12), %rax
    testq %rax, %rax
    jne user_a_brk_fail
    movabsq $0x401ef000, %r13
    movq (%r13), %rax
    testq %rax, %rax
    jne user_a_brk_fail

    /* One 64-bit store straddles the 4-KiB boundary and must round-trip. */
    movabsq $0x1122334455667788, %rax
    movq %rax, 4092(%r12)
    cmpq %rax, 4092(%r12)
    jne user_a_brk_fail

    /* Shrink to a page boundary, then grow and demand-zero the released page. */
    movq $9, %rax
    movabsq $0x401ef000, %rdi
    int $0x80
    movabsq $0x401ef000, %rbx
    cmpq %rbx, %rax
    jne user_a_brk_fail

    movq $9, %rax
    movabsq $0x401ef020, %rdi
    int $0x80
    movabsq $0x401ef020, %rbx
    cmpq %rbx, %rax
    jne user_a_brk_fail
    movabsq $0x401ef000, %r13
    movq (%r13), %rax
    testq %rax, %rax
    jne user_a_brk_fail
    movabsq $0x8877665544332211, %rax
    movq %rax, (%r13)
    cmpq %rax, (%r13)
    jne user_a_brk_fail

    /* Drop the second page again so the final access is outside current brk. */
    movq $9, %rax
    movabsq $0x401ef000, %rdi
    int $0x80
    movabsq $0x401ef000, %rbx
    cmpq %rbx, %rax
    jne user_a_brk_fail

    movq $1, %rax
    movq $40, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_brk_fail

    /* report marker 1: standalone ELF entered at CPL3. */
    movq $1, %rax
    movq $1, %rdi
    int $0x80

    /* The second PT_LOAD remains user-writable beside the heap window. */
    movq $0x4e535441, user_data_probe(%rip)
    cmpq $0x4e535441, user_data_probe(%rip)
    jne user_a_brk_fail
    movq $1, %rax
    movq $5, %rdi
    int $0x80

    /* Let task B block in receive before the preloaded child runs. */
    movq $2, %rax
    int $0x80

    /* Exercise the existing sibling IPC and restricted task-control ABI. */
    movq $5, %rax
    movq $3, %rdi
    movabsq $0x0123456789abcdef, %rsi
    int $0x80
    cmpq $0, %rax
    jne user_a_brk_fail
    cmpq $1, %rdx
    jne user_a_brk_fail
    movq $1, %rax
    movq $10, %rdi
    int $0x80

    movq $4, %rax
    movq $3, %rdi
    movq $77, %rsi
    int $0x80
    cmpq $-2, %rax
    jne user_a_brk_fail
    movq $1, %rax
    movq $3, %rdi
    int $0x80

    movq $2, %rax
    int $0x80

    /* Page 1 was unmapped by brk shrink; this is contained as a task fault. */
    movabsq $0x401ef000, %rbx
    movb $0x42, (%rbx)

user_a_brk_fail:
    movq $3, %rax
    movq $77, %rdi
    int $0x80
    jmp user_a_brk_fail
.size user_entry, .-user_entry

.section .data.probe,"aw",@progbits
.align 8
.global user_data_probe
user_data_probe:
    .quad 0
