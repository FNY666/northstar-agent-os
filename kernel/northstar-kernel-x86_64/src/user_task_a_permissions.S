.ifndef ELF_PAGE_PERMISSION_SCENARIO
.set ELF_PAGE_PERMISSION_SCENARIO, 1
.endif

.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    /* Report real CPL3 entry before checking legal page accesses. */
    movq $1, %rax
    movq $1, %rdi
    int $0x80

    /* Instruction fetch and data read from the RX code page are permitted. */
    leaq user_entry(%rip), %rax
    movb (%rax), %al

    /* The separate R-only PT_LOAD is readable but never written here. */
    movq permission_ro_probe(%rip), %rbx
    movabsq $0x524f5f444154415f, %rcx
    cmpq %rcx, %rbx
    jne .Lunexpected_return

    /* The separate RW PT_LOAD supports a real user-mode read/write roundtrip. */
    movq permission_rw_probe(%rip), %rbx
    movabsq $0x1111222233334444, %rcx
    cmpq %rcx, %rbx
    jne .Lunexpected_return
    movabsq $0xaaaabbbbccccdddd, %rcx
    movq %rcx, permission_rw_probe(%rip)
    movq permission_rw_probe(%rip), %rbx
    cmpq %rcx, %rbx
    jne .Lunexpected_return

    movq $1, %rax
    movq $50, %rdi
    int $0x80

.if ELF_PAGE_PERMISSION_SCENARIO == 1
    /* RX: the present user page is read-only in its hardware PTE. */
    leaq user_entry(%rip), %rax
    movb $0x90, (%rax)
.elseif ELF_PAGE_PERMISSION_SCENARIO == 2
    /* R: the separate read-only data page is present but not writable. */
    leaq permission_ro_probe(%rip), %rax
    movb $0, (%rax)
.elseif ELF_PAGE_PERMISSION_SCENARIO == 3
    /* RW data remains non-executable when NX is active. */
    leaq permission_rw_probe(%rip), %rax
    call *%rax
.else
.error "ELF_PAGE_PERMISSION_SCENARIO must be 1, 2, or 3"
.endif

    /* Reaching this path means a forbidden operation was allowed. */
.Lunexpected_return:
    movq $3, %rax
    movq $99, %rdi
    int $0x80
    jmp .Lunexpected_return
.size user_entry, .-user_entry

.section .rodata.permissions,"a",@progbits
.align 8
permission_ro_probe:
    .quad 0x524f5f444154415f

.section .data.permissions,"aw",@progbits
.align 8
permission_rw_probe:
    .quad 0x1111222233334444
