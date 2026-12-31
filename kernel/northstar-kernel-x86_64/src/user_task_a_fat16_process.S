.include "four_pit.inc"
.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    /* This CPL3 process is still the kernel-bound OS root principal. */
    movq $1, %rax
    movq $1, %rdi
    int $0x80

    /* Raw task-record creation is kernel-owned; executable creation is spawn. */
    movq $8, %rax
    xorq %rdi, %rdi
    movq $100, %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-2, %rax
    jne process_test_fail

    /* A process may wait only for a direct child; unknown IDs stay bounded. */
    movq $14, %rax
    movq $3, %rdi
    int $0x80
    cmpq $-2, %rax
    jne process_test_fail
    testq %rdx, %rdx
    jne process_test_fail
    movq $14, %rax
    movq $99, %rdi
    int $0x80
    cmpq $-3, %rax
    jne process_test_fail
    testq %rdx, %rdx
    jne process_test_fail

    /* 129 bytes exceeds the exact argument block limit of 128. */
    movq $13, %rax
    leaq child_path(%rip), %rdi
    leaq argument_129(%rip), %rsi
    movq $129, %rdx
    int $0x80
    cmpq $-7, %rax
    jne process_test_fail

    /* Missing, malformed, invalid-path and oversized ELF files are rejected. */
    movq $13, %rax
    leaq missing_path(%rip), %rdi
    xorq %rsi, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-2, %rax
    jne process_test_fail

    movq $13, %rax
    leaq broken_path(%rip), %rdi
    xorq %rsi, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-8, %rax
    jne process_test_fail

    movq $13, %rax
    leaq invalid_path(%rip), %rdi
    xorq %rsi, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-22, %rax
    jne process_test_fail

    movq $13, %rax
    leaq oversized_path(%rip), %rdi
    xorq %rsi, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-27, %rax
    jne process_test_fail

    /* Exact 128-byte argument is accepted and copied intact to the child. */
    movq $13, %rax
    leaq child_path(%rip), %rdi
    leaq argument_128(%rip), %rsi
    movq $128, %rdx
    int $0x80
    cmpq $4, %rax
    jne process_test_fail

    /* Four runtime slots: two boot tasks plus two concurrent children. */
    movq $13, %rax
    leaq child_path(%rip), %rdi
    leaq argument_128(%rip), %rsi
    movq $128, %rdx
    int $0x80
    cmpq $5, %rax
    jne process_test_fail

    /* A third child is refused while both child runtime slots are occupied. */
    movq $13, %rax
    leaq child_path(%rip), %rdi
    leaq argument_128(%rip), %rsi
    movq $128, %rdx
    int $0x80
    cmpq $-11, %rax
    jne process_test_fail

    /* The shared OS_ROOT principal cannot send or receive IPC. */
    movq $5, %rax
    movq $4, %rdi
    movq $0x55, %rsi
    int $0x80
    cmpq $-2, %rax
    jne process_test_fail
    movq $6, %rax
    int $0x80
    cmpq $-2, %rax
    jne process_test_fail

    check_pit_context $2
    movq $14, %rax
    movq $4, %rdi
    int $0x80
    cmpq $28, %rax
    jne process_test_fail
    cmpq $4, %rdx
    jne process_test_fail
    movq $14, %rax
    movq $5, %rdi
    int $0x80
    cmpq $28, %rax
    jne process_test_fail

    /* Keep fd 0 open while a child starts with an independent empty table. */
    movq $10, %rax
    leaq probe_path(%rip), %rdi
    int $0x80
    cmpq $0, %rax
    jne process_test_fail
    movabsq $0x401fe000, %r11
    movb $0x41, (%r11)

    movq $13, %rax
    leaq child_path(%rip), %rdi
    leaq probe_argument(%rip), %rsi
    movq $5, %rdx
    int $0x80
    cmpq $6, %rax
    jne process_test_fail
    movq $14, %rax
    movq $6, %rdi
    int $0x80
    testq %rax, %rax
    jne process_test_fail

    /* The child used its own private page and fd 0; neither changed ours. */
    movabsq $0x401fe000, %r11
    cmpb $0x41, (%r11)
    jne process_test_fail
    movq $11, %rax
    xorq %rdi, %rdi
    leaq parent_buffer(%rip), %rsi
    movq $40, %rdx
    int $0x80
    cmpq $40, %rax
    jne process_test_fail
    leaq parent_buffer(%rip), %rdi
    leaq probe_text(%rip), %rsi
    movq $40, %rcx
    cld
    repe cmpsb
    jne process_test_fail
    movq $12, %rax
    xorq %rdi, %rdi
    int $0x80
    testq %rax, %rax
    jne process_test_fail

    /* A faulting child leaves fd 0 open; kernel fault cleanup must close it. */
    movq $13, %rax
    leaq child_path(%rip), %rdi
    leaq fault_argument(%rip), %rsi
    movq $5, %rdx
    int $0x80
    cmpq $7, %rax
    jne process_test_fail
    movq $14, %rax
    movq $7, %rdi
    int $0x80
    testq %rax, %rax
    jz process_test_fail

    /* A slot and all child-owned frames remain reusable after fault+reap. */
    movq $13, %rax
    leaq child_path(%rip), %rdi
    leaq argument_128(%rip), %rsi
    movq $128, %rdx
    int $0x80
    cmpq $8, %rax
    jne process_test_fail
    movq $14, %rax
    movq $8, %rdi
    int $0x80
    cmpq $28, %rax
    jne process_test_fail

    movq $35, %rax
    leaq child_path(%rip), %rdi
    leaq ipc_recv_argument(%rip), %rsi
    movq $2, %rdx
    int $0x80
    cmpq $9, %rax
    jne process_test_fail
    movq $35, %rax
    leaq child_path(%rip), %rdi
    leaq ipc_send_argument(%rip), %rsi
    movq $2, %rdx
    int $0x80
    cmpq $10, %rax
    jne process_test_fail
    /* Wait for child 9 while child 10 becomes CPU-bound. The child exits
       before this 500-tick deadline; the ready parent must not be starved. */
    movq $37, %rax
    movq $9, %rdi
    movq $500, %rsi
    int $0x80
    cmpq $30, %rax
    jne process_test_fail
    cmpq $9, %rdx
    jne process_test_fail
    movq $1, %rax
    movq $97, %rdi
    int $0x80
    testq %rax, %rax
    jne process_test_fail
    movq $14, %rax
    movq $10, %rdi
    int $0x80
    cmpq $31, %rax
    jne process_test_fail

    /* Keep IRQ0 available outside the measured four-slot round robin. */
    movq $1, %rax
    movq $93, %rdi
    int $0x80
    testq %rax, %rax
    jne process_test_fail

    movq $35, %rax
    leaq child_path(%rip), %rdi
    xorq %rsi, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $11, %rax
    jne process_test_fail
    /* Reject a non-child and a 64-bit alias of our live task. */
    movq $37, %rax
    movq $3, %rdi
    xorq %rsi, %rsi
    movq $123, %rdx
    int $0x80
    cmpq $-2, %rax
    jne process_test_fail
    testq %rdx, %rdx
    jne process_test_fail
    movq $37, %rax
    movabsq $0x10000000b, %rdi
    int $0x80
    cmpq $-22, %rax
    jne process_test_fail

    /* Poll, then block while child 11 runs without yielding. */
    movq $37, %rax
    movq $11, %rdi
    xorq %rsi, %rsi
    movq $123, %rdx
    int $0x80
    cmpq $-110, %rax
    jne process_test_fail
    testq %rdx, %rdx
    jne process_test_fail
    /* Simulate PIT ticks deferred during an ATA host wait. The next syscall
       must sync them before arming a fresh three-tick deadline. */
    movq $1, %rax
    movq $95, %rdi
    int $0x80
    testq %rax, %rax
    jne process_test_fail
    movq $37, %rax
    movq $11, %rdi
    movq $3, %rsi
    int $0x80
    cmpq $-110, %rax
    jne process_test_fail
    testq %rdx, %rdx
    jne process_test_fail

    /* Release the test rendezvous only after the timeout reached CPL3. */
    movq $1, %rax
    movq $94, %rdi
    int $0x80
    testq %rax, %rax
    jne process_test_fail
    movq $37, %rax
    movq $11, %rdi
    movq $500, %rsi
    int $0x80
    cmpq $-110, %rax
    jne process_test_fail
    cmpq $11, %rdx
    jne process_test_fail
    movq $14, %rax
    movq $11, %rdi
    int $0x80
    cmpq $-3, %rax             /* cannot reap twice */
    jne process_test_fail

    /* A nested service exits without waiting for its Agent. */
    movq $13, %rax
    leaq child_path(%rip), %rdi
    xorq %rsi, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $12, %rax
    jne process_test_fail
    movq $14, %rax
    movq $12, %rdi
    int $0x80
    cmpq $42, %rax
    jne process_test_fail
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80

process_test_fail:
    movq $3, %rax
    movq $99, %rdi
    int $0x80
1:
    jmp 1b

.section .rodata.process,"a",@progbits
child_path:
    .asciz "CHILD.ELF"
missing_path:
    .asciz "MISSING.ELF"
broken_path:
    .asciz "BROKEN.ELF"
invalid_path:
    .asciz "../CHILD.ELF"
oversized_path:
    .asciz "TOOBIG.ELF"
probe_path:
    .asciz "PROBE.TXT"
probe_text:
    .ascii "Northstar FAT16 read-only ABI probe v1.\n"
ipc_recv_argument:
    .ascii "ir"
ipc_send_argument:
    .ascii "is"
probe_argument:
    .ascii "probe"
fault_argument:
    .ascii "fault"
argument_128:
.rept 128
    .byte 0x41
.endr
argument_129:
.rept 129
    .byte 0x41
.endr

.section .bss.process,"aw",@nobits
.align 16
parent_buffer:
    .skip 64
