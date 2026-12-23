.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    cld
    leaq persist_start_marker(%rip), %rdi
    movq $persist_start_marker_len, %rsi
    movq $16, %rax
    int $0x80

    movq $30, %rax
    movq $0xc0000202, %rdi
    movq $8088, %rsi
    int $0x80
    testq %rax, %rax
    jle persist_fail
    movq %rax, %r12

    movq $31, %rax
    movq %r12, %rdi
    leaq persist_payload(%rip), %rsi
    movq $(persist_payload_end-persist_payload), %rdx
    int $0x80
    cmpq $-104, %rax
    jne persist_fail

    leaq persist_success_marker(%rip), %rdi
    movq $persist_success_marker_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
    ud2

persist_fail:
    leaq persist_fail_marker(%rip), %rdi
    movq $persist_fail_marker_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    movq $99, %rdi
    int $0x80
    ud2

.section .rodata,"a",@progbits
persist_start_marker:
    .ascii "NORTHSTAR_CPL3_TCP_PERSIST_START\r\n"
.set persist_start_marker_len, . - persist_start_marker
persist_success_marker:
    .ascii "NORTHSTAR_CPL3_TCP_PERSIST_RESET_OK send_513=1 receiver_capacity=512 reset_errno=104\r\n"
.set persist_success_marker_len, . - persist_success_marker
persist_fail_marker:
    .ascii "NORTHSTAR_CPL3_TCP_PERSIST_FAIL\r\n"
.set persist_fail_marker_len, . - persist_fail_marker

.section .bss,"aw",@nobits
.align 16
persist_payload:
    .skip 513
persist_payload_end:
