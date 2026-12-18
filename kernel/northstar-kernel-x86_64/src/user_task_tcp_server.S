.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    cld
    leaq server_start_marker(%rip), %rdi
    movq $server_start_marker_len, %rsi
    movq $16, %rax
    int $0x80

    # Bind wildcard address on the guest's local TCP port.
    movq $34, %rax
    xorq %rdi, %rdi
    movq $8088, %rsi
    int $0x80
    testq %rax, %rax
    jle server_fail
    movq %rax, %r12

    # Invalid port zero, non-local address, and duplicate bind are rejected.
    movq $34, %rax
    xorq %rdi, %rdi
    xorq %rsi, %rsi
    int $0x80
    cmpq $-22, %rax
    jne server_fail

    movq $34, %rax
    movq $0xc0000263, %rdi
    movq $8088, %rsi
    int $0x80
    cmpq $-99, %rax
    jne server_fail

    movq $34, %rax
    xorq %rdi, %rdi
    movq $8088, %rsi
    int $0x80
    cmpq $-98, %rax
    jne server_fail

    # Invalid backlog and forged listener handles fail before blocking.
    movq $35, %rax
    movq %r12, %rdi
    xorq %rsi, %rsi
    int $0x80
    cmpq $-22, %rax
    jne server_fail

    movq $35, %rax
    movq %r12, %rdi
    movq $3, %rsi
    int $0x80
    cmpq $-22, %rax
    jne server_fail

    movq $36, %rax
    movq %r12, %rdi
    xorq $1, %rdi
    int $0x80
    cmpq $-9, %rax
    jne server_fail

    movq $35, %rax
    movq %r12, %rdi
    movq $2, %rsi
    int $0x80
    testq %rax, %rax
    jne server_fail

    movq $36, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    jle server_fail
    movq %rax, %r13

    movq $36, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    jle server_fail
    movq %rax, %r14

    # First accepted client sends its payload then half-closes; echo it.
    movq $32, %rax
    movq %r13, %rdi
    leaq server_rx_one(%rip), %rsi
    movq $(server_rx_one_end-server_rx_one), %rdx
    int $0x80
    testq %rax, %rax
    jle server_fail
    movq %rax, %r15
    movq $31, %rax
    movq %r13, %rdi
    leaq server_rx_one(%rip), %rsi
    movq %r15, %rdx
    int $0x80
    cmpq %r15, %rax
    jne server_fail
    movq $33, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne server_fail

    # The second stream remains live in the other fixed socket slot.
    movq $32, %rax
    movq %r14, %rdi
    leaq server_rx_two(%rip), %rsi
    movq $512, %rdx
    int $0x80
    testq %rax, %rax
    jle server_fail
    movq %rax, %r15
    movq $31, %rax
    movq %r14, %rdi
    leaq server_rx_two(%rip), %rsi
    movq %r15, %rdx
    int $0x80
    cmpq %r15, %rax
    jne server_fail
    movq $33, %rax
    movq %r14, %rdi
    int $0x80
    testq %rax, %rax
    jne server_fail

    movq $37, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    jne server_fail

    # Leave a second bound listener unclosed so task-exit cleanup is observable.
    movq $34, %rax
    xorq %rdi, %rdi
    movq $8089, %rsi
    int $0x80
    testq %rax, %rax
    jle server_fail

    leaq server_success_marker(%rip), %rdi
    movq $server_success_marker_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
    ud2

server_fail:
    leaq server_fail_marker(%rip), %rdi
    movq $server_fail_marker_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    movq $97, %rdi
    int $0x80
    ud2

.section .rodata,"a",@progbits
server_start_marker:
    .ascii "NORTHSTAR_CPL3_TCP_SERVER_START\r\n"
.set server_start_marker_len, . - server_start_marker
server_success_marker:
    .ascii "NORTHSTAR_CPL3_TCP_SERVER_SUCCESS root_cpl3=1 bind_checks=1 backlog=2 accepted=2 echoed=2 stream_8192=1 listener_close=1 listener_exit_cleanup=1\r\n"
.set server_success_marker_len, . - server_success_marker
server_fail_marker:
    .ascii "NORTHSTAR_CPL3_TCP_SERVER_FAIL\r\n"
.set server_fail_marker_len, . - server_fail_marker

.section .bss,"aw",@nobits
.align 16
server_rx_one:
    .skip 8192
server_rx_one_end:
server_rx_two:
    .skip 512
