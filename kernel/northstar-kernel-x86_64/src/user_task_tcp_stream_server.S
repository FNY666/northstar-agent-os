.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    cld
    leaq server_start_marker(%rip), %rdi
    movq $server_start_marker_len, %rsi
    movq $16, %rax
    int $0x80

    movq $34, %rax
    xorq %rdi, %rdi
    movq $8088, %rsi
    int $0x80
    testq %rax, %rax
    jle server_fail
    movq %rax, %r12

    movq $35, %rax
    movq %r12, %rdi
    movq $1, %rsi
    int $0x80
    testq %rax, %rax
    jne server_fail

    movq $36, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    jle server_fail
    movq %rax, %r13

    leaq server_wait_marker(%rip), %rdi
    movq $server_wait_marker_len, %rsi
    movq $16, %rax
    int $0x80
    movq $78, %rax
    movq %r13, %rdi
    leaq server_initial_receive(%rip), %rsi
    movq $8192, %rdx
    int $0x80
    cmpq $8192, %rax
    jne server_fail
    leaq server_initial_expected(%rip), %rsi
    leaq server_initial_receive(%rip), %rdi
    movq $8192, %rcx
    repe cmpsb
    jne server_fail

    leaq server_drained_marker(%rip), %rdi
    movq $server_drained_marker_len, %rsi
    movq $16, %rax
    int $0x80

    movq $32, %rax
    movq %r13, %rdi
    leaq server_extra_receive(%rip), %rsi
    movq $64, %rdx
    int $0x80
    cmpq $64, %rax
    jne server_fail
    leaq server_extra_expected(%rip), %rsi
    leaq server_extra_receive(%rip), %rdi
    movq $64, %rcx
    repe cmpsb
    jne server_fail

    leaq server_extra_marker(%rip), %rdi
    movq $server_extra_marker_len, %rsi
    movq $16, %rax
    int $0x80

    leaq server_normal_recv_marker(%rip), %rdi
    movq $server_normal_recv_marker_len, %rsi
    movq $16, %rax
    int $0x80
    movq $31, %rax
    movq %r13, %rdi
    leaq server_reply_payload(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $1, %rax
    jne server_fail

    movq $77, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne server_fail
    movq $33, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne server_fail

    movq $37, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    jne server_fail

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
    movq $93, %rdi
    int $0x80
    ud2

.section .rodata,"a",@progbits
server_start_marker:
    .ascii "NORTHSTAR_CPL3_TCP_STREAM_SERVER_START\r\n"
.set server_start_marker_len, . - server_start_marker
server_wait_marker:
    .ascii "NORTHSTAR_CPL3_TCP_STREAM_SERVER_WAIT bytes=8192\r\n"
.set server_wait_marker_len, . - server_wait_marker
server_drained_marker:
    .ascii "NORTHSTAR_CPL3_TCP_STREAM_SERVER_DRAINED bytes=8192 payload_verified=1\r\n"
.set server_drained_marker_len, . - server_drained_marker
server_extra_marker:
    .ascii "NORTHSTAR_CPL3_TCP_STREAM_SERVER_EXTRA bytes=64 payload_verified=1\r\n"
.set server_extra_marker_len, . - server_extra_marker
server_normal_recv_marker:
    .ascii "NORTHSTAR_CPL3_TCP_STREAM_SERVER_NORMAL_RECV bytes=64 before_peer_fin=1\r\n"
.set server_normal_recv_marker_len, . - server_normal_recv_marker
server_success_marker:
    .ascii "NORTHSTAR_CPL3_TCP_STREAM_SERVER_SUCCESS bytes_before_read=8192 extra_bytes=64 window_reopened=1 payload_verified=1 fin_after_data=1\r\n"
.set server_success_marker_len, . - server_success_marker
server_fail_marker:
    .ascii "NORTHSTAR_CPL3_TCP_STREAM_SERVER_FAIL\r\n"
.set server_fail_marker_len, . - server_fail_marker
server_initial_expected:
    .fill 8192, 1, 0x5a
server_extra_expected:
    .fill 64, 1, 0x42
server_reply_payload:
    .ascii "K"

.section .bss,"aw",@nobits
.align 16
server_initial_receive:
    .skip 8192
server_extra_receive:
    .skip 64
