.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    cld
    leaq peer_start_marker(%rip), %rdi
    movq $peer_start_marker_len, %rsi
    movq $16, %rax
    int $0x80

    movq $30, %rax
    movq $0xc0000202, %rdi
    movq $8088, %rsi
    int $0x80
    testq %rax, %rax
    jle peer_fail
    movq %rax, %r12

    movq $31, %rax
    movq %r12, %rdi
    leaq peer_initial_payload(%rip), %rsi
    movq $8192, %rdx
    int $0x80
    cmpq $8192, %rax
    jne peer_fail

    leaq peer_initial_marker(%rip), %rdi
    movq $peer_initial_marker_len, %rsi
    movq $16, %rax
    int $0x80

    movq $31, %rax
    movq %r12, %rdi
    leaq peer_extra_payload(%rip), %rsi
    movq $64, %rdx
    int $0x80
    cmpq $64, %rax
    jne peer_fail

    leaq peer_extra_marker(%rip), %rdi
    movq $peer_extra_marker_len, %rsi
    movq $16, %rax
    int $0x80

    movq $32, %rax
    movq %r12, %rdi
    leaq peer_reply_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $1, %rax
    jne peer_fail
    cmpb $0x4b, peer_reply_buffer(%rip)
    jne peer_fail
    leaq peer_reply_marker(%rip), %rdi
    movq $peer_reply_marker_len, %rsi
    movq $16, %rax
    int $0x80

    movq $77, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    jne peer_fail
    movq $33, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    jne peer_fail

    leaq peer_success_marker(%rip), %rdi
    movq $peer_success_marker_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
    ud2

peer_fail:
    leaq peer_fail_marker(%rip), %rdi
    movq $peer_fail_marker_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    movq $94, %rdi
    int $0x80
    ud2

.section .rodata,"a",@progbits
peer_start_marker:
    .ascii "NORTHSTAR_CPL3_TCP_STREAM_PEER_START\r\n"
.set peer_start_marker_len, . - peer_start_marker
peer_initial_marker:
    .ascii "NORTHSTAR_CPL3_TCP_STREAM_PEER_INITIAL bytes=8192 acknowledged=all\r\n"
.set peer_initial_marker_len, . - peer_initial_marker
peer_extra_marker:
    .ascii "NORTHSTAR_CPL3_TCP_STREAM_PEER_EXTRA bytes=64 acknowledged=all\r\n"
.set peer_extra_marker_len, . - peer_extra_marker
peer_reply_marker:
    .ascii "NORTHSTAR_CPL3_TCP_STREAM_PEER_REPLY bytes=1 before_write_fin=1\r\n"
.set peer_reply_marker_len, . - peer_reply_marker
peer_success_marker:
    .ascii "NORTHSTAR_CPL3_TCP_STREAM_PEER_SUCCESS initial_bytes=8192 extra_bytes=64 shutdown_write=1 close=1\r\n"
.set peer_success_marker_len, . - peer_success_marker
peer_fail_marker:
    .ascii "NORTHSTAR_CPL3_TCP_STREAM_PEER_FAIL\r\n"
.set peer_fail_marker_len, . - peer_fail_marker
peer_initial_payload:
    .fill 8192, 1, 0x5a
peer_extra_payload:
    .fill 64, 1, 0x42

.section .bss,"aw",@nobits
.align 8
peer_reply_buffer:
    .skip 1
