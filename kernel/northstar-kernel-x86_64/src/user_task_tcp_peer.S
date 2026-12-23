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
    movq $8089, %rsi
    int $0x80
    cmpq $-111, %rax
    jne peer_fail

    movq $30, %rax
    movq $0xc0000202, %rdi
    movq $8088, %rsi
    int $0x80
    testq %rax, %rax
    jle peer_fail
    movq %rax, %r12

    movq $30, %rax
    movq $0xc0000202, %rdi
    movq $8088, %rsi
    int $0x80
    testq %rax, %rax
    jle peer_fail
    movq %rax, %r13

    movq $31, %rax
    movq %r12, %rdi
    leaq peer_payload_one(%rip), %rsi
    movq $(peer_payload_one_end-peer_payload_one), %rdx
    int $0x80
    cmpq $(peer_payload_one_end-peer_payload_one), %rax
    jne peer_fail

    movq $31, %rax
    movq %r13, %rdi
    leaq peer_payload_two(%rip), %rsi
    movq $(peer_payload_two_end-peer_payload_two), %rdx
    int $0x80
    cmpq $(peer_payload_two_end-peer_payload_two), %rax
    jne peer_fail

    movq $77, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    jne peer_fail
    movq $77, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne peer_fail

    movq $78, %rax
    movq %r12, %rdi
    leaq peer_receive_one(%rip), %rsi
    movq $(peer_receive_one_end-peer_receive_one), %rdx
    int $0x80
    cmpq $(peer_payload_one_end-peer_payload_one), %rax
    jne peer_fail
    leaq peer_payload_one(%rip), %rsi
    leaq peer_receive_one(%rip), %rdi
    movq $(peer_payload_one_end-peer_payload_one), %rcx
    repe cmpsb
    jne peer_fail

    movq $78, %rax
    movq %r13, %rdi
    leaq peer_receive_two(%rip), %rsi
    movq $512, %rdx
    int $0x80
    cmpq $(peer_payload_two_end-peer_payload_two), %rax
    jne peer_fail
    leaq peer_payload_two(%rip), %rsi
    leaq peer_receive_two(%rip), %rdi
    movq $(peer_payload_two_end-peer_payload_two), %rcx
    repe cmpsb
    jne peer_fail

    movq $33, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    jne peer_fail
    movq $33, %rax
    movq %r13, %rdi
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
    movq $96, %rdi
    int $0x80
    ud2

.section .rodata,"a",@progbits
peer_start_marker:
    .ascii "NORTHSTAR_CPL3_TCP_PEER_START\r\n"
.set peer_start_marker_len, . - peer_start_marker
peer_success_marker:
    .ascii "NORTHSTAR_CPL3_TCP_PEER_SUCCESS refusal=1 slot_recovered=1 connect=2 concurrent_slots=2 echo_verified=2 stream_8192=1 close=2\r\n"
.set peer_success_marker_len, . - peer_success_marker
peer_fail_marker:
    .ascii "NORTHSTAR_CPL3_TCP_PEER_FAIL\r\n"
.set peer_fail_marker_len, . - peer_fail_marker
peer_payload_one:
    .fill 8192, 1, 0x5a
peer_payload_one_end:
peer_payload_two:
    .ascii "Northstar CPL3 client stream two."
peer_payload_two_end:

.section .bss,"aw",@nobits
.align 16
peer_receive_one:
    .skip 8192
peer_receive_one_end:
peer_receive_two:
    .skip 512
