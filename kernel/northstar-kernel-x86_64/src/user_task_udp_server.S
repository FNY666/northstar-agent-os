.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    cld
    leaq server_start_marker(%rip), %rdi
    movq $server_start_marker_len, %rsi
    movq $16, %rax
    int $0x80

    movq $38, %rax
    int $0x80
    testq %rax, %rax
    jle server_fail
    movq %rax, %r12

    # Port zero and a non-local address are rejected before binding.
    movq $39, %rax
    movq %r12, %rdi
    xorq %rsi, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $-22, %rax
    jne server_fail
    movq $39, %rax
    movq %r12, %rdi
    movq $0xc0000263, %rsi
    movq $9000, %rdx
    int $0x80
    cmpq $-99, %rax
    jne server_fail
    movq $39, %rax
    movq %r12, %rdi
    xorq %rsi, %rsi
    movq $9000, %rdx
    int $0x80
    testq %rax, %rax
    jne server_fail
    movq $39, %rax
    movq %r12, %rdi
    xorq %rsi, %rsi
    movq $9001, %rdx
    int $0x80
    cmpq $-22, %rax
    jne server_fail
    movq $40, %rax
    movq %r12, %rdi
    xorq %rsi, %rsi
    movq $9001, %rdx
    leaq server_text(%rip), %r10
    movq $1, %r8
    int $0x80
    cmpq $-22, %rax
    jne server_fail
    movq $40, %rax
    movq %r12, %rdi
    movq $0xc0000201, %rsi
    xorq %rdx, %rdx
    leaq server_text(%rip), %r10
    movq $1, %r8
    int $0x80
    cmpq $-22, %rax
    jne server_fail
    movq $40, %rax
    movq %r12, %rdi
    movq $0xe0000001, %rsi
    movq $9001, %rdx
    leaq server_text(%rip), %r10
    movq $1, %r8
    int $0x80
    cmpq $-22, %rax
    jne server_fail

    # A second kernel slot proves fixed capacity and duplicate-port rejection.
    movq $38, %rax
    int $0x80
    testq %rax, %rax
    jle server_fail
    movq %rax, %r13
    movq $39, %rax
    movq %r13, %rdi
    xorq %rsi, %rsi
    movq $9000, %rdx
    int $0x80
    cmpq $-98, %rax
    jne server_fail
    movq $39, %rax
    movq %r13, %rdi
    xorq %rsi, %rsi
    movq $9002, %rdx
    int $0x80
    testq %rax, %rax
    jne server_fail
    movq $38, %rax
    int $0x80
    cmpq $-24, %rax
    jne server_fail
    movq $41, %rax
    movq %r12, %rdi
    leaq server_receive(%rip), %rsi
    xorq %rdx, %rdx
    leaq server_source_ip(%rip), %r10
    leaq server_source_port(%rip), %r8
    int $0x80
    cmpq $-22, %rax
    jne server_fail

    # Forged handles, bad user pointers and lengths are rejected safely.
    movq $42, %rax
    movabsq $0xdeadbeef, %rdi
    int $0x80
    cmpq $-9, %rax
    jne server_fail
    movq $40, %rax
    movabsq $0xdeadbeef, %rdi
    movq $0xc0000201, %rsi
    movq $9001, %rdx
    leaq server_text(%rip), %r10
    movq $1, %r8
    int $0x80
    cmpq $-9, %rax
    jne server_fail
    movq $41, %rax
    movabsq $0xdeadbeef, %rdi
    leaq server_receive(%rip), %rsi
    movq $8, %rdx
    leaq server_source_ip(%rip), %r10
    leaq server_source_port(%rip), %r8
    int $0x80
    cmpq $-9, %rax
    jne server_fail
    movq $40, %rax
    movq %r12, %rdi
    movq $0xc0000201, %rsi
    movq $9001, %rdx
    movq $0x50000000, %r10
    movq $1, %r8
    int $0x80
    cmpq $-14, %rax
    jne server_fail
    movq $41, %rax
    movq %r12, %rdi
    movq $0x50000000, %rsi
    movq $4, %rdx
    leaq server_source_ip(%rip), %r10
    leaq server_source_port(%rip), %r8
    int $0x80
    cmpq $-14, %rax
    jne server_fail
    movq $41, %rax
    movq %r12, %rdi
    leaq server_receive(%rip), %rsi
    movq $4, %rdx
    movq $0x50000000, %r10
    leaq server_source_port(%rip), %r8
    int $0x80
    cmpq $-14, %rax
    jne server_fail
    movq $40, %rax
    movq %r12, %rdi
    movq $0xc0000201, %rsi
    movq $9001, %rdx
    leaq server_boundary_tx(%rip), %r10
    movq $513, %r8
    int $0x80
    cmpq $-90, %rax
    jne server_fail

    # Spawn a non-root child with the parent's live handle in its argument.
    movq %r12, %r15
    leaq parent_handle_argument+15(%rip), %rdi
    leaq hex_digits(%rip), %rbx
    movq $16, %rcx
server_format_handle:
    movq %r15, %rax
    andq $15, %rax
    movb (%rbx,%rax), %al
    movb %al, (%rdi)
    shrq $4, %r15
    decq %rdi
    loop server_format_handle
    movq $13, %rax
    leaq udp_child_path(%rip), %rdi
    leaq parent_handle_argument(%rip), %rsi
    movq $16, %rdx
    int $0x80
    testq %rax, %rax
    jle server_fail
    movq %rax, %r14
    movq $14, %rax
    movq %r14, %rdi
    int $0x80
    testq %rax, %rax
    jne server_fail

    leaq server_ready_marker(%rip), %rdi
    movq $server_ready_marker_len, %rsi
    movq $16, %rax
    int $0x80

    # Empty datagrams return length zero with source metadata and remain successful.
    movq $41, %rax
    movq %r12, %rdi
    leaq server_receive(%rip), %rsi
    movq $512, %rdx
    leaq server_source_ip(%rip), %r10
    leaq server_source_port(%rip), %r8
    int $0x80
    testq %rax, %rax
    jne server_fail
    cmpl $0xc0000201, server_source_ip(%rip)
    jne server_fail
    cmpw $9001, server_source_port(%rip)
    jne server_fail
    movq $40, %rax
    movq %r12, %rdi
    movq $0xc0000201, %rsi
    movq $9001, %rdx
    leaq server_empty_ack(%rip), %r10
    movq $1, %r8
    int $0x80
    cmpq $1, %rax
    jne server_fail

    # Consume an oversized datagram atomically: no payload or source prefix is copied.
    movl $0x11223344, server_source_ip(%rip)
    movw $0x5566, server_source_port(%rip)
    movq $41, %rax
    movq %r12, %rdi
    leaq server_receive(%rip), %rsi
    movq $4, %rdx
    leaq server_source_ip(%rip), %r10
    leaq server_source_port(%rip), %r8
    int $0x80
    cmpq $-90, %rax
    jne server_fail
    cmpl $0x11223344, server_source_ip(%rip)
    jne server_fail
    cmpw $0x5566, server_source_port(%rip)
    jne server_fail
    movq $40, %rax
    movq %r12, %rdi
    movq $0xc0000201, %rsi
    movq $9001, %rdx
    leaq server_truncated_reply(%rip), %r10
    movq $8, %r8
    int $0x80
    cmpq $8, %rax
    jne server_fail

    # Receive and echo a binary datagram; verify peer address and source port.
    movq $41, %rax
    movq %r12, %rdi
    leaq server_receive(%rip), %rsi
    movq $512, %rdx
    leaq server_source_ip(%rip), %r10
    leaq server_source_port(%rip), %r8
    int $0x80
    cmpq $8, %rax
    jne server_fail
    cmpl $0xc0000201, server_source_ip(%rip)
    jne server_fail
    cmpw $9001, server_source_port(%rip)
    jne server_fail
    leaq server_binary_expected(%rip), %rsi
    leaq server_receive(%rip), %rdi
    movq $8, %rcx
    repe cmpsb
    jne server_fail
    movq $40, %rax
    movq %r12, %rdi
    movq $0xc0000201, %rsi
    movq $9001, %rdx
    leaq server_binary_reply(%rip), %r10
    movq $8, %r8
    int $0x80
    cmpq $8, %rax
    jne server_fail

    # The full supported datagram size is 512 bytes and binary-safe.
    movq $41, %rax
    movq %r12, %rdi
    leaq server_boundary_rx(%rip), %rsi
    movq $512, %rdx
    leaq server_source_ip(%rip), %r10
    leaq server_source_port(%rip), %r8
    int $0x80
    cmpq $512, %rax
    jne server_fail
    cmpl $0xc0000201, server_source_ip(%rip)
    jne server_fail
    cmpw $9001, server_source_port(%rip)
    jne server_fail
    leaq server_boundary_rx(%rip), %rsi
    movq $512, %rcx
server_check_boundary:
    cmpb $'Z', (%rsi)
    jne server_fail
    incq %rsi
    loop server_check_boundary
    movq $40, %rax
    movq %r12, %rdi
    movq $0xc0000201, %rsi
    movq $9001, %rdx
    leaq server_boundary_rx(%rip), %r10
    movq $512, %r8
    int $0x80
    cmpq $512, %rax
    jne server_fail

    # The empty queue has a finite receive timeout.
    movq $41, %rax
    movq %r12, %rdi
    leaq server_receive(%rip), %rsi
    movq $512, %rdx
    leaq server_source_ip(%rip), %r10
    leaq server_source_port(%rip), %r8
    int $0x80
    cmpq $-110, %rax
    jne server_fail

    movq $42, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne server_fail
    movq $42, %rax
    movq %r13, %rdi
    int $0x80
    cmpq $-9, %rax
    jne server_fail
    movq $38, %rax
    int $0x80
    testq %rax, %rax
    jle server_fail
    cmpq %r13, %rax
    je server_fail
    movq %rax, %r13
    leaq server_success_marker(%rip), %rdi
    movq $server_success_marker_len, %rsi
    movq $16, %rax
    int $0x80
    # Leave the reopened second socket open: task-exit cleanup must release it.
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
hex_digits:
    .ascii "0123456789abcdef"
udp_child_path:
    .asciz "UDPCHILD.ELF"
server_start_marker:
    .ascii "NORTHSTAR_CPL3_UDP_SERVER_START\r\n"
.set server_start_marker_len, . - server_start_marker
server_ready_marker:
    .ascii "NORTHSTAR_CPL3_UDP_SERVER_READY\r\n"
.set server_ready_marker_len, . - server_ready_marker
server_success_marker:
    .ascii "NORTHSTAR_CPL3_UDP_SERVER_SUCCESS root_cpl3=1 bind_checks=1 invalid_destination=1 full=1 binary=1 source_metadata=1 truncation=1 zero_length=1 repeated_recv=1 timeout=1 child_nonroot=1 stale_handle=1 exit_cleanup=1 boundary=512\r\n"
.set server_success_marker_len, . - server_success_marker
server_fail_marker:
    .ascii "NORTHSTAR_CPL3_UDP_SERVER_FAIL\r\n"
.set server_fail_marker_len, . - server_fail_marker
server_empty_ack:
    .ascii "A"
server_truncated_reply:
    .ascii "TOO-LONG"
server_binary_expected:
    .byte 0x42,0x00,0x49,0xff,0x4e,0x00,0x52,0x59
server_binary_reply:
    .byte 0x52,0x00,0x50,0xff,0x4c,0x59,0x21,0x00
server_text:
    .ascii "T"
.section .data,"aw",@progbits
.align 8
parent_handle_argument:
    .ascii "0000000000000000"
.section .bss,"aw",@nobits
.align 16
server_receive:
    .skip 512
server_boundary_tx:
    .skip 512
server_boundary_rx:
    .skip 512
.align 8
server_source_ip:
    .skip 4
server_source_port:
    .skip 2
