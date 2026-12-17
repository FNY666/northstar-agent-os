.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    cld
    leaq peer_start_marker(%rip), %rdi
    movq $peer_start_marker_len, %rsi
    movq $16, %rax
    int $0x80

    movq $38, %rax
    int $0x80
    testq %rax, %rax
    jle peer_fail
    movq %rax, %r12
    movq $39, %rax
    movq %r12, %rdi
    xorq %rsi, %rsi
    movq $9001, %rdx
    int $0x80
    testq %rax, %rax
    jne peer_fail

    # A second live handle fills the fixed table; duplicate bind is rejected.
    movq $38, %rax
    int $0x80
    testq %rax, %rax
    jle peer_fail
    movq %rax, %r13
    movq %r13, %r15
    movq $39, %rax
    movq %r13, %rdi
    xorq %rsi, %rsi
    movq $9001, %rdx
    int $0x80
    cmpq $-98, %rax
    jne peer_fail
    movq $39, %rax
    movq %r13, %rdi
    xorq %rsi, %rsi
    movq $9002, %rdx
    int $0x80
    testq %rax, %rax
    jne peer_fail
    movq $38, %rax
    int $0x80
    cmpq $-24, %rax
    jne peer_fail
    movq $42, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne peer_fail
    movq $39, %rax
    movq %r15, %rdi
    xorq %rsi, %rsi
    movq $9010, %rdx
    int $0x80
    cmpq $-9, %rax
    jne peer_fail
    movq $38, %rax
    int $0x80
    testq %rax, %rax
    jle peer_fail
    cmpq %r15, %rax
    je peer_fail
    movq %rax, %r13
    movq $38, %rax
    int $0x80
    cmpq $-24, %rax
    jne peer_fail

    # Forged handles, invalid pointers, and invalid lengths never reach DMA buffers.
    movq $42, %rax
    movabsq $0xdeadbeef, %rdi
    int $0x80
    cmpq $-9, %rax
    jne peer_fail
    movq $40, %rax
    movq %r12, %rdi
    movq $0xc0000202, %rsi
    movq $9000, %rdx
    leaq peer_binary_payload(%rip), %r10
    movq $513, %r8
    int $0x80
    cmpq $-90, %rax
    jne peer_fail
    movq $40, %rax
    movq %r12, %rdi
    movq $0xc0000202, %rsi
    movq $9000, %rdx
    movq $0x50000000, %r10
    movq $1, %r8
    int $0x80
    cmpq $-14, %rax
    jne peer_fail
    movq $41, %rax
    movq %r12, %rdi
    movq $0x50000000, %rsi
    movq $4, %rdx
    leaq peer_source_ip(%rip), %r10
    leaq peer_source_port(%rip), %r8
    int $0x80
    cmpq $-14, %rax
    jne peer_fail
    movq $41, %rax
    movq %r12, %rdi
    leaq peer_receive(%rip), %rsi
    movq $4, %rdx
    movq $0x50000000, %r10
    leaq peer_source_port(%rip), %r8
    int $0x80
    cmpq $-14, %rax
    jne peer_fail
    movq $41, %rax
    movq %r12, %rdi
    leaq peer_receive(%rip), %rsi
    movq $513, %rdx
    leaq peer_source_ip(%rip), %r10
    leaq peer_source_port(%rip), %r8
    int $0x80
    cmpq $-90, %rax
    jne peer_fail

    # Send an empty datagram, then verify its reply's source metadata.
    movq $40, %rax
    movq %r12, %rdi
    movq $0xc0000202, %rsi
    movq $9000, %rdx
    xorq %r10, %r10
    xorq %r8, %r8
    int $0x80
    testq %rax, %rax
    jne peer_fail
    movq $41, %rax
    movq %r12, %rdi
    leaq peer_receive(%rip), %rsi
    movq $4, %rdx
    leaq peer_source_ip(%rip), %r10
    leaq peer_source_port(%rip), %r8
    int $0x80
    cmpq $1, %rax
    jne peer_fail
    cmpl $0xc0000202, peer_source_ip(%rip)
    jne peer_fail
    cmpw $9000, peer_source_port(%rip)
    jne peer_fail
    cmpb $'A', peer_receive(%rip)
    jne peer_fail

    # The server consumes this datagram with a four-byte buffer, then replies with 8 bytes.
    movq $40, %rax
    movq %r12, %rdi
    movq $0xc0000202, %rsi
    movq $9000, %rdx
    leaq peer_truncate_payload(%rip), %r10
    movq $8, %r8
    int $0x80
    cmpq $8, %rax
    jne peer_fail
    movl $0x11223344, peer_source_ip(%rip)
    movw $0x5566, peer_source_port(%rip)
    movq $41, %rax
    movq %r12, %rdi
    leaq peer_receive(%rip), %rsi
    movq $4, %rdx
    leaq peer_source_ip(%rip), %r10
    leaq peer_source_port(%rip), %r8
    int $0x80
    cmpq $-90, %rax
    jne peer_fail
    cmpl $0x11223344, peer_source_ip(%rip)
    jne peer_fail
    cmpw $0x5566, peer_source_port(%rip)
    jne peer_fail

    # Binary payload and reply include embedded zero bytes and 0xff.
    movq $40, %rax
    movq %r12, %rdi
    movq $0xc0000202, %rsi
    movq $9000, %rdx
    leaq peer_binary_payload(%rip), %r10
    movq $8, %r8
    int $0x80
    cmpq $8, %rax
    jne peer_fail
    movq $41, %rax
    movq %r12, %rdi
    leaq peer_receive(%rip), %rsi
    movq $512, %rdx
    leaq peer_source_ip(%rip), %r10
    leaq peer_source_port(%rip), %r8
    int $0x80
    cmpq $8, %rax
    jne peer_fail
    cmpl $0xc0000202, peer_source_ip(%rip)
    jne peer_fail
    cmpw $9000, peer_source_port(%rip)
    jne peer_fail
    leaq peer_binary_reply(%rip), %rsi
    leaq peer_receive(%rip), %rdi
    movq $8, %rcx
    repe cmpsb
    jne peer_fail

    # Send and receive the full 512-byte boundary datagram.
    movq $40, %rax
    movq %r12, %rdi
    movq $0xc0000202, %rsi
    movq $9000, %rdx
    leaq peer_boundary(%rip), %r10
    movq $512, %r8
    int $0x80
    cmpq $512, %rax
    jne peer_fail
    movq $41, %rax
    movq %r12, %rdi
    leaq peer_receive(%rip), %rsi
    movq $512, %rdx
    leaq peer_source_ip(%rip), %r10
    leaq peer_source_port(%rip), %r8
    int $0x80
    cmpq $512, %rax
    jne peer_fail
    cmpl $0xc0000202, peer_source_ip(%rip)
    jne peer_fail
    cmpw $9000, peer_source_port(%rip)
    jne peer_fail
    leaq peer_boundary(%rip), %rsi
    leaq peer_receive(%rip), %rdi
    movq $512, %rcx
    repe cmpsb
    jne peer_fail

    movq $41, %rax
    movq %r12, %rdi
    leaq peer_receive(%rip), %rsi
    movq $512, %rdx
    leaq peer_source_ip(%rip), %r10
    leaq peer_source_port(%rip), %r8
    int $0x80
    cmpq $-110, %rax
    jne peer_fail

    movq $42, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    jne peer_fail
    movq $42, %rax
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
    .ascii "NORTHSTAR_CPL3_UDP_PEER_START\r\n"
.set peer_start_marker_len, . - peer_start_marker
peer_success_marker:
    .ascii "NORTHSTAR_CPL3_UDP_PEER_SUCCESS root_cpl3=1 full=1 generation=1 invalid_pointer=1 invalid_length=1 binary=1 source_metadata=1 truncation=1 zero_length=1 repeated_recv=1 timeout=1 boundary=512\r\n"
.set peer_success_marker_len, . - peer_success_marker
peer_fail_marker:
    .ascii "NORTHSTAR_CPL3_UDP_PEER_FAIL\r\n"
.set peer_fail_marker_len, . - peer_fail_marker
peer_truncate_payload:
    .ascii "TRUNCATE"
peer_binary_payload:
    .byte 0x42,0x00,0x49,0xff,0x4e,0x00,0x52,0x59
peer_binary_reply:
    .byte 0x52,0x00,0x50,0xff,0x4c,0x59,0x21,0x00
.section .data,"aw",@progbits
.align 16
peer_boundary:
    .fill 512, 1, 0x5a
.section .bss,"aw",@nobits
.align 16
peer_receive:
    .skip 512
.align 8
peer_source_ip:
    .skip 4
peer_source_port:
    .skip 2
