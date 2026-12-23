.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    cld
    leaq root_start_marker(%rip), %rdi
    movq $root_start_marker_len, %rsi
    movq $16, %rax
    int $0x80

    movq $30, %rax
    movq $0xc0000202, %rdi
    movq $8088, %rsi
    int $0x80
    testq %rax, %rax
    jle root_fail
    movq %rax, %r12

    movq $31, %rax
    movq $0xdeadbeef, %rdi
    leaq root_payload(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-9, %rax
    jne root_fail

    movq $77, %rax
    movq $0xdeadbeef, %rdi
    int $0x80
    cmpq $-9, %rax
    jne root_fail

    movq $31, %rax
    movq %r12, %rdi
    leaq root_payload(%rip), %rsi
    movq $8193, %rdx
    int $0x80
    cmpq $-90, %rax
    jne root_fail

    movq $31, %rax
    movq %r12, %rdi
    movq $0x50000000, %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-14, %rax
    jne root_fail

    movq $32, %rax
    movq %r12, %rdi
    movq $0x50000000, %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-14, %rax
    jne root_fail

    movq $32, %rax
    movq %r12, %rdi
    leaq root_receive_buffer(%rip), %rsi
    movq $8193, %rdx
    int $0x80
    cmpq $-90, %rax
    jne root_fail

    movq %r12, %r15
    leaq parent_handle_argument+15(%rip), %rdi
    leaq hex_digits(%rip), %rbx
    movq $16, %rcx
root_format_handle:
    movq %r15, %rax
    andq $15, %rax
    movb (%rbx,%rax), %al
    movb %al, (%rdi)
    shrq $4, %r15
    decq %rdi
    loop root_format_handle

    movq $13, %rax
    leaq tcp_child_path(%rip), %rdi
    leaq parent_handle_argument(%rip), %rsi
    movq $16, %rdx
    int $0x80
    testq %rax, %rax
    jle root_fail
    movq %rax, %r13

    movq $14, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne root_fail

    movq $31, %rax
    movq %r12, %rdi
    leaq root_payload(%rip), %rsi
    movq $(root_payload_end-root_payload), %rdx
    int $0x80
    cmpq $(root_payload_end-root_payload), %rax
    jne root_fail

    movq $77, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    jne root_fail

    movq $78, %rax
    movq %r12, %rdi
    leaq root_receive_buffer(%rip), %rsi
    movq $512, %rdx
    int $0x80
    cmpq $(root_payload_end-root_payload), %rax
    jne root_fail
    leaq root_payload(%rip), %rsi
    leaq root_receive_buffer(%rip), %rdi
    movq $(root_payload_end-root_payload), %rcx
    repe cmpsb
    jne root_fail

    movq $33, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    jne root_fail

    leaq root_success_marker(%rip), %rdi
    movq $root_success_marker_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
    ud2

root_fail:
    leaq root_fail_marker(%rip), %rdi
    movq $root_fail_marker_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    movq $99, %rdi
    int $0x80
    ud2

.section .rodata,"a",@progbits
root_start_marker:
    .ascii "NORTHSTAR_TCP_USER_API_ROOT_START\r\n"
.set root_start_marker_len, . - root_start_marker
root_success_marker:
    .ascii "NORTHSTAR_TCP_USER_API_ROOT_SUCCESS stream_gt_mss=1 invalid_handle=1 invalid_pointer=1 invalid_length=1 child_handle_isolation=1\r\n"
.set root_success_marker_len, . - root_success_marker
root_fail_marker:
    .ascii "NORTHSTAR_TCP_USER_API_ROOT_FAIL\r\n"
.set root_fail_marker_len, . - root_fail_marker
hex_digits:
    .ascii "0123456789abcdef"
tcp_child_path:
    .asciz "TCPCHILD.ELF"
root_payload:
    .rept 6
    .ascii "NORTHSTAR-ROOT-SOCKET-0123456789"
    .endr
root_payload_end:

.section .data,"aw",@progbits
.align 8
parent_handle_argument:
    .ascii "0000000000000000"

.section .bss,"aw",@nobits
.align 16
root_receive_buffer:
    .skip 512
