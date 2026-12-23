.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    cld
    cmpq $16, %rsi
    jne child_fail
    movq %rdi, %r13
    movq $16, %rcx
    xorq %r12, %r12
    leaq hex_digits(%rip), %rbx
child_parse_handle:
    movzbl (%r13), %eax
    cmpb $'0', %al
    jb child_parse_alpha
    cmpb $'9', %al
    ja child_parse_alpha
    subb $'0', %al
    jmp child_add_nibble
child_parse_alpha:
    cmpb $'a', %al
    jb child_fail
    cmpb $'f', %al
    ja child_fail
    subb $'a'-10, %al
child_add_nibble:
    shlq $4, %r12
    movzbq %al, %rax
    orq %rax, %r12
    incq %r13
    loop child_parse_handle

    movq $31, %rax
    movq %r12, %rdi
    leaq child_payload(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-9, %rax
    jne child_fail

    movq $30, %rax
    movq $0xc0000202, %rdi
    movq $8088, %rsi
    int $0x80
    testq %rax, %rax
    jle child_fail
    movq %rax, %r12

    movq $31, %rax
    movq %r12, %rdi
    leaq child_payload(%rip), %rsi
    movq $(child_payload_end-child_payload), %rdx
    int $0x80
    cmpq $(child_payload_end-child_payload), %rax
    jne child_fail

    movq $77, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    jne child_fail

    movq $78, %rax
    movq %r12, %rdi
    leaq child_receive_buffer(%rip), %rsi
    movq $8193, %rdx
    int $0x80
    cmpq $-90, %rax
    jne child_fail

    movq $32, %rax
    movq %r12, %rdi
    movq $0x50000000, %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-14, %rax
    jne child_fail

    movq $78, %rax
    movq %r12, %rdi
    leaq child_receive_buffer(%rip), %rsi
    movq $512, %rdx
    int $0x80
    cmpq $(child_payload_end-child_payload), %rax
    jne child_fail
    leaq child_payload(%rip), %rsi
    leaq child_receive_buffer(%rip), %rdi
    movq $(child_payload_end-child_payload), %rcx
    repe cmpsb
    jne child_fail

    leaq child_success_marker(%rip), %rdi
    movq $child_success_marker_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
    ud2

child_fail:
    leaq child_fail_marker(%rip), %rdi
    movq $child_fail_marker_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    movq $98, %rdi
    int $0x80
    ud2

.section .rodata,"a",@progbits
hex_digits:
    .ascii "0123456789abcdef"
child_success_marker:
    .ascii "NORTHSTAR_TCP_USER_API_CHILD_SUCCESS cross_task_handle_denied=1 connect=1 stream_gt_mss=1 wait_all_echo=1 echo_verified=1 exit_cleanup=1\r\n"
.set child_success_marker_len, . - child_success_marker
child_fail_marker:
    .ascii "NORTHSTAR_TCP_USER_API_CHILD_FAIL\r\n"
.set child_fail_marker_len, . - child_fail_marker
child_payload:
    .rept 5
    .ascii "NORTHSTAR-CHILD-SOCKET-abcdef0123456789"
    .endr
child_payload_end:

.section .bss,"aw",@nobits
.align 16
child_receive_buffer:
    .skip 512
