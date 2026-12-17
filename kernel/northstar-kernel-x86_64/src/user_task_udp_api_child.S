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

    movq $38, %rax
    int $0x80
    cmpq $-2, %rax
    jne child_fail

    movq $39, %rax
    movq %r12, %rdi
    xorq %rsi, %rsi
    movq $9000, %rdx
    int $0x80
    cmpq $-2, %rax
    jne child_fail

    movq $40, %rax
    movq %r12, %rdi
    movq $0xc0000201, %rsi
    movq $9001, %rdx
    leaq child_payload(%rip), %r10
    movq $1, %r8
    int $0x80
    cmpq $-2, %rax
    jne child_fail

    movq $41, %rax
    movq %r12, %rdi
    leaq child_buffer(%rip), %rsi
    movq $8, %rdx
    leaq child_source_ip(%rip), %r10
    leaq child_source_port(%rip), %r8
    int $0x80
    cmpq $-2, %rax
    jne child_fail

    movq $42, %rax
    movq %r12, %rdi
    int $0x80
    cmpq $-2, %rax
    jne child_fail

    movq $43, %rax
    leaq child_config(%rip), %rdi
    movq $40, %rsi
    int $0x80
    cmpq $-2, %rax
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
    .ascii "NORTHSTAR_CPL3_UDP_CHILD_DENIED open=1 bind=1 sendto=1 recvfrom=1 close=1 config=1 root_task_boundary=1\r\n"
.set child_success_marker_len, . - child_success_marker
child_fail_marker:
    .ascii "NORTHSTAR_CPL3_UDP_NONROOT_FAIL\r\n"
.set child_fail_marker_len, . - child_fail_marker
child_payload:
    .ascii "x"
.section .bss,"aw",@nobits
.align 8
child_buffer:
    .skip 8
child_source_ip:
    .skip 4
child_source_port:
    .skip 2
child_config:
    .skip 40
