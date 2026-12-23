.section .user_images,"ax",@progbits
.global user_b_image_start
.global user_b_image_end
.type user_b_image_start,@function
user_b_image_start:
    cld
    movq $30, %rax
    movq $0xc0000202, %rdi
    movq $8088, %rsi
    int $0x80
    cmpq $-2, %rax
    jne nonroot_failed

    movq $31, %rax
    movabsq $0x4e53000000000101, %rdi
    movq $0x50000000, %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-2, %rax
    jne nonroot_failed

    movq $32, %rax
    movabsq $0x4e53000000000101, %rdi
    movq $0x50000000, %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-2, %rax
    jne nonroot_failed

    movq $78, %rax
    movabsq $0x4e53000000000101, %rdi
    movq $0x50000000, %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-2, %rax
    jne nonroot_failed

    movq $77, %rax
    movabsq $0x4e53000000000101, %rdi
    int $0x80
    cmpq $-2, %rax
    jne nonroot_failed

    movq $33, %rax
    movabsq $0x4e53000000000101, %rdi
    int $0x80
    cmpq $-2, %rax
    jne nonroot_failed

    movq $34, %rax
    xorq %rdi, %rdi
    movq $8088, %rsi
    int $0x80
    cmpq $-2, %rax
    jne nonroot_failed

    movq $35, %rax
    movabsq $0x4e53000000000180, %rdi
    movq $2, %rsi
    int $0x80
    cmpq $-2, %rax
    jne nonroot_failed

    movq $36, %rax
    movabsq $0x4e53000000000180, %rdi
    int $0x80
    cmpq $-2, %rax
    jne nonroot_failed

    leaq nonroot_denied_marker(%rip), %rdi
    movq $nonroot_denied_marker_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
    ud2

nonroot_failed:
    leaq nonroot_fail_marker(%rip), %rdi
    movq $nonroot_fail_marker_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    movq $91, %rdi
    int $0x80
    ud2

.align 8
nonroot_denied_marker:
    .ascii "NORTHSTAR_TCP_USER_API_NONROOT_DENIED task=3 connect=1 send=1 recv=1 recv_waitall=1 shutdown_write=1 close=1 bind=1 listen=1 accept=1 explicit_principal=1\r\n"
.set nonroot_denied_marker_len, . - nonroot_denied_marker
nonroot_fail_marker:
    .ascii "NORTHSTAR_TCP_USER_API_NONROOT_FAIL\r\n"
.set nonroot_fail_marker_len, . - nonroot_fail_marker
user_b_image_end:
.size user_b_image_start, user_b_image_end-user_b_image_start
