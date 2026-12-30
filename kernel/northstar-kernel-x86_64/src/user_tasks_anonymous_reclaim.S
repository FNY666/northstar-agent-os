.section .user_images,"ax",@progbits
.align 16
.globl user_b_image_start
.globl user_b_image_end
.type user_b_image_start,@function
user_b_image_start:
    movq $1, %rax
    movq $2, %rdi
    int $0x80
.Lanon_receive:
    movq $6, %rax
    int $0x80
    cmpq $-12, %rax
    je .Lanon_receive
    movabsq $0x5245434c41494d, %rbx
    cmpq %rbx, %rax
    jne user_b_anon_reclaim_fail

    /* Same VA as task A: first touch in this CR3 must be private zero-fill. */
    movq $9, %rax
    movabsq $0x401ee000, %rdi
    int $0x80
    movabsq $0x401ee000, %rbx
    cmpq %rbx, %rax
    jne user_b_anon_reclaim_fail
    movabsq $0x401ed000, %r12
    movq (%r12), %rax
    testq %rax, %rax
    jne user_b_anon_reclaim_fail
    movabsq $0xb0b0b0b0c0c0c0c0, %rax
    movq %rax, (%r12)
    cmpq %rax, (%r12)
    jne user_b_anon_reclaim_fail
    movq $1, %rax
    movq $60, %rdi
    int $0x80
    testq %rax, %rax
    jne user_b_anon_reclaim_fail
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
.Lb_halt:
    jmp .Lb_halt
user_b_anon_reclaim_fail:
    movq $3, %rax
    movq $78, %rdi
    int $0x80
    jmp user_b_anon_reclaim_fail
user_b_image_end:
