.section .user_images,"ax",@progbits
.align 16
.globl user_b_image_start
.globl user_b_image_end
.type user_b_image_start,@function
user_b_image_start:
.Lmmap_protection_wait_for_fault:
    /* The kernel rejects this until task A's exact write fault is contained. */
    movq $1, %rax
    movq $15, %rdi
    int $0x80
    testq %rax, %rax
    jz .Lmmap_protection_sibling_completed

    movq $2, %rax
    int $0x80
    jmp .Lmmap_protection_wait_for_fault

.Lmmap_protection_sibling_completed:
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
.Lmmap_protection_halt:
    jmp .Lmmap_protection_halt
user_b_image_end:
.size user_b_image_start, user_b_image_end-user_b_image_start
