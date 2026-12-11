.section .user_images,"ax",@progbits
.align 16
.globl user_b_image_start
.globl user_b_image_end
.type user_b_image_start,@function
user_b_image_start:
    /* Task B also stays in CPL3 CPU work until timer-driven scheduling resumes it. */
    movq $1, %rax
    movq $2, %rdi
    int $0x80

    movq $80000000, %rcx
1:
    decq %rcx
    jnz 1b

    movq $1, %rax
    movq $7, %rdi
    int $0x80

    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
2:
    jmp 2b
user_b_image_end:
