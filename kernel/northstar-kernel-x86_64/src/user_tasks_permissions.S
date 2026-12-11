.section .user_images,"ax",@progbits
.align 16
.globl user_b_image_start
.globl user_b_image_end
.type user_b_image_start,@function
user_b_image_start:
    movq $1, %rax
    movq $2, %rdi
    int $0x80
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
.Lhalt:
    jmp .Lhalt
user_b_image_end:
