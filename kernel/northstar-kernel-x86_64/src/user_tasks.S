.section .user_images,"ax",@progbits
.align 16
.globl user_b_image_start
.globl user_b_image_end
.type user_b_image_start,@function
user_b_image_start:
    /* report marker 2: task B is a separately scheduled CPL3 image */
    movq $1, %rax
    movq $2, %rdi
    int $0x80

.Lreceive_message:
    /* Receive is nonblocking; yield and retry if task A has not sent yet. */
    movq $6, %rax
    int $0x80
    cmpq $-12, %rax
    je .Lwait_for_message
    movabsq $0x0123456789abcdef, %rbx
    cmpq %rbx, %rax
    jne user_b_unexpected_return
    cmpq $2, %rdx
    jne user_b_unexpected_return
    cmpq $1, %rcx
    jne user_b_unexpected_return
    movq $1, %rax
    movq $11, %rdi
    int $0x80

    jmp .Lmessage_received
.Lwait_for_message:
    movq $2, %rax
    int $0x80
    jmp .Lreceive_message
.Lmessage_received:
    movq $2, %rax
    int $0x80

    /* B owns this user page; A's address space deliberately has no such PTE. */
    movabsq $0x401fe000, %rbx
    movb $0x42, (%rbx)

    /* report marker 4: B's private page was writable in B's address space */
    movq $1, %rax
    movq $4, %rdi
    int $0x80

    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80

user_b_unexpected_return:
    jmp user_b_unexpected_return
user_b_image_end:
