.section .user_images,"ax",@progbits
.align 16
.globl user_b_image_start
.globl user_b_image_end
.type user_b_image_start,@function
user_b_image_start:
    /* Root-owned task 3 maps the same VA as task 2 under its private CR3. */
    movq $20, %rax
    movabsq $0x40200000, %rdi
    movq $8192, %rsi
    int $0x80
    movabsq $0x40200000, %r12
    cmpq %r12, %rax
    jne user_b_mmap_fail
    movq (%r12), %rax
    testq %rax, %rax
    jne user_b_mmap_fail
    movabsq $0x40201000, %r13
    movq (%r13), %rax
    testq %rax, %rax
    jne user_b_mmap_fail
    movabsq $0xbbbbccccddddeeee, %rax
    movq %rax, (%r12)
    cmpq %rax, (%r12)
    jne user_b_mmap_fail
    movabsq $0x1234567890abcdef, %rax
    movq %rax, (%r13)
    cmpq %rax, (%r13)
    jne user_b_mmap_fail

    /* marker 43 proves private, root-owned pages at the same virtual addresses. */
    movq $1, %rax
    movq $43, %rdi
    int $0x80
    testq %rax, %rax
    jne user_b_mmap_fail
    movq $21, %rax
    movq %r12, %rdi
    movq $8192, %rsi
    int $0x80
    testq %rax, %rax
    jne user_b_mmap_fail
    movq $1, %rax
    movq $44, %rdi
    int $0x80
    testq %rax, %rax
    jne user_b_mmap_fail

    /* marker 2: task B is a separately scheduled CPL3 image. */
    movq $1, %rax
    movq $2, %rdi
    int $0x80

.Lreceive_message:
    /* An empty receive blocks in the kernel; after wakeup, retry the syscall. */
    movq $6, %rax
    int $0x80
    cmpq $-12, %rax
    je .Lreceive_message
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
user_b_mmap_fail:
    movq $3, %rax
    movq $99, %rdi
    int $0x80
1:
    jmp 1b
user_b_image_end:
