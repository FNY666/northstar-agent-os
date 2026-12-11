.section .user_images,"ax",@progbits
.align 16
.globl user_a_image_start
.globl user_a_image_end
.type user_a_image_start,@function
user_a_image_start:
    /* report marker 1: task A executed after a real iretq to CPL3 */
    movq $1, %rax
    movq $1, %rdi
    int $0x80

    /* Ask to terminate task B. Kernel identity is the scheduler's current task. */
    movq $4, %rax
    movq $3, %rdi
    movq $77, %rsi
    int $0x80
    cmpq $-2, %rax             /* PermissionDenied must cross the ABI boundary */
    jne user_a_unexpected_return

    /* report marker 3: the denied escalation syscall returned to ring 3 */
    movq $1, %rax
    movq $3, %rdi
    int $0x80

    /* Cooperative yield; task B must run before task A resumes. */
    movq $2, %rax
    int $0x80

    /* Task A has no user mapping at B's private virtual address. Expect #PF. */
    movabsq $0x40003000, %rbx
    movb $0x42, (%rbx)

user_a_unexpected_return:
    movq $3, %rax
    movq $77, %rdi
    int $0x80
    jmp user_a_unexpected_return
user_a_image_end:

.align 16
.globl user_b_image_start
.globl user_b_image_end
.type user_b_image_start,@function
user_b_image_start:
    /* report marker 2: task B is a separately scheduled CPL3 image */
    movq $1, %rax
    movq $2, %rdi
    int $0x80

    movq $2, %rax
    int $0x80

    /* B owns this user page; A's address space deliberately has no such PTE. */
    movabsq $0x40003000, %rbx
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
