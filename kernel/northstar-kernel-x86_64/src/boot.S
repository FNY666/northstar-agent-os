.section .text.boot,"ax"
.code16
.global _start
.type _start,@function
_start:
    cli
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw $0x9000, %ax
    movw %ax, %ss
    movw $0xfff0, %sp

    lgdt gdt_descriptor
    movl %cr0, %eax
    orl $0x1, %eax
    movl %eax, %cr0
    /* 32-bit far jump from real mode into the protected-mode code segment. */
    .byte 0x66, 0xea
    .long protected_mode_entry
    .word 0x08

.code32
protected_mode_entry:
    movw $0x00e9, %dx
    movb $'C', %al
    outb %al, %dx
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movl $0x90000, %esp

    /* Clear the kernel's complete BSS, including the page tables below. */
    movl $__bss_start, %edi
    movl $__bss_end, %ecx
    subl %edi, %ecx
    shrl $2, %ecx
    xorl %eax, %eax
    rep stosl

    /* Identity-map the first GiB with 2 MiB pages. */
    movl $__pdpt, %eax
    orl $0x3, %eax
    movl %eax, __pml4
    movl $__pd, %eax
    orl $0x3, %eax
    movl %eax, __pdpt
    movl $__pd, %edi
    movl $0x83, %eax
    movl $512, %ecx
1:
    movl %eax, 0(%edi)
    movl $0, 4(%edi)
    addl $0x200000, %eax
    addl $8, %edi
    loop 1b

    movl %cr4, %eax
    orl $0x20, %eax              /* CR4.PAE */
    movl %eax, %cr4
    movl $__pml4, %eax
    movl %eax, %cr3

    movl $0xc0000080, %ecx       /* IA32_EFER */
    rdmsr
    orl $0x100, %eax             /* EFER.LME */
    wrmsr

    movl %cr0, %eax
    orl $0x80000000, %eax         /* CR0.PG */
    movl %eax, %cr0
    /* A far jump reloads CS with the 64-bit code descriptor. */
    .byte 0xea
    .long long_mode_entry
    .word 0x18

.code64
long_mode_entry:
    movw $0x00e9, %dx
    movb $'D', %al
    outb %al, %dx
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movq $0x90000, %rsp
    andq $-16, %rsp
    call kernel_main
2:
    cli
    hlt
    jmp 2b

.align 8
gdt_start:
    .quad 0x0000000000000000
    .quad 0x00cf9a000000ffff       /* 32-bit code, selector 0x08 */
    .quad 0x00cf92000000ffff       /* flat data, selector 0x10 */
    .quad 0x00af9a000000ffff       /* 64-bit code, selector 0x18 */
gdt_end:
gdt_descriptor:
    .word gdt_end - gdt_start - 1
    .long gdt_start

.section .bss,"aw",@nobits
.align 4096
.global __pml4
__pml4:
    .skip 4096
.global __pdpt
__pdpt:
    .skip 4096
.global __pd
__pd:
    .skip 4096
