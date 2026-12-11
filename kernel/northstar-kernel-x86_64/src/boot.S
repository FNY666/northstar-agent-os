.section .text.boot,"ax"
.code16
.global _start
.type _start,@function
_start:
    cli
    cld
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
    movl $0xA0000, %esp

    /* Preserve the sector-appended external ELF before clearing kernel BSS.
       The boot sector stores its load address at 0x604 and byte count at 0x600. */
    cld
    movzwl 0x0604, %esi
    movl $0x00080000, %edi
    movl 0x0600, %ecx
    rep movsb

    /* Clear all BSS, including boot and per-task page tables. */
    movl $__bss_start, %edi
    movl $__bss_end, %ecx
    subl %edi, %ecx
    shrl $2, %ecx
    xorl %eax, %eax
    cld
    rep stosl

    /* Identity-map the first GiB with supervisor-only 2 MiB pages. */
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
    movq $0xA0000, %rsp
    andq $-16, %rsp
    call kernel_main
2:
    cli
    hlt
    jmp 2b

/*
 * The TSS descriptor is patched by Rust after the BSS has been cleared.
 * Selectors: kernel code=0x18, user data=0x23, user code=0x2b, TSS=0x30.
 */
.align 8
gdt_start:
    .quad 0x0000000000000000
    .quad 0x00cf9a000000ffff       /* 32-bit code, selector 0x08 */
    .quad 0x00cf92000000ffff       /* flat data, selector 0x10 */
    .quad 0x00af9a000000ffff       /* 64-bit kernel code, selector 0x18 */
    .quad 0x00cff2000000ffff       /* user data, selector 0x20 (RPL3 => 0x23) */
    .quad 0x00affa000000ffff       /* 64-bit user code, selector 0x28 (RPL3 => 0x2b) */
.global gdt_tss_low
gdt_tss_low:
    .quad 0
.global gdt_tss_high
gdt_tss_high:
    .quad 0
gdt_end:
gdt_descriptor:
    .word gdt_end - gdt_start - 1
    .long gdt_start

/* First-level boot page tables, populated before entering long mode. */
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

/*
 * Common trap frame layout, from low to high addresses:
 * r15..rax, vector, error, RIP, CS, RFLAGS, user RSP, user SS.
 * Every hardware exception vector has a dedicated error-code normalizer.
 */
.section .text,"ax"
.code64
.macro ISR_NOERR number
    .globl isr_\number
    .type isr_\number,@function
isr_\number:
    pushq $0
    pushq $\number
    jmp isr_common
.endm

.macro ISR_ERR number
    .globl isr_\number
    .type isr_\number,@function
isr_\number:
    pushq $\number
    jmp isr_common
.endm

ISR_NOERR 0
ISR_NOERR 1
ISR_NOERR 2
ISR_NOERR 3
ISR_NOERR 4
ISR_NOERR 5
ISR_NOERR 6
ISR_NOERR 7
ISR_ERR   8
ISR_NOERR 9
ISR_ERR   10
ISR_ERR   11
ISR_ERR   12
ISR_ERR   13
ISR_ERR   14
ISR_NOERR 15
ISR_NOERR 16
ISR_ERR   17
ISR_NOERR 18
ISR_NOERR 19
ISR_NOERR 20
ISR_ERR   21
ISR_NOERR 22
ISR_NOERR 23
ISR_NOERR 24
ISR_NOERR 25
ISR_NOERR 26
ISR_NOERR 27
ISR_NOERR 28
ISR_ERR   29
ISR_ERR   30
ISR_NOERR 31

.globl isr_syscall
.type isr_syscall,@function
isr_syscall:
    pushq $0
    pushq $128
    jmp isr_common

.globl isr_unexpected
.type isr_unexpected,@function
isr_unexpected:
    pushq $0
    pushq $255
    jmp isr_common

isr_common:
    cld
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %rbp
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    movq %rsp, %rdi
    call trap_dispatch
    testq %rax, %rax
    jz .Lno_runnable_task
    movq %rax, %rsp
    jmp restore_trap_frame

.Lno_runnable_task:
    call kernel_schedule_finished
.Lhalt_after_finish:
    cli
    hlt
    jmp .Lhalt_after_finish

/* Used both for the first CPL3 entry and for returning from a trap. */
.globl enter_user_frame
.type enter_user_frame,@function
enter_user_frame:
    movq %rdi, %rsp

restore_trap_frame:
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rbp
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    addq $16, %rsp              /* vector and normalized error code */
    iretq

.section .rodata.isr_stub_table,"a",@progbits
.align 8
.globl isr_stub_table
isr_stub_table:
    .quad isr_0, isr_1, isr_2, isr_3, isr_4, isr_5, isr_6, isr_7
    .quad isr_8, isr_9, isr_10, isr_11, isr_12, isr_13, isr_14, isr_15
    .quad isr_16, isr_17, isr_18, isr_19, isr_20, isr_21, isr_22, isr_23
    .quad isr_24, isr_25, isr_26, isr_27, isr_28, isr_29, isr_30, isr_31
    .rept 96
    .quad isr_unexpected
    .endr
    .quad isr_syscall
    .rept 127
    .quad isr_unexpected
    .endr
