.section .text.boot,"ax"
.code16
.global _start
.type _start,@function
.extern CURRENT_TASK_INDEX
.extern USER_FPU_STATES
.extern IDLE_CONTEXT_ACTIVE
.extern IDLE_FPU_STATE
.extern __kernel_boot_stack_top
_start:
    cli
    movl %cr4, %eax
    andl $0xffffffbf, %eax       /* Disable firmware MCE before BIOS services run. */
    movl %eax, %cr4
    cld
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw $0x9000, %ax
    movw %ax, %ss
    movw $0xfff0, %sp

    /* BIOS E820 is available only before protected/long mode is enabled. */
    sti
    call e820_collect
    /* Establish the VGA 80x25 color text buffer used by the OS_ROOT console. */
    movw $0x0003, %ax
    int $0x10
    cli

    addr32 lgdt gdt_descriptor
    movl %cr0, %eax
    orl $0x1, %eax
    movl %eax, %cr0
    /* 32-bit far jump from real mode into the protected-mode code segment. */
    .byte 0x66, 0xea
    .long protected_mode_entry
    .word 0x08

/*
 * Normalize BIOS 20/24-byte E820 responses into a bounded 24-byte table at
 * physical 0x1000. Handoff header at 0x700 is {magic,status,count,stride}.
 * BIOS carry/signature/size failures and capacity overflow are explicit; Rust
 * rejects every non-success status before initializing the frame allocator.
 */
e820_collect:
    movl $0x30323845, 0x0700       /* little-endian "E820" */
    movl $0, 0x0704                /* status: success unless a failure is found */
    movl $0, 0x0708                /* returned entry count */
    movl $24, 0x070c               /* normalized entry stride */
    movl $0, %ebx                  /* first E820 continuation token */
    movw $0, %ax
    movw %ax, %ds
    movw %ax, %es
    movw $0x1000, %di
.Le820_next:
    movw %di, 0x0710               /* BIOS may clobber DI */
    movl $0, 0(%di)
    movl $0, 4(%di)
    movl $0, 8(%di)
    movl $0, 12(%di)
    movl $0, 16(%di)
    movl $1, 20(%di)               /* default enabled bit for a 20-byte entry */
    movl $0x0000e820, %eax
    movl $0x534d4150, %edx         /* "SMAP" */
    movl $24, %ecx
    int $0x15
    jc .Le820_unsupported
    cmpl $0x534d4150, %eax
    jne .Le820_malformed
    movw $0, %ax
    movw %ax, %ds                  /* BIOS may clobber DS */
    cmpl $20, %ecx
    je .Le820_size_ok
    cmpl $24, %ecx
    jne .Le820_malformed
.Le820_size_ok:
    incl 0x0708
    testl %ebx, %ebx
    jz .Le820_done
    cmpl $32, 0x0708
    jae .Le820_overflow
    movw 0x0710, %di
    addw $24, %di
    movw $0, %ax
    movw %ax, %es
    jmp .Le820_next
.Le820_done:
    ret
.Le820_unsupported:
    movw $0, %ax
    movw %ax, %ds
    movl $1, 0x0704
    ret
.Le820_overflow:
    movl $2, 0x0704
    ret
.Le820_malformed:
    movw $0, %ax
    movw %ax, %ds
    movl $3, 0x0704
    ret

.code32
protected_mode_entry:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    /* Keep the protected-mode stack outside the enlarged kernel BSS. */
    movl $__kernel_boot_stack_top, %esp

    /* Preserve the sector-appended external ELF before clearing kernel BSS.
       The boot sector stores its physical load address at 0x604 and byte count at 0x600. */
    cld
    movl 0x0604, %esi
    movl $0x00080000, %edi
    movl 0x0600, %ecx
    rep movsb

    /* Clear all BSS, including boot and per-task page tables. */
    movl $__bss_start, %edi
    movl $__bss_end, %ecx
    subl %edi, %ecx
    xorl %eax, %eax
    cld
    rep stosb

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
    andl $0xffffffbf, %eax       /* BIOS services may have changed CR4.MCE again. */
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
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movq $__kernel_boot_stack_top, %rsp
    andq $-16, %rsp
    /* Enable x87/SSE state management before entering compiled Rust code. */
    movq %cr0, %rax
    andq $-13, %rax               /* clear CR0.EM and CR0.TS */
    orq $0x22, %rax               /* CR0.MP and CR0.NE */
    movq %rax, %cr0
    movq %cr4, %rax
    andq $-262145, %rax           /* keep CR4.OSXSAVE clear */
    orq $0x600, %rax              /* CR4.OSFXSR and CR4.OSXMMEXCPT */
    movq %rax, %cr4
    fninit
    ldmxcsr .Ldefault_mxcsr(%rip)
    pxor %xmm0, %xmm0
    pxor %xmm1, %xmm1
    pxor %xmm2, %xmm2
    pxor %xmm3, %xmm3
    pxor %xmm4, %xmm4
    pxor %xmm5, %xmm5
    pxor %xmm6, %xmm6
    pxor %xmm7, %xmm7
    pxor %xmm8, %xmm8
    pxor %xmm9, %xmm9
    pxor %xmm10, %xmm10
    pxor %xmm11, %xmm11
    pxor %xmm12, %xmm12
    pxor %xmm13, %xmm13
    pxor %xmm14, %xmm14
    pxor %xmm15, %xmm15
    leaq USER_FPU_STATES(%rip), %rdx
    fxsave64 (%rdx)
    addq $512, %rdx
    fxsave64 (%rdx)
    call kernel_main
2:
    cli
    hlt
    jmp 2b

/*
 * The TSS descriptor is patched by Rust after the BSS has been cleared.
 * Selectors: kernel code=0x18, user data=0x23, user code=0x2b, TSS=0x30.
 */
.section .data.boot_gdt,"aw",@progbits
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

/*
 * Real-mode DS has a 64 KiB limit. Keep the GDTR pseudo-descriptor in the
 * early boot text window; the writable GDT itself stays in .data.boot_gdt.
 */
.section .text.boot,"ax",@progbits
.align 8
gdt_descriptor:
    .word gdt_end - gdt_start - 1
    .long gdt_start

/* First-level boot page tables, populated before entering long mode. */
.section .bss.boot_tables,"aw",@nobits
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
.align 4096
.global __kernel_identity_pts
__kernel_identity_pts:
    .skip 8192

/*
 * Common CPL3 trap frame layout, from low to high addresses:
 * r15..rax, vector, error, RIP, CS, RFLAGS, user RSP, user SS.
 * #UD (6) pushes a synthetic zero error slot; #GP (13) and #PF (14) retain
 * their CPU-pushed error codes. The ISR_NOERR/ISR_ERR stubs normalize both.
 */
.section .rodata,"a",@progbits
.align 4
.Ldefault_mxcsr:
    .long 0x1f80

.section .text,"ax"
.code64
.section .text.northstar_wx_probe,"ax",@progbits
.code64
.global northstar_kernel_wx_probe_write
.type northstar_kernel_wx_probe_write,@function
northstar_kernel_wx_probe_write:
.global northstar_kernel_wx_probe_fault_site
northstar_kernel_wx_probe_fault_site:
    movb $0x5a, (%rdi)
.global northstar_kernel_wx_probe_resume
northstar_kernel_wx_probe_resume:
    ret
.size northstar_kernel_wx_probe_write, .-northstar_kernel_wx_probe_write

.section .text.northstar_smep_probe,"ax",@progbits
.code64
.global northstar_kernel_smep_probe_jump
.type northstar_kernel_smep_probe_jump,@function
northstar_kernel_smep_probe_jump:
    movq %rdi, %rax
    jmp *%rax
.global northstar_kernel_smep_probe_resume
northstar_kernel_smep_probe_resume:
    ret
.size northstar_kernel_smep_probe_jump, .-northstar_kernel_smep_probe_jump

.global northstar_kernel_smep_supervisor_return
.type northstar_kernel_smep_supervisor_return,@function
northstar_kernel_smep_supervisor_return:
    ret
.size northstar_kernel_smep_supervisor_return, .-northstar_kernel_smep_supervisor_return

.section .text.northstar_smap_probe,"ax",@progbits
.code64
.global northstar_kernel_smap_probe_read
.type northstar_kernel_smap_probe_read,@function
northstar_kernel_smap_probe_read:
.global northstar_kernel_smap_probe_read_fault_site
northstar_kernel_smap_probe_read_fault_site:
    movb (%rdi), %al
.global northstar_kernel_smap_probe_read_resume
northstar_kernel_smap_probe_read_resume:
    movzbl %al, %eax
    ret
.size northstar_kernel_smap_probe_read, .-northstar_kernel_smap_probe_read

.global northstar_kernel_smap_probe_write
.type northstar_kernel_smap_probe_write,@function
northstar_kernel_smap_probe_write:
.global northstar_kernel_smap_probe_write_fault_site
northstar_kernel_smap_probe_write_fault_site:
    movb %sil, (%rdi)
.global northstar_kernel_smap_probe_write_resume
northstar_kernel_smap_probe_write_resume:
    ret
.size northstar_kernel_smap_probe_write, .-northstar_kernel_smap_probe_write

.global northstar_kernel_smap_probe_fault_with_ac
.type northstar_kernel_smap_probe_fault_with_ac,@function
northstar_kernel_smap_probe_fault_with_ac:
    stac
.global northstar_kernel_smap_probe_fault_with_ac_fault_site
northstar_kernel_smap_probe_fault_with_ac_fault_site:
    movb (%rdi), %al
.global northstar_kernel_smap_probe_fault_with_ac_resume
northstar_kernel_smap_probe_fault_with_ac_resume:
    pushfq
    popq %rax
    andq $0x40000, %rax
    shrq $18, %rax
    clac
    ret
.size northstar_kernel_smap_probe_fault_with_ac, .-northstar_kernel_smap_probe_fault_with_ac

.section .text.northstar_usercopy,"ax",@progbits
.code64
.global northstar_uaccess_copy
.type northstar_uaccess_copy,@function
northstar_uaccess_copy:
    movq %rcx, %r8              /* SMAP-enabled flag. */
    movq %rdx, %rcx             /* REP count. */
    testq %rcx, %rcx
    jz .Luaccess_success
    testq %r8, %r8
    jz .Luaccess_copy
    stac
.Luaccess_copy:
    cld
.global northstar_uaccess_fault_site
northstar_uaccess_fault_site:
    rep movsb
    testq %r8, %r8
    jz .Luaccess_success
    clac
.Luaccess_success:
    xorq %rax, %rax
    ret
.global northstar_uaccess_fault_fixup
northstar_uaccess_fault_fixup:
    /* The #PF path clears saved AC; CLAC remains gated by detected SMAP. */
    testq %r8, %r8
    jz .Luaccess_failed
    clac
.Luaccess_failed:
    movl $1, %eax
    ret
.size northstar_uaccess_copy, .-northstar_uaccess_copy

.pushsection .rodata.northstar_exception_table,"a",@progbits
.balign 8
.global __northstar_usercopy_exception_table_start
__northstar_usercopy_exception_table_start:
    .quad northstar_uaccess_fault_site
    .quad northstar_uaccess_fault_fixup
.global __northstar_usercopy_exception_table_end
__northstar_usercopy_exception_table_end:
.popsection

.section .text
.globl northstar_trigger_double_fault
.type northstar_trigger_double_fault,@function
northstar_trigger_double_fault:
    /* A noncanonical RSP makes #GP frame delivery raise #SS, producing #DF. */
    movabsq $0x0000800000000000, %rsp
    movw $0x30, %ax
    movw %ax, %ds
1:
    cli
    hlt
    jmp 1b
.size northstar_trigger_double_fault, .-northstar_trigger_double_fault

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
.global isr_2
.type isr_2,@function
isr_2:
    /* Keep entry bounded: no GPR/stack adjustment, software lock, log, or Rust call. */
    movq %rsp, NORTHSTAR_NMI_LAST_FRAME_RSP(%rip)
    lock incq NORTHSTAR_NMI_ENTRY_COUNT(%rip)
    iretq
.size isr_2, .-isr_2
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
.global isr_18
.type isr_18,@function
isr_18:
    /* #MC has no hardware error code; normalize then enter a bounded fail-stop path. */
    pushq $0
    pushq $18
    movq %rsp, %rdi
    andq $-16, %rsp
    call machine_check_dispatch
.Lmachine_check_unexpected_return:
    cli
    hlt
    jmp .Lmachine_check_unexpected_return
.size isr_18, .-isr_18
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
ISR_NOERR 32
ISR_NOERR 33
ISR_NOERR 34
ISR_NOERR 35
ISR_NOERR 36
ISR_NOERR 37
ISR_NOERR 38
ISR_NOERR 39
ISR_NOERR 40
ISR_NOERR 41
ISR_NOERR 42
ISR_NOERR 43
ISR_NOERR 44
ISR_NOERR 45
ISR_NOERR 46
ISR_NOERR 47
ISR_NOERR 97

.global northstar_nmi_test_wait
.type northstar_nmi_test_wait,@function
northstar_nmi_test_wait:
    pushq %rbx
    pushq %r12
    movl $0x4e4d4931, %ebx
    movl $0x4e4d4932, %r12d
    cli
    movq %rsp, NORTHSTAR_NMI_TEST_EXPECTED_RSP(%rip)
.global northstar_nmi_test_wait_loop_begin
northstar_nmi_test_wait_loop_begin:
    cmpq $0, NORTHSTAR_NMI_ENTRY_COUNT(%rip)
    jne .Lnmi_test_wait_done
    pause
    jmp northstar_nmi_test_wait_loop_begin
.Lnmi_test_wait_done:
.global northstar_nmi_test_wait_loop_end
northstar_nmi_test_wait_loop_end:
    cmpq $0x4e4d4931, %rbx
    jne .Lnmi_test_wait_fail
    cmpq $0x4e4d4932, %r12
    jne .Lnmi_test_wait_fail
    cmpq NORTHSTAR_NMI_TEST_EXPECTED_RSP(%rip), %rsp
    jne .Lnmi_test_wait_fail
    xorl %eax, %eax
    jmp .Lnmi_test_wait_return
.Lnmi_test_wait_fail:
    movl $1, %eax
.Lnmi_test_wait_return:
    popq %r12
    popq %rbx
    ret
.size northstar_nmi_test_wait, .-northstar_nmi_test_wait

.globl northstar_machine_check_test_wait
.type northstar_machine_check_test_wait,@function
northstar_machine_check_test_wait:
    cli
    pushfq
    popq %rax
    movq %rax, NORTHSTAR_MCE_TEST_EXPECTED_RFLAGS(%rip)
    movq %rsp, NORTHSTAR_MCE_TEST_EXPECTED_RSP(%rip)
.global northstar_machine_check_test_wait_loop_begin
northstar_machine_check_test_wait_loop_begin:
    pause
    jmp northstar_machine_check_test_wait_loop_begin
.global northstar_machine_check_test_wait_loop_end
northstar_machine_check_test_wait_loop_end:
.size northstar_machine_check_test_wait, .-northstar_machine_check_test_wait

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

.globl isr_spurious
.type isr_spurious,@function
isr_spurious:
    pushq $0
    pushq $255
    jmp isr_common

isr_common:
    cld
    pushfq
    andq $-262145, (%rsp)       /* Do not carry AC into supervisor trap handling. */
    popfq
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

    /* Save interrupted FP/SSE state before Rust; idle IRQs use a separate buffer. */
    cmpb $0, IDLE_CONTEXT_ACTIVE(%rip)
    jne .Lsave_idle_fpu
    movq CURRENT_TASK_INDEX(%rip), %rax
    shlq $9, %rax
    leaq USER_FPU_STATES(%rip), %rdx
    addq %rax, %rdx
    fxsave64 (%rdx)
    jmp .Lfpu_saved
.Lsave_idle_fpu:
    leaq IDLE_FPU_STATE(%rip), %rdx
    fxsave64 (%rdx)
.Lfpu_saved:

    movq %rsp, %rdi
    andq $-16, %rsp             /* Same-CPL IRQs can interrupt at either stack alignment. */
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

/* Entered by Rust after switching to the dedicated kernel idle stack. */
.globl kernel_idle_enter
.type kernel_idle_enter,@function
kernel_idle_enter:
    /* RDI is the end of the static idle stack; no user frame is on this stack. */
    movq %rdi, %rsp
    andq $-16, %rsp
    jmp kernel_idle_loop
.size kernel_idle_enter, .-kernel_idle_enter

.globl kernel_idle_loop
.type kernel_idle_loop,@function
kernel_idle_loop:
.Lkernel_idle:
    cli
    call kernel_idle_network_service_once
    sti
    hlt
    jmp .Lkernel_idle
.size kernel_idle_loop, .-kernel_idle_loop

/* Used both for the first CPL3 entry and for returning from a trap. */
.globl enter_user_frame
.type enter_user_frame,@function
enter_user_frame:
    movq %rdi, %rsp

restore_trap_frame:
    /* Initial entry and every trap return restore the selected task state. */
    movq CURRENT_TASK_INDEX(%rip), %rax
    shlq $9, %rax
    leaq USER_FPU_STATES(%rip), %rdx
    addq %rax, %rdx
    fxrstor64 (%rdx)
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

.section .text.e1000_test_irq,"ax"
.code64
.globl isr_e1000_test
.type isr_e1000_test,@function
isr_e1000_test:
    cld
    pushfq
    andq $-262145, (%rsp)       /* Keep the special test IRQ path SMAP-safe too. */
    popfq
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
    movq %rsp, %r12
    andq $-16, %rsp
    fxsave64 E1000_TEST_IRQ_FPU_STATE(%rip)
    call e1000_test_irq_dispatch
    fxrstor64 E1000_TEST_IRQ_FPU_STATE(%rip)
    movq %r12, %rsp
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
    iretq
.size isr_e1000_test, .-isr_e1000_test

.section .text.pci_msi_test_irq,"ax"
.code64
.globl isr_pci_msi_test
.type isr_pci_msi_test,@function
isr_pci_msi_test:
    pushq $0
    pushq $96
    jmp isr_common
.size isr_pci_msi_test, .-isr_pci_msi_test

.section .rodata.isr_stub_table,"a",@progbits
.align 8
.globl isr_stub_table
isr_stub_table:
    .quad isr_0, isr_1, isr_2, isr_3, isr_4, isr_5, isr_6, isr_7
    .quad isr_8, isr_9, isr_10, isr_11, isr_12, isr_13, isr_14, isr_15
    .quad isr_16, isr_17, isr_18, isr_19, isr_20, isr_21, isr_22, isr_23
    .quad isr_24, isr_25, isr_26, isr_27, isr_28, isr_29, isr_30, isr_31
    .quad isr_32
    .quad isr_33
    .quad isr_34, isr_35, isr_36, isr_37, isr_38, isr_39, isr_40
    .quad isr_41, isr_42, isr_43, isr_44, isr_45, isr_46, isr_47
    .rept 49
    .quad isr_unexpected
    .endr
    .quad isr_97
    .rept 30
    .quad isr_unexpected
    .endr
    .quad isr_syscall
    .rept 126
    .quad isr_unexpected
    .endr
    .quad isr_spurious
