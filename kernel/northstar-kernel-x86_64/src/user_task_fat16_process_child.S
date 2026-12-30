.include "four_pit.inc"
.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    movq %rdi, %r12
    movq %rsi, %r13
    movq %rdx, %r14
    cmpq $4, %r14
    jb child_fail

    cmpq $5, %r14
    ja 8f
    check_pit_context %r14
8:
    cmpq $11, %r14
    jne .Lafter_timed_agent
    /* No yield, sleep, IPC or exit until our parent has observed timeout. */
.Lbusy_until_parent_returns:
    movq $20000, %rcx
.Lbusy_chunk:
    decq %rcx
    jnz .Lbusy_chunk
    movq $1, %rax
    movq $94, %rdi
    int $0x80
    testq %rax, %rax
    jz .Lbusy_until_parent_returns
    cmpq $1, %rax
    jne child_fail
    movq $36, %rax
    movq $2, %rdi
    int $0x80
    cmpq $-12, %rax
    jne child_fail
    movq $36, %rax
    movq $2, %rdi
    int $0x80
    cmpq $-110, %rax
    jne child_fail
    movq $3, %rax
    movq $-110, %rdi
    int $0x80
    jmp child_hang
.Lafter_timed_agent:
    cmpq $12, %r14
    jne 6f
    movq $35, %rax
    leaq nested_path(%rip), %rdi
    xorq %rsi, %rsi
    xorq %rdx, %rdx
    int $0x80
    cmpq $13, %rax
    jne child_fail
    movq $3, %rax
    movq $42, %rdi
    int $0x80
    jmp child_hang
6:
    cmpq $13, %r14
    jne 7f
    movq $10, %rax
    leaq child_probe_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne child_fail
    ud2
7:
    cmpq $128, %r13
    je child_check_128
    cmpq $2, %r13
    je child_ipc
    cmpq $5, %r13
    jne child_fail
    cmpb $'p', 0(%r12)
    je child_probe
    cmpb $'f', 0(%r12)
    je child_fault
    cmpb $'i', 0(%r12)
    je child_ipc
    jmp child_fail

child_check_128:
    xorq %rcx, %rcx
child_check_128_loop:
    cmpb $0x41, (%r12,%rcx)
    jne child_fail
    incq %rcx
    cmpq $128, %rcx
    jne child_check_128_loop
    movq $3, %rax
    movq $28, %rdi
    int $0x80
    jmp child_hang

child_probe:
    cmpb $'r', 1(%r12)
    jne child_fail
    cmpb $'o', 2(%r12)
    jne child_fail
    cmpb $'b', 3(%r12)
    jne child_fail
    cmpb $'e', 4(%r12)
    jne child_fail

    /* Parent already owns fd 0; this new process must start with no fds. */
    movq $11, %rax
    xorq %rdi, %rdi
    leaq child_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-9, %rax
    jne child_fail

    movq $10, %rax
    leaq child_probe_path(%rip), %rdi
    int $0x80
    cmpq $0, %rax
    jne child_fail
    movq $11, %rax
    xorq %rdi, %rdi
    leaq child_buffer(%rip), %rsi
    movq $40, %rdx
    int $0x80
    cmpq $40, %rax
    jne child_fail
    leaq child_buffer(%rip), %rdi
    leaq probe_text(%rip), %rsi
    movq $40, %rcx
    cld
    repe cmpsb
    jne child_fail
    movq $12, %rax
    xorq %rdi, %rdi
    int $0x80
    testq %rax, %rax
    jne child_fail

    /* Same virtual address, different CR3-owned physical page. */
    movabsq $0x401fe000, %r11
    movb $0x42, (%r11)
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
    jmp child_hang

child_fault:
    cmpb $'a', 1(%r12)
    jne child_fail
    cmpb $'u', 2(%r12)
    jne child_fail
    cmpb $'l', 3(%r12)
    jne child_fail
    cmpb $'t', 4(%r12)
    jne child_fail
    movq $10, %rax
    leaq child_probe_path(%rip), %rdi
    int $0x80
    cmpq $0, %rax
    jne child_fail
    /* UD2 from CPL3: exception containment must fault only this child. */
    ud2
    jmp child_hang


child_ipc:
    cmpq $9, %r14
    je child_ipc_recv
    cmpq $10, %r14
    jne child_fail
    /* Root-principal processes must not bypass the kernel capability policy. */
    movq $5, %rax
    movq $9, %rdi
    movabsq $0x1122334455667788, %rsi
    int $0x80
    testq %rax, %rax
    jne child_fail
    movq $2, %rax
    int $0x80
    testq %rax, %rax
    jne child_fail
    movq $1, %rax
    movq $98, %rdi
    int $0x80
    testq %rax, %rax
    jne child_fail
.Ltimed_wait_sibling_busy:
    movq $1, %rax
    movq $97, %rdi
    int $0x80
    testq %rax, %rax
    jz .Ltimed_wait_sibling_busy
    cmpq $1, %rax
    jne child_fail
    movq $3, %rax
    movq $31, %rdi
    int $0x80
    jmp child_hang

child_ipc_recv:
    movq $6, %rax
    int $0x80
    cmpq $-12, %rax
    jne child_fail
    /* The bounded syscall returns WOULD_BLOCK after scheduling; retry on resume. */
    movq $6, %rax
    int $0x80
    movabsq $0x1122334455667788, %rcx
    cmpq %rcx, %rax
    je 3f
    movq $40, %rdi
    jmp child_ipc_fail
3:
    cmpq $10, %rdx
    je 4f
    movq $41, %rdi
    jmp child_ipc_fail
4:
    movq $3, %rax
    movq $30, %rdi
    int $0x80
    jmp child_hang

child_ipc_fail:
    movq $3, %rax
    int $0x80
    jmp child_hang
child_fail:
    movq $3, %rax
    movq $88, %rdi
    int $0x80
child_hang:
    jmp child_hang

.section .rodata.process_child,"a",@progbits
nested_path:
    .asciz "CHILD.ELF"
child_probe_path:
    .asciz "PROBE.TXT"
probe_text:
    .ascii "Northstar FAT16 read-only ABI probe v1.\n"

.section .bss.process_child,"aw",@nobits
.align 16
child_buffer:
    .skip 64
