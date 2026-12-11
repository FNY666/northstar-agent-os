.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    /* Establish that this ELF is actually running as an untrusted CPL3 task. */
    movq $1, %rax
    movq $1, %rdi
    int $0x80

    /* Prove the ELF's separate writable PT_LOAD remains usable. */
    movq $0x4e535441, user_data_probe(%rip)
    cmpq $0x4e535441, user_data_probe(%rip)
    jne user_a_unexpected_return
    movq $1, %rax
    movq $5, %rdi
    int $0x80

    /* Invalid user path and malformed/missing names must return bounded errno. */
    movq $10, %rax
    movabsq $0x40002000, %rdi
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return

    movq $10, %rax
    leaq invalid_path(%rip), %rdi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return

    movq $10, %rax
    leaq missing_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return

    /* Open the known disk file; first descriptor is task-local fd 0. */
    movq $10, %rax
    leaq probe_path(%rip), %rdi
    int $0x80
    cmpq $0, %rax
    jne user_a_unexpected_return

    /* Invalid descriptor, excessive count and bad output pointer are rejected. */
    movq $11, %rax
    movq $99, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-9, %rax
    jne user_a_unexpected_return

    movq $11, %rax
    xorq %rdi, %rdi
    leaq user_buffer(%rip), %rsi
    movq $4097, %rdx
    int $0x80
    cmpq $-7, %rax
    jne user_a_unexpected_return

    movq $11, %rax
    xorq %rdi, %rdi
    movabsq $0x40002000, %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return

    /* Read the 40-byte probe in two pieces, including sector-safe offsets. */
    movq $11, %rax
    xorq %rdi, %rdi
    leaq user_buffer(%rip), %rsi
    movq $7, %rdx
    int $0x80
    cmpq $7, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq probe_text(%rip), %rsi
    movq $7, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return

    movq $11, %rax
    xorq %rdi, %rdi
    leaq user_buffer+7(%rip), %rsi
    movq $33, %rdx
    int $0x80
    cmpq $33, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq probe_text(%rip), %rsi
    movq $40, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return

    /* A read exactly at EOF returns zero without changing the buffer. */
    movq $11, %rax
    xorq %rdi, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    /* Fill four slots; the fifth open is bounded, and close permits reuse. */
    movq $10, %rax
    leaq probe_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq probe_path(%rip), %rdi
    int $0x80
    cmpq $2, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq probe_path(%rip), %rdi
    int $0x80
    cmpq $3, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq probe_path(%rip), %rdi
    int $0x80
    cmpq $-24, %rax
    jne user_a_unexpected_return

    movq $12, %rax
    movq $1, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $11, %rax
    movq $1, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-9, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq probe_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq $99, %rdi
    int $0x80
    cmpq $-9, %rax
    jne user_a_unexpected_return

    /* Report only after contents, EOF, capacity, close/reuse and errors pass. */
    movq $1, %rax
    movq $51, %rdi
    int $0x80

    /* Wake task 3, let it test its own empty fd table, then resume and fault. */
    movq $5, %rax
    movq $3, %rdi
    movabsq $0x0123456789abcdef, %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    cmpq $1, %rdx
    jne user_a_unexpected_return
    movq $1, %rax
    movq $10, %rdi
    int $0x80

    movq $4, %rax
    movq $3, %rdi
    movq $77, %rsi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $3, %rdi
    int $0x80

    movq $2, %rax
    int $0x80

    /* Task A cannot access task B's private page; fault cleanup must close fds. */
    movabsq $0x401fe000, %rbx
    movb $0x42, (%rbx)

user_a_unexpected_return:
    movq $3, %rax
    movq $99, %rdi
    int $0x80
1:
    jmp 1b
.size user_entry, .-user_entry

.section .rodata.probe,"a",@progbits
probe_path:
    .asciz "PROBE.TXT"
invalid_path:
    .asciz "../PROBE.TXT"
missing_path:
    .asciz "MISSING.TXT"
probe_text:
    .ascii "Northstar FAT16 read-only ABI probe v1.\n"

.section .data.probe,"aw",@progbits
.align 8
user_data_probe:
    .quad 0

.section .bss.probe,"aw",@nobits
.align 16
user_buffer:
    .skip 64
