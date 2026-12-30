.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    cld
    testq %rsi, %rsi
    jz child_no_arguments
    cmpq $9, %rsi
    je child_check_cwd_argument
    cmpq $11, %rsi
    je child_check_phrase
    cmpq $10, %rsi
    je child_check_power
    cmpq $128, %rsi
    je child_check_128
    jmp child_argument_failure
child_check_phrase:
    movq %rdi, %rsi
    leaq expected_arguments(%rip), %rdi
    movq $11, %rcx
    repe cmpsb
    jne child_argument_failure
    leaq child_argument_result(%rip), %rdi
    movq $child_argument_result_len, %rsi
    jmp child_write_result
child_check_power:
    movq %rdi, %rsi
    leaq power_check_argument(%rip), %rdi
    movq $10, %rcx
    repe cmpsb
    jne child_argument_failure
    movq $81, %rax
    int $0x80
    cmpq $-2, %rax
    jne child_power_failure
    movq $82, %rax
    int $0x80
    cmpq $-2, %rax
    jne child_power_failure
    leaq child_power_denied_result(%rip), %rdi
    movq $child_power_denied_result_len, %rsi
    jmp child_write_result
child_check_128:
    xorq %rcx, %rcx
child_check_128_loop:
    cmpb $'x', (%rdi,%rcx)
    jne child_argument_failure
    incq %rcx
    cmpq $128, %rcx
    jb child_check_128_loop
    leaq child_128_result(%rip), %rdi
    movq $child_128_result_len, %rsi
    jmp child_write_result
child_check_cwd_argument:
    movq %rdi, %rsi
    leaq expected_cwd_argument(%rip), %rdi
    movq $9, %rcx
    repe cmpsb
    jne child_argument_failure
    movq $76, %rax
    leaq child_cwd_buffer(%rip), %rdi
    movq $64, %rsi
    int $0x80
    cmpq $18, %rax
    jne child_cwd_failure
    leaq child_cwd_buffer(%rip), %rdi
    leaq expected_cwd_path(%rip), %rsi
    movq $18, %rcx
    repe cmpsb
    jne child_cwd_failure
    movq $56, %rax
    leaq relative_probe_path(%rip), %rdi
    leaq child_stat_buffer(%rip), %rsi
    int $0x80
    testq %rax, %rax
    js child_cwd_failure
    testb $0x10, child_stat_buffer+11(%rip)
    jnz child_cwd_failure
    cmpl $2, child_stat_buffer+12(%rip)
    jne child_cwd_failure
    leaq child_cwd_result(%rip), %rdi
    movq $child_cwd_result_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
    jmp child_halt
child_no_arguments:
    leaq child_result(%rip), %rdi
    movq $child_result_len, %rsi
child_write_result:
    movq $16, %rax
    int $0x80
    movq $3, %rax
    movq $23, %rdi
    int $0x80
    jmp child_halt
child_argument_failure:
    leaq child_argument_failure_result(%rip), %rdi
    movq $child_argument_failure_result_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    movq $24, %rdi
    int $0x80
    jmp child_halt
child_cwd_failure:
    leaq child_cwd_failure_result(%rip), %rdi
    movq $child_cwd_failure_result_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    movq $25, %rdi
    int $0x80
    jmp child_halt
child_power_failure:
    leaq child_power_failure_result(%rip), %rdi
    movq $child_power_failure_result_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    movq $26, %rdi
    int $0x80
    jmp child_halt
child_halt:
    jmp child_halt

.section .rodata.root_shell_child,"a",@progbits
child_result:
    .ascii "CHILD: disk ELF ran under CPL3; returning to shell.\r\n"
.set child_result_len, .-child_result
power_check_argument:
    .ascii "power-test"
child_power_denied_result:
    .ascii "CHILD: reboot and poweroff denied to ordinary CPL3 child.\r\n"
.set child_power_denied_result_len, .-child_power_denied_result
child_power_failure_result:
    .ascii "CHILD: power syscall was not denied as expected.\r\n"
.set child_power_failure_result_len, .-child_power_failure_result
expected_arguments:
    .ascii "hello world"
expected_cwd_argument:
    .ascii "check-cwd"
expected_cwd_path:
    .ascii "/WORK/ARCHIVE/DEEP"
relative_probe_path:
    .asciz "END.TXT"
child_argument_result:
    .ascii "CHILD: exact argument bytes received.\r\n"
.set child_argument_result_len, .-child_argument_result
child_128_result:
    .ascii "CHILD: all 128 argument bytes received.\r\n"
.set child_128_result_len, .-child_128_result
child_cwd_result:
    .ascii "CHILD: inherited cwd and relative stat passed.\r\n"
.set child_cwd_result_len, .-child_cwd_result
child_argument_failure_result:
    .ascii "CHILD: argument verification failed.\r\n"
.set child_argument_failure_result_len, .-child_argument_failure_result
child_cwd_failure_result:
    .ascii "CHILD: inherited cwd verification failed.\r\n"
.set child_cwd_failure_result_len, .-child_cwd_failure_result

.section .bss.root_shell_child,"aw",@nobits
.align 16
child_state:
    .skip 8
child_cwd_buffer:
    .skip 64
child_stat_buffer:
    .skip 16
