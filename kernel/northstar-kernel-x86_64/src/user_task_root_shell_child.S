.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    testq %rsi, %rsi
    jz child_no_arguments
    cmpq $11, %rsi
    je child_check_phrase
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
child_halt:
    jmp child_halt

.section .rodata.root_shell_child,"a",@progbits
child_result:
    .ascii "CHILD: disk ELF ran under CPL3; returning to shell.\r\n"
.set child_result_len, .-child_result
expected_arguments:
    .ascii "hello world"
child_argument_result:
    .ascii "CHILD: exact argument bytes received.\r\n"
.set child_argument_result_len, .-child_argument_result
child_128_result:
    .ascii "CHILD: all 128 argument bytes received.\r\n"
.set child_128_result_len, .-child_128_result
child_argument_failure_result:
    .ascii "CHILD: argument verification failed.\r\n"
.set child_argument_failure_result_len, .-child_argument_failure_result

.section .bss.root_shell_child,"aw",@nobits
.align 16
child_state:
    .skip 8
