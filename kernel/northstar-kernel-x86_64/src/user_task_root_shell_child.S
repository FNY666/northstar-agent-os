.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    leaq child_result(%rip), %rdi
    movq $child_result_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    movq $23, %rdi
    int $0x80
1:
    jmp 1b

.section .rodata.root_shell_child,"a",@progbits
child_result:
    .ascii "CHILD: disk ELF ran under CPL3; returning to shell.\r\n"
.set child_result_len, .-child_result

.section .bss.root_shell_child,"aw",@nobits
.align 16
child_state:
    .skip 8
