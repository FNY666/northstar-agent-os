.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    movq $3, %rax
    movq $99, %rdi
    int $0x80
1:
    jmp 1b
.size user_entry, .-user_entry

.section .data,"aw",@progbits
probe:
    .quad 0
