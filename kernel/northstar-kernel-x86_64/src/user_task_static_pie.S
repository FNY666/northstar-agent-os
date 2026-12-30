.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    /* The relocated slot must point at the expected image-local word. */
    movq static_pie_reloc_slot(%rip), %rbx
    cmpq $0x4e535441, (%rbx)
    jne user_a_unexpected_return
    leaq static_pie_reloc_slot(%rip), %rax
    leaq user_data_probe(%rip), %rcx
    shrq $12, %rax
    shrq $12, %rcx
    subq %rax, %rcx
    cmpq $1, %rcx
    jne user_a_unexpected_return
    movq $1, %rax
    movq $6, %rdi
    int $0x80

    /* Preserve the normal scheduler/IPC/fault regression after PIE proof. */
    movq $1, %rax
    movq $1, %rdi
    int $0x80

    movq $0x4e535441, user_data_probe(%rip)
    cmpq $0x4e535441, user_data_probe(%rip)
    jne user_a_unexpected_return
    movq $1, %rax
    movq $5, %rdi
    int $0x80

    movq $5, %rax
    movq $3, %rdi
    movabsq $0x0123456789abcdef, %rsi
    int $0x80
    cmpq $0, %rax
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

    /* A correct RELRO mapping faults here with a present user write fault. */
    movq $0x4e535452, static_pie_reloc_slot(%rip)

    /* Retain the existing isolated private-page fault completion path. */
    movabsq $0x401fd000, %rbx
    movb $0x42, (%rbx)

user_a_unexpected_return:
    movq $3, %rax
    movq $77, %rdi
    int $0x80
    jmp user_a_unexpected_return
.size user_entry, .-user_entry

.section .data.rel.ro,"aw",@progbits
.align 8
.hidden static_pie_reloc_slot
static_pie_reloc_slot:
    .quad static_pie_reloc_value
.hidden static_pie_reloc_value
static_pie_reloc_value:
    .quad 0x4e535441

.section .data,"aw",@progbits
.hidden user_data_probe
user_data_probe:
    .quad 0
