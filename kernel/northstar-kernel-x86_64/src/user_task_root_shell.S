.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    cld
    movq $1, %rax
    movq $1, %rdi
    int $0x80
    leaq shell_banner(%rip), %rdi
    movq $shell_banner_len, %rsi
    call tty_write

shell_prompt:
    leaq prompt_text(%rip), %rdi
    movq $prompt_text_len, %rsi
    call tty_write
shell_read_line:
    leaq input_buffer(%rip), %rdi
    movq $128, %rsi
    movq $15, %rax
    int $0x80
    cmpq $-7, %rax
    je input_too_long
    cmpq $-11, %rax
    je shell_wait_for_key
    testq %rax, %rax
    js input_failed
    movq %rax, %r12
    leaq input_buffer(%rip), %r13
    movb $0, (%r13,%r12)
    testq %r12, %r12
    jz shell_prompt

    cmpq $4, %r12
    jne check_run_prefix
    leaq input_buffer(%rip), %rdi
    leaq help_literal(%rip), %rsi
    movq $4, %rcx
    repe cmpsb
    je show_help
    leaq input_buffer(%rip), %rdi
    leaq list_literal(%rip), %rsi
    movq $4, %rcx
    repe cmpsb
    je list_files

check_run_prefix:
    cmpq $4, %r12
    jb unknown_command
    leaq input_buffer(%rip), %rdi
    leaq run_prefix(%rip), %rsi
    movq $4, %rcx
    repe cmpsb
    jne unknown_command
    cmpq $4, %r12
    je missing_program

    movq $13, %rax
    leaq input_buffer+4(%rip), %rdi
    xorq %rsi, %rsi
    xorq %rdx, %rdx
    int $0x80
    testq %rax, %rax
    js launch_rejected
    movq %rax, %r12
    movq $14, %rax
    movq %r12, %rdi
    int $0x80
    movq %rax, %r14

    leaq child_status_prefix(%rip), %rdi
    movq $child_status_prefix_len, %rsi
    call tty_write
    leaq status_buffer+15(%rip), %rdi
    movb $'\n', (%rdi)
    decq %rdi
    movb $'\r', (%rdi)
    movl %r14d, %eax
    movq $10, %r10
format_status:
    xorq %rdx, %rdx
    divq %r10
    addb $'0', %dl
    decq %rdi
    movb %dl, (%rdi)
    testq %rax, %rax
    jne format_status
    movq %rdi, %r12
    leaq status_buffer+16(%rip), %r13
    subq %rdi, %r13
    movq %r12, %rdi
    movq %r13, %rsi
    call tty_write
    jmp shell_prompt

show_help:
    leaq help_text(%rip), %rdi
    movq $help_text_len, %rsi
    call tty_write
    jmp shell_prompt

list_files:
    movq $17, %rax
    leaq root_names(%rip), %rdi
    movq $32, %rsi
    int $0x80
    testq %rax, %rax
    js list_failed
    movq %rax, %r14
    xorq %r13, %r13
list_entry:
    cmpq %r14, %r13
    jae shell_prompt
    leaq root_names(%rip), %r12
    movq %r13, %rax
    imulq $11, %rax, %rax
    addq %rax, %r12
    leaq list_name_buffer(%rip), %rdi
    xorq %r11, %r11
    xorq %r10, %r10
list_base_name:
    cmpq $8, %r10
    je list_extension
    movb (%r12,%r10), %al
    cmpb $' ', %al
    je list_extension
    movb %al, (%rdi,%r11)
    incq %r10
    incq %r11
    jmp list_base_name
list_extension:
    cmpb $' ', 8(%r12)
    je list_line_end
    movb $'.', (%rdi,%r11)
    incq %r11
    movq $8, %r10
list_extension_chars:
    cmpq $11, %r10
    je list_line_end
    movb (%r12,%r10), %al
    cmpb $' ', %al
    je list_line_end
    movb %al, (%rdi,%r11)
    incq %r10
    incq %r11
    jmp list_extension_chars
list_line_end:
    movb $'\r', (%rdi,%r11)
    incq %r11
    movb $'\n', (%rdi,%r11)
    incq %r11
    leaq list_name_buffer(%rip), %rdi
    movq %r11, %rsi
    call tty_write
    incq %r13
    jmp list_entry

input_too_long:
    leaq line_too_long_text(%rip), %rdi
    movq $line_too_long_text_len, %rsi
    call tty_write
    jmp shell_prompt
shell_wait_for_key:
    pause
    jmp shell_read_line
input_failed:
    leaq input_error_text(%rip), %rdi
    movq $input_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
list_failed:
    leaq list_error_text(%rip), %rdi
    movq $list_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
launch_rejected:
    leaq launch_error_text(%rip), %rdi
    movq $launch_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
missing_program:
    leaq missing_program_text(%rip), %rdi
    movq $missing_program_text_len, %rsi
    call tty_write
    jmp shell_prompt
unknown_command:
    leaq unknown_command_text(%rip), %rdi
    movq $unknown_command_text_len, %rsi
    call tty_write
    jmp shell_prompt

tty_write:
    movq $16, %rax
    int $0x80
    ret

.section .rodata.root_shell,"a",@progbits
shell_banner:
    .ascii "Northstar OS_ROOT shell ready. Type help.\r\n"
.set shell_banner_len, .-shell_banner
prompt_text:
    .ascii "northstar# "
.set prompt_text_len, .-prompt_text
help_literal:
    .ascii "help"
list_literal:
    .ascii "list"
run_prefix:
    .ascii "run "
help_text:
    .ascii "Commands: help, list, run NAME.ELF\r\n"
    .ascii "list shows regular FAT16 root files; run launches an ELF and waits for it.\r\n"
.set help_text_len, .-help_text
child_status_prefix:
    .ascii "child exit code: "
.set child_status_prefix_len, .-child_status_prefix
line_too_long_text:
    .ascii "error: input line too long (limit 128); discarded\r\n"
.set line_too_long_text_len, .-line_too_long_text
input_error_text:
    .ascii "error: terminal input failed\r\n"
.set input_error_text_len, .-input_error_text
list_error_text:
    .ascii "error: FAT16 root listing unavailable or exceeds 32 files\r\n"
.set list_error_text_len, .-list_error_text
launch_error_text:
    .ascii "error: launch rejected (8.3 FAT16 ELF path required)\r\n"
.set launch_error_text_len, .-launch_error_text
missing_program_text:
    .ascii "error: run requires a FAT16 ELF filename\r\n"
.set missing_program_text_len, .-missing_program_text
unknown_command_text:
    .ascii "unknown command; type help\r\n"
.set unknown_command_text_len, .-unknown_command_text

.section .bss.root_shell,"aw",@nobits
.align 16
input_buffer:
    .skip 129
root_names:
    .skip 32 * 11
list_name_buffer:
    .skip 16
status_buffer:
    .skip 16
