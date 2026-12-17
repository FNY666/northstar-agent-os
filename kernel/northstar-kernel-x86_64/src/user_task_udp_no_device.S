.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    cld
    movq $38, %rax
    int $0x80
    cmpq $-19, %rax
    jne no_device_fail
    leaq no_device_success(%rip), %rdi
    movq $no_device_success_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
    ud2
no_device_fail:
    leaq no_device_fail_marker(%rip), %rdi
    movq $no_device_fail_len, %rsi
    movq $16, %rax
    int $0x80
    movq $3, %rax
    movq $95, %rdi
    int $0x80
    ud2
.section .rodata,"a",@progbits
no_device_success:
    .ascii "NORTHSTAR_CPL3_UDP_NO_DEVICE_OK open=ENODEV\r\n"
.set no_device_success_len, . - no_device_success
no_device_fail_marker:
    .ascii "NORTHSTAR_CPL3_UDP_NO_DEVICE_FAIL\r\n"
.set no_device_fail_len, . - no_device_fail_marker

.section .bss,"aw",@nobits
.align 8
no_device_scratch:
    .skip 8
