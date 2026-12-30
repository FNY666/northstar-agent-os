/* Independent CPL3 fixture for RTC_READ (int 0x80, RAX=83). */
.macro RTC_FAIL line, length
    movq $16, %rax
    leaq \line(%rip), %rdi
    movq $\length, %rsi
    int $0x80
    jmp halt
.endm

.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    cld

    /* SYS_REPORT is root-only; non-root task identity is logged by the kernel. */
.if !RTC_TEST_UNTRUSTED
    movq $1, %rax
    movq $1, %rdi
    int $0x80
    testq %rax, %rax
    jne fail_report
.endif

    /* Require a successful read and the exact seven-byte little-endian ABI. */
    movq $83, %rax
    leaq rtc_output(%rip), %rdi
    movq $7, %rsi
    int $0x80
    testq %rax, %rax
    jne fail_rtc_call
    cmpw $2024, rtc_output(%rip)
    jne fail_rtc_data
    cmpb $2, rtc_output+2(%rip)
    jne fail_rtc_data
    cmpb $29, rtc_output+3(%rip)
    jne fail_rtc_data
    cmpb $12, rtc_output+4(%rip)
    jne fail_rtc_data
    cmpb $34, rtc_output+5(%rip)
    jne fail_rtc_data
    cmpb $60, rtc_output+6(%rip)
    jae fail_rtc_data

    /* The byte immediately after the seven-byte result must stay untouched. */
    movabsq $0x1122334455667788, %r11
    cmpq %r11, rtc_overflow_canary(%rip)
    jne fail_overflow

    /* Capacity is exact: six bytes returns -22 and must not write anything. */
    movq $83, %rax
    leaq length_guard(%rip), %rdi
    movq $6, %rsi
    int $0x80
    cmpq $-22, %rax
    jne fail_length
    movabsq $0x8877665544332211, %r11
    cmpq %r11, length_guard(%rip)
    jne fail_length_write

    /* Null/unmapped and mapped-read-only outputs both return -14. */
    movq $83, %rax
    xorq %rdi, %rdi
    movq $7, %rsi
    int $0x80
    cmpq $-14, %rax
    jne fail_bad_address

    movq $83, %rax
    leaq readonly_probe(%rip), %rdi
    movq $7, %rsi
    int $0x80
    cmpq $-14, %rax
    jne fail_readonly

    /* First four bytes are writable; the next page is unmapped. The complete
       seven-byte cross-page output must be rejected before any partial copy. */
    movl $0x12345678, cross_page_tail(%rip)
    movq $83, %rax
    leaq cross_page_tail(%rip), %rdi
    movq $7, %rsi
    int $0x80
    cmpq $-14, %rax
    jne fail_cross_page
    cmpl $0x12345678, cross_page_tail(%rip)
    jne fail_cross_page

    /* Monotonic tick reads are a scalar return value and never move backward. */
    movq $84, %rax
    int $0x80
    movq %rax, monotonic_first(%rip)
    movq $84, %rax
    int $0x80
    cmpq monotonic_first(%rip), %rax
    jb fail_monotonic

    /* An absolute deadline at tick zero is already expired and must not block. */
    movq $85, %rax
    xorq %rdi, %rdi
    int $0x80
    testq %rax, %rax
    jne fail_deadline_immediate

    /* Construct a short future absolute deadline and require reaching it. */
    movq $84, %rax
    int $0x80
    addq $3, %rax
    jc fail_deadline_overflow
    movq %rax, monotonic_deadline(%rip)
    movq $85, %rax
    movq monotonic_deadline(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne fail_deadline_wait
    movq $84, %rax
    int $0x80
    cmpq monotonic_deadline(%rip), %rax
    jb fail_deadline_early

    /* Use TTY_WRITE only as a result channel; the serial runner checks it. */
    movq $16, %rax
    leaq pass_line(%rip), %rdi
    movq $pass_line_len, %rsi
    int $0x80
    cmpq $pass_line_len, %rax
    jne fail_pass_write
halt:
    jmp halt

fail_report:
    RTC_FAIL fail_report_line, fail_report_line_len
fail_rtc_call:
    RTC_FAIL fail_rtc_call_line, fail_rtc_call_line_len
fail_rtc_data:
    RTC_FAIL fail_rtc_data_line, fail_rtc_data_line_len
fail_overflow:
    RTC_FAIL fail_overflow_line, fail_overflow_line_len
fail_length:
    RTC_FAIL fail_length_line, fail_length_line_len
fail_length_write:
    RTC_FAIL fail_length_write_line, fail_length_write_line_len
fail_bad_address:
    RTC_FAIL fail_bad_address_line, fail_bad_address_line_len
fail_readonly:
    RTC_FAIL fail_readonly_line, fail_readonly_line_len
fail_cross_page:
    RTC_FAIL fail_cross_page_line, fail_cross_page_line_len
fail_monotonic:
    RTC_FAIL fail_monotonic_line, fail_monotonic_line_len
fail_deadline_immediate:
    RTC_FAIL fail_deadline_immediate_line, fail_deadline_immediate_line_len
fail_deadline_overflow:
    RTC_FAIL fail_deadline_overflow_line, fail_deadline_overflow_line_len
fail_deadline_wait:
    RTC_FAIL fail_deadline_wait_line, fail_deadline_wait_line_len
fail_deadline_early:
    RTC_FAIL fail_deadline_early_line, fail_deadline_early_line_len
fail_pass_write:
    RTC_FAIL fail_pass_write_line, fail_pass_write_line_len
.size user_entry, .-user_entry

.section .rodata.rtc_syscall,"a",@progbits
readonly_probe:
    .ascii "READONLY"
pass_line:
    .ascii "NORTHSTAR_RTC_SYSCALL_PASS abi=7-byte-le length=-22 bad=-14 readonly=-14 cross-page=-14 overflow-guard=1 fixed=2024-02-29T12:34:00..59\r\n"
    .ascii "NORTHSTAR_TIME_ABI_PASS monotonic=nondecreasing ticks=since-boot nominal=100Hz expired=immediate future=wait-until-reached\r\n"
.set pass_line_len, .-pass_line
fail_report_line:
    .ascii "NORTHSTAR_RTC_SYSCALL_FAIL stage=task-marker\r\n"
.set fail_report_line_len, .-fail_report_line
fail_rtc_call_line:
    .ascii "NORTHSTAR_RTC_SYSCALL_FAIL stage=rtc-call\r\n"
.set fail_rtc_call_line_len, .-fail_rtc_call_line
fail_rtc_data_line:
    .ascii "NORTHSTAR_RTC_SYSCALL_FAIL stage=rtc-data\r\n"
.set fail_rtc_data_line_len, .-fail_rtc_data_line
fail_overflow_line:
    .ascii "NORTHSTAR_RTC_SYSCALL_FAIL stage=overflow-guard\r\n"
.set fail_overflow_line_len, .-fail_overflow_line
fail_length_line:
    .ascii "NORTHSTAR_RTC_SYSCALL_FAIL stage=length-return\r\n"
.set fail_length_line_len, .-fail_length_line
fail_length_write_line:
    .ascii "NORTHSTAR_RTC_SYSCALL_FAIL stage=length-wrote-output\r\n"
.set fail_length_write_line_len, .-fail_length_write_line
fail_bad_address_line:
    .ascii "NORTHSTAR_RTC_SYSCALL_FAIL stage=bad-address\r\n"
.set fail_bad_address_line_len, .-fail_bad_address_line
fail_readonly_line:
    .ascii "NORTHSTAR_RTC_SYSCALL_FAIL stage=readonly-address\r\n"
.set fail_readonly_line_len, .-fail_readonly_line
fail_cross_page_line:
    .ascii "NORTHSTAR_RTC_SYSCALL_FAIL stage=cross-page-address\r\n"
.set fail_cross_page_line_len, .-fail_cross_page_line
fail_monotonic_line:
    .ascii "NORTHSTAR_RTC_SYSCALL_FAIL stage=monotonic-decreased\r\n"
.set fail_monotonic_line_len, .-fail_monotonic_line
fail_deadline_immediate_line:
    .ascii "NORTHSTAR_RTC_SYSCALL_FAIL stage=expired-deadline\r\n"
.set fail_deadline_immediate_line_len, .-fail_deadline_immediate_line
fail_deadline_overflow_line:
    .ascii "NORTHSTAR_RTC_SYSCALL_FAIL stage=test-deadline-overflow\r\n"
.set fail_deadline_overflow_line_len, .-fail_deadline_overflow_line
fail_deadline_wait_line:
    .ascii "NORTHSTAR_RTC_SYSCALL_FAIL stage=future-deadline-return\r\n"
.set fail_deadline_wait_line_len, .-fail_deadline_wait_line
fail_deadline_early_line:
    .ascii "NORTHSTAR_RTC_SYSCALL_FAIL stage=future-deadline-early\r\n"
.set fail_deadline_early_line_len, .-fail_deadline_early_line
fail_pass_write_line:
    .ascii "NORTHSTAR_RTC_SYSCALL_FAIL stage=pass-write\r\n"
.set fail_pass_write_line_len, .-fail_pass_write_line

.section .data.rtc_syscall,"aw",@progbits
rtc_output:
    .byte 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5
monotonic_first:
    .quad 0
monotonic_deadline:
    .quad 0
rtc_overflow_canary:
    .quad 0x1122334455667788
length_guard:
    .quad 0x8877665544332211

.section .bss.rtc_syscall,"aw",@nobits
.balign 4096
.skip 4092
cross_page_tail:
.skip 4
