.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function

.macro root_assert code
    je 1f
    movq $3, %rax
    movq $\code, %rdi
    int $0x80
    jmp .
1:
.endm

user_entry:
    /* Stat the Unicode long-name file and validate the unchanged 16-byte record. */
    movq $59, %rax
    leaq unicode_file_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    testq %rax, %rax
    root_assert 11
    cmpb $0x20, stat_record+11(%rip)
    root_assert 12
    cmpl $700, stat_record+12(%rip)
    root_assert 13

    /* Positioned read crosses a FAT32 cluster boundary without a file handle. */
    movq $60, %rax
    leaq unicode_file_path(%rip), %rdi
    movq $500, %rsi
    leaq read_buffer(%rip), %rdx
    movq $24, %rcx
    int $0x80
    cmpq $24, %rax
    root_assert 14
    leaq read_buffer(%rip), %rdi
    leaq expected_bytes(%rip), %rsi
    movq $24, %rcx
    cld
    repe cmpsb
    root_assert 15

    /* Directory pages expose the existing 788-byte Unicode record unchanged. */
    movq $61, %rax
    leaq root_path(%rip), %rdi
    leaq directory_record(%rip), %rsi
    movq $1, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $1, %rax
    root_assert 16
    cmpq $1, %rcx
    root_assert 17
    leaq directory_record(%rip), %rdi
    leaq unicode_file_name(%rip), %rsi
    movq $14, %rcx
    cld
    repe cmpsb
    root_assert 18
    cmpb $0, directory_record+14(%rip)
    root_assert 19
    cmpb $0x20, directory_record+777(%rip)
    root_assert 20
    cmpw $0, directory_record+778(%rip)
    root_assert 39
    cmpl $700, directory_record+780(%rip)
    root_assert 21
    cmpb $1, directory_record+784(%rip)
    root_assert 22
    cmpb $0, directory_record+785(%rip)
    root_assert 40
    cmpb $0, directory_record+786(%rip)
    root_assert 41
    cmpb $0, directory_record+787(%rip)
    root_assert 42

    movq $61, %rax
    leaq root_path(%rip), %rdi
    leaq directory_record(%rip), %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $1, %rax
    root_assert 23
    cmpq $2, %rcx
    root_assert 24
    leaq directory_record+766(%rip), %rdi
    leaq nested_short_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    root_assert 25
    cmpb $0x10, directory_record+777(%rip)
    root_assert 26

    movq $61, %rax
    leaq root_path(%rip), %rdi
    leaq directory_record(%rip), %rsi
    movq $1, %rdx
    movq $2, %rcx
    int $0x80
    cmpq $1, %rax
    root_assert 27
    cmpq $3, %rcx
    root_assert 28
    leaq directory_record+766(%rip), %rdi
    leaq page_one_short_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    root_assert 29

    movq $61, %rax
    leaq root_path(%rip), %rdi
    leaq directory_record(%rip), %rsi
    movq $1, %rdx
    movq $3, %rcx
    int $0x80
    testq %rax, %rax
    root_assert 30
    cmpq $3, %rcx
    root_assert 31

    /* Strict request, cursor, path, and user-buffer validation. */
    movq $59, %rax
    leaq unicode_file_path(%rip), %rdi
    movabsq $0x50002000, %rsi
    int $0x80
    cmpq $-14, %rax
    root_assert 32

    movq $60, %rax
    leaq unicode_file_path(%rip), %rdi
    xorq %rsi, %rsi
    leaq read_buffer(%rip), %rdx
    movq $4097, %rcx
    int $0x80
    cmpq $-7, %rax
    root_assert 33

    movq $60, %rax
    leaq unicode_file_path(%rip), %rdi
    xorq %rsi, %rsi
    movabsq $0x50002000, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-14, %rax
    root_assert 34

    movq $61, %rax
    leaq root_path(%rip), %rdi
    leaq directory_record(%rip), %rsi
    movq $33, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-7, %rax
    root_assert 35

    movq $61, %rax
    leaq root_path(%rip), %rdi
    leaq directory_record(%rip), %rsi
    movq $1, %rdx
    movq $4097, %rcx
    int $0x80
    cmpq $-7, %rax
    root_assert 36

    movq $61, %rax
    leaq root_path(%rip), %rdi
    movabsq $0x50002000, %rsi
    movq $1, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-14, %rax
    root_assert 37

    movq $59, %rax
    leaq invalid_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    cmpq $-22, %rax
    root_assert 38

    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
    jmp .

.section .rodata,"a",@progbits
root_path:
    .byte 0
unicode_file_path:
    .byte 0xe6,0x96,0x87,0xe6,0xa1,0xa3,0xf0,0x9f,0x98,0x80,0x2e,0x54,0x58,0x54,0
unicode_file_name:
    .byte 0xe6,0x96,0x87,0xe6,0xa1,0xa3,0xf0,0x9f,0x98,0x80,0x2e,0x54,0x58,0x54
nested_short_name:
    .ascii "NESTED     "
page_one_short_name:
    .ascii "PAGE1   BIN"
invalid_path:
	.ascii "invalid?name"
	.byte 0
expected_bytes:
    .byte 0x37,0x48,0x59,0x6a,0x7b,0x8c,0x9d,0xae
    .byte 0xbf,0xd0,0xe1,0xf2,0x03,0x14,0x25,0x36
    .byte 0x47,0x58,0x69,0x7a,0x8b,0x9c,0xad,0xbe

.section .data,"aw",@progbits
.align 8
stat_record:
    .zero 16
.align 8
directory_record:
    .zero 788
read_buffer:
    .zero 24
