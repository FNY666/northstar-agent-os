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
    /* Dedicated marker files select cold-boot corruption and ENOSPC probes. */
    movq $59, %rax
    leaq malformed_flag_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jz malformed_chain_test
    cmpq $-2, %rax
    root_assert 64
    movq $59, %rax
    leaq no_space_flag_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jz out_of_space_test
    cmpq $-2, %rax
    root_assert 65

    /* The marker selects first-boot creation or second-boot persistence checks. */
    movq $62, %rax
    leaq boot_marker_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jz first_boot
    cmpq $-17, %rax
    root_assert 43
    movq $62, %rax
    leaq mutation_file_path(%rip), %rdi
    int $0x80
    cmpq $-17, %rax
    root_assert 44
    jmp mutation_file_ready
first_boot:
    movq $62, %rax
    leaq mutation_file_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 45
    movq $63, %rax
    leaq mutation_file_path(%rip), %rdi
    xorq %rsi, %rsi
    leaq mutation_payload(%rip), %rdx
    movq $12, %rcx
    int $0x80
    cmpq $12, %rax
    root_assert 46
mutation_file_ready:
    movq $59, %rax
    leaq mutation_file_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    testq %rax, %rax
    root_assert 47
    cmpl $12, stat_record+12(%rip)
    je mutation_initial_size_valid
    cmpl $3500, stat_record+12(%rip)
    root_assert 48
mutation_initial_size_valid:
    movq $60, %rax
    leaq mutation_file_path(%rip), %rdi
    xorq %rsi, %rsi
    leaq mutation_readback(%rip), %rdx
    movq $12, %rcx
    int $0x80
    cmpq $12, %rax
    root_assert 49
    leaq mutation_readback(%rip), %rdi
    leaq mutation_payload(%rip), %rsi
    movq $12, %rcx
    cld
    repe cmpsb
    root_assert 50

    /* Extend through seven deliberately fragmented clusters with partial-sector RMW. */
    movq $63, %rax
    leaq mutation_file_path(%rip), %rdi
    movq $12, %rsi
    leaq extension_payload(%rip), %rdx
    movq $3488, %rcx
    int $0x80
    cmpq $3488, %rax
    root_assert 59
    movq $59, %rax
    leaq mutation_file_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    testq %rax, %rax
    root_assert 60
    cmpl $3500, stat_record+12(%rip)
    root_assert 61
    movq $60, %rax
    leaq mutation_file_path(%rip), %rdi
    movq $12, %rsi
    leaq extension_readback(%rip), %rdx
    movq $3488, %rcx
    int $0x80
    cmpq $3488, %rax
    root_assert 62
    leaq extension_readback(%rip), %rdi
    leaq extension_payload(%rip), %rsi
    movq $3488, %rcx
    cld
    repe cmpsb
    root_assert 63

    /* Create and delete both a VFAT long-name file and a short 8.3 file. */
    movq $62, %rax
    leaq unlink_boot_marker_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jz unlink_first_boot
    cmpq $-17, %rax
    root_assert 78
    jmp unlink_second_boot
unlink_first_boot:
    movq $62, %rax
    leaq unlink_long_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 79
    movq $63, %rax
    leaq unlink_long_path(%rip), %rdi
    xorq %rsi, %rsi
    leaq old_long_payload(%rip), %rdx
    movq $16, %rcx
    int $0x80
    cmpq $16, %rax
    root_assert 80
    movq $62, %rax
    leaq unlink_short_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 81
    movq $63, %rax
    leaq unlink_short_path(%rip), %rdi
    xorq %rsi, %rsi
    leaq old_short_payload(%rip), %rdx
    movq $9, %rcx
    int $0x80
    cmpq $9, %rax
    root_assert 82
    movq $64, %rax
    leaq unlink_long_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 83
    movq $64, %rax
    leaq unlink_short_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 84
    movq $59, %rax
    leaq unlink_long_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    root_assert 85
    movq $59, %rax
    leaq unlink_short_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    root_assert 86
    movq $62, %rax
    leaq reuse_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 87
    movq $63, %rax
    leaq reuse_path(%rip), %rdi
    xorq %rsi, %rsi
    leaq reuse_payload(%rip), %rdx
    movq $11, %rcx
    int $0x80
    cmpq $11, %rax
    root_assert 88
    jmp unlink_verify_reuse
unlink_second_boot:
    movq $59, %rax
    leaq unlink_long_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    root_assert 85
    movq $59, %rax
    leaq unlink_short_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    root_assert 86
    movq $59, %rax
    leaq reuse_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    testq %rax, %rax
    root_assert 89
    cmpl $11, stat_record+12(%rip)
    root_assert 90
unlink_verify_reuse:
    leaq reuse_readback(%rip), %rdi
    movb $0xa5, %al
    movq $32, %rcx
    cld
    rep stosb
    movq $60, %rax
    leaq reuse_path(%rip), %rdi
    xorq %rsi, %rsi
    leaq reuse_readback(%rip), %rdx
    movq $32, %rcx
    int $0x80
    cmpq $11, %rax
    root_assert 91
    leaq reuse_readback(%rip), %rdi
    leaq reuse_payload(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    root_assert 92
    cmpb $0xa5, reuse_readback+11(%rip)
    root_assert 93

    /* mkdir-p creates Unicode directories; nested file operations survive a cold boot. */
    movq $65, %rax
    leaq mkdir_tree_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 112
    movq $59, %rax
    leaq mkdir_keep_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jz mkdir_second_boot
    cmpq $-2, %rax
    root_assert 113
    movq $62, %rax
    leaq mkdir_keep_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 114
    movq $63, %rax
    leaq mkdir_keep_path(%rip), %rdi
    xorq %rsi, %rsi
    leaq mkdir_payload(%rip), %rdx
    movq $13, %rcx
    int $0x80
    cmpq $13, %rax
    root_assert 115
    movq $65, %rax
    leaq mkdir_remove_unicode_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 129
    movq $66, %rax
    leaq mkdir_remove_unicode_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 130
    movq $59, %rax
    leaq mkdir_remove_unicode_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    root_assert 131
    movq $65, %rax
    leaq mkdir_remove_short_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 132
    movq $66, %rax
    leaq mkdir_remove_short_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 133
    movq $59, %rax
    leaq mkdir_remove_short_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    root_assert 134
    jmp mkdir_verify_io
mkdir_second_boot:
    cmpl $13, stat_record+12(%rip)
    root_assert 116
    movq $59, %rax
    leaq mkdir_remove_unicode_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    root_assert 135
    movq $59, %rax
    leaq mkdir_remove_short_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    root_assert 136
mkdir_verify_io:
    movq $60, %rax
    leaq mkdir_keep_path(%rip), %rdi
    xorq %rsi, %rsi
    leaq mkdir_readback(%rip), %rdx
    movq $13, %rcx
    int $0x80
    cmpq $13, %rax
    root_assert 117
    leaq mkdir_readback(%rip), %rdi
    leaq mkdir_payload(%rip), %rsi
    movq $13, %rcx
    cld
    repe cmpsb
    root_assert 118
    movq $66, %rax
    leaq root_path(%rip), %rdi
    int $0x80
    cmpq $-22, %rax
    root_assert 137
    movq $66, %rax
    leaq mkdir_dot_path(%rip), %rdi
    int $0x80
    cmpq $-22, %rax
    root_assert 138
    movq $66, %rax
    leaq mkdir_dotdot_path(%rip), %rdi
    int $0x80
    cmpq $-22, %rax
    root_assert 139
    movq $66, %rax
    leaq mkdir_tree_path(%rip), %rdi
    int $0x80
    cmpq $-39, %rax
    root_assert 140
    movq $59, %rax
    leaq mkdir_tree_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    testq %rax, %rax
    root_assert 141
    cmpb $0x10, stat_record+11(%rip)
    root_assert 142
    movq $61, %rax
    leaq mkdir_tree_path(%rip), %rdi
    leaq directory_record(%rip), %rsi
    movq $1, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $1, %rax
    root_assert 119
    leaq directory_record+766(%rip), %rdi
    leaq mkdir_keep_short_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    root_assert 120
    movq $59, %rax
    leaq mkdir_delete_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jz mkdir_delete_verified
    cmpq $-2, %rax
    root_assert 121
    movq $62, %rax
    leaq mkdir_delete_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 122
    movq $64, %rax
    leaq mkdir_delete_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 123
mkdir_delete_verified:
    movq $59, %rax
    leaq mkdir_delete_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    root_assert 124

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
    cmpq $1, %rax
    root_assert 30
    cmpq $4, %rcx
    root_assert 31
    leaq directory_record+766(%rip), %rdi
    leaq boot_marker_short_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    root_assert 51

    movq $61, %rax
    leaq root_path(%rip), %rdi
    leaq directory_record(%rip), %rsi
    movq $1, %rdx
    movq $4, %rcx
    int $0x80
    cmpq $1, %rax
    root_assert 52
    cmpq $5, %rcx
    root_assert 53
    leaq directory_record+766(%rip), %rdi
    leaq mutation_file_short_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    root_assert 54

    movq $61, %rax
    leaq root_path(%rip), %rdi
    leaq directory_record(%rip), %rsi
    movq $1, %rdx
    movq $5, %rcx
    int $0x80
    cmpq $1, %rax
    root_assert 55
    cmpq $6, %rcx
    root_assert 56

    movq $61, %rax
    leaq root_path(%rip), %rdi
    leaq directory_record(%rip), %rsi
    movq $1, %rdx
    movq $6, %rcx
    int $0x80
    cmpq $1, %rax
    root_assert 94
    cmpq $7, %rcx
    root_assert 95
    leaq directory_record+766(%rip), %rdi
    leaq reuse_short_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    root_assert 96

    movq $61, %rax
    leaq root_path(%rip), %rdi
    leaq directory_record(%rip), %rsi
    movq $1, %rdx
    movq $7, %rcx
    int $0x80
    cmpq $1, %rax
    root_assert 97
    cmpq $8, %rcx
    root_assert 98
    leaq directory_record(%rip), %rdi
    leaq mkdir_root_name(%rip), %rsi
    movq $10, %rcx
    cld
    repe cmpsb
    root_assert 125
    cmpb $0, (%rdi)
    root_assert 126

    /* Syscall 67 removes a complete mixed Unicode/8.3 tree and persists across reboot. */
    movq $59, %rax
    leaq remove_tree_marker_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jz remove_tree_second_boot
    cmpq $-2, %rax
    root_assert 143
    jmp remove_tree_first_boot

remove_tree_second_boot:
    movq $59, %rax
    leaq remove_tree_root_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    root_assert 144
    movq $59, %rax
    leaq remove_tree_file_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    root_assert 145
    movq $59, %rax
    leaq rename_recycle_unicode_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    testq %rax, %rax
    root_assert 146
    cmpl $3, stat_record+12(%rip)
    root_assert 147
    movq $59, %rax
    leaq remove_tree_reuse_file_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    root_assert 170
    movq $59, %rax
    leaq rename_move_directory_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    testq %rax, %rax
    root_assert 171
    movq $59, %rax
    leaq rename_old_directory_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    root_assert 172
    movq $59, %rax
    leaq rename_move_file_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    testq %rax, %rax
    root_assert 173
    cmpl $14, stat_record+12(%rip)
    root_assert 174
    movq $60, %rax
    leaq rename_move_file_path(%rip), %rdi
    xorq %rsi, %rsi
    leaq mkdir_readback(%rip), %rdx
    movq $14, %rcx
    int $0x80
    cmpq $14, %rax
    root_assert 175
    leaq mkdir_readback(%rip), %rdi
    leaq rename_move_payload(%rip), %rsi
    movq $14, %rcx
    cld
    repe cmpsb
    root_assert 176
    movq $59, %rax
    leaq rename_old_file_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    root_assert 177
    jmp remove_tree_boots_done

remove_tree_first_boot:
    movq $62, %rax
    leaq remove_tree_marker_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 148
    movq $65, %rax
    leaq remove_tree_empty_child_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 149
    movq $62, %rax
    leaq remove_tree_file_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 150
    movq $63, %rax
    leaq remove_tree_file_path(%rip), %rdi
    xorq %rsi, %rsi
    leaq remove_tree_old_payload(%rip), %rdx
    movq $700, %rcx
    int $0x80
    cmpq $700, %rax
    root_assert 151
    movq $62, %rax
    leaq remove_tree_short_file_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 152
    movq $63, %rax
    leaq remove_tree_short_file_path(%rip), %rdi
    xorq %rsi, %rsi
    leaq remove_tree_short_payload(%rip), %rdx
    movq $5, %rcx
    int $0x80
    cmpq $5, %rax
    root_assert 153
    movq $66, %rax
    leaq remove_tree_root_path(%rip), %rdi
    int $0x80
    cmpq $-39, %rax
    root_assert 154
    movq $67, %rax
    leaq remove_tree_file_path(%rip), %rdi
    int $0x80
    cmpq $-20, %rax
    root_assert 155
    movq $66, %rax
    leaq remove_tree_empty_child_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 156
    movq $67, %rax
    leaq remove_tree_root_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 157
    movq $59, %rax
    leaq remove_tree_root_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    root_assert 158
    movq $67, %rax
    leaq root_path(%rip), %rdi
    int $0x80
    cmpq $-22, %rax
    root_assert 159
    movq $67, %rax
    leaq mkdir_dot_path(%rip), %rdi
    int $0x80
    cmpq $-22, %rax
    root_assert 160
    movq $67, %rax
    leaq mkdir_dotdot_path(%rip), %rdi
    int $0x80
    cmpq $-22, %rax
    root_assert 161
    movq $65, %rax
    leaq remove_tree_empty_root_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 162
    movq $67, %rax
    leaq remove_tree_empty_root_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 163
    movq $65, %rax
    leaq remove_tree_reuse_dir_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 164
    movq $62, %rax
    leaq remove_tree_reuse_file_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 165
    movq $63, %rax
    leaq remove_tree_reuse_file_path(%rip), %rdi
    xorq %rsi, %rsi
    leaq remove_tree_new_payload(%rip), %rdx
    movq $3, %rcx
    int $0x80
    cmpq $3, %rax
    root_assert 166
    leaq remove_tree_readback(%rip), %rdi
    movb $0xa5, %al
    movq $32, %rcx
    cld
    rep stosb
    movq $60, %rax
    leaq remove_tree_reuse_file_path(%rip), %rdi
    xorq %rsi, %rsi
    leaq remove_tree_readback(%rip), %rdx
    movq $32, %rcx
    int $0x80
    cmpq $3, %rax
    root_assert 167
    leaq remove_tree_readback(%rip), %rdi
    leaq remove_tree_new_payload(%rip), %rsi
    movq $3, %rcx
    cld
    repe cmpsb
    root_assert 168
    cmpb $0xa5, remove_tree_readback+3(%rip)
    root_assert 169

    /* Rename the reclaimed 8.3 file to a Unicode LFN and move a directory across parents. */
    movq $68, %rax
    leaq remove_tree_reuse_file_path(%rip), %rdi
    leaq rename_recycle_unicode_path(%rip), %rsi
    int $0x80
    testq %rax, %rax
    root_assert 178
    movq $65, %rax
    leaq rename_source_directory_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 179
    movq $65, %rax
    leaq rename_destination_directory_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 180
    movq $62, %rax
    leaq rename_source_file_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    root_assert 181
    movq $63, %rax
    leaq rename_source_file_path(%rip), %rdi
    xorq %rsi, %rsi
    leaq rename_move_payload(%rip), %rdx
    movq $14, %rcx
    int $0x80
    cmpq $14, %rax
    root_assert 182
    movq $68, %rax
    leaq rename_source_dot_path(%rip), %rdi
    leaq rename_destination_dotdot_path(%rip), %rsi
    int $0x80
    testq %rax, %rax
    root_assert 183
    movq $68, %rax
    leaq rename_destination_keep_dot_path(%rip), %rdi
    leaq rename_destination_file_dotdot_path(%rip), %rsi
    int $0x80
    testq %rax, %rax
    root_assert 184

remove_tree_boots_done:

    movq $61, %rax
    leaq root_path(%rip), %rdi
    leaq directory_record(%rip), %rsi
    movq $1, %rdx
    movq $12, %rcx
    int $0x80
    testq %rax, %rax
    root_assert 127
    cmpq $12, %rcx
    root_assert 128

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

    movq $63, %rax
    leaq mutation_file_path(%rip), %rdi
    xorq %rsi, %rsi
    leaq mutation_payload(%rip), %rdx
    movq $4097, %rcx
    int $0x80
    cmpq $-7, %rax
    root_assert 57

    movq $63, %rax
    leaq mutation_file_path(%rip), %rdi
    xorq %rsi, %rsi
    movabsq $0x50002000, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-14, %rax
    root_assert 58

    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
    jmp .

user_exit:
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
    jmp .

malformed_chain_test:
    movq $59, %rax
    leaq mutation_file_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    testq %rax, %rax
    root_assert 66
    cmpl $3500, stat_record+12(%rip)
    root_assert 67
    movq $63, %rax
    leaq mutation_file_path(%rip), %rdi
    movq $3500, %rsi
    leaq out_of_space_probe(%rip), %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-5, %rax
    root_assert 68
    movq $59, %rax
    leaq mutation_file_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    testq %rax, %rax
    root_assert 69
    cmpl $3500, stat_record+12(%rip)
    root_assert 70
    jmp user_exit

out_of_space_test:
    movq $59, %rax
    leaq mutation_file_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    testq %rax, %rax
    root_assert 71
    cmpl $3500, stat_record+12(%rip)
    root_assert 72
    movq $63, %rax
    leaq mutation_file_path(%rip), %rdi
    movq $3500, %rsi
    leaq out_of_space_probe(%rip), %rdx
    movq $85, %rcx
    int $0x80
    cmpq $-28, %rax
    root_assert 73
    movq $59, %rax
    leaq mutation_file_path(%rip), %rdi
    leaq stat_record(%rip), %rsi
    int $0x80
    testq %rax, %rax
    root_assert 74
    cmpl $3500, stat_record+12(%rip)
    root_assert 75
    movq $60, %rax
    leaq mutation_file_path(%rip), %rdi
    movq $12, %rsi
    leaq extension_readback(%rip), %rdx
    movq $3488, %rcx
    int $0x80
    cmpq $3488, %rax
    root_assert 76
    leaq extension_readback(%rip), %rdi
    leaq extension_payload(%rip), %rsi
    movq $3488, %rcx
    cld
    repe cmpsb
    root_assert 77
    jmp user_exit

.section .rodata,"a",@progbits
root_path:
    .byte 0
boot_marker_path:
    .ascii "ABI-BOOT.FLG"
    .byte 0
mutation_file_path:
    .ascii "ABI-DATA.BIN"
    .byte 0
unlink_boot_marker_path:
    .ascii "DELETE-BOOT.FLG"
    .byte 0
unlink_long_path:
    .ascii "DELETE-LONG.TXT"
    .byte 0
unlink_short_path:
    .ascii "DELSHORT.BIN"
    .byte 0
reuse_path:
    .ascii "REUSE.BIN"
    .byte 0
mkdir_tree_path:
    .byte 0xe9,0xa1,0xb9,0xe7,0x9b,0xae,0xf0,0x9f,0x98,0x80,0x2f
    .byte 0xe8,0xb5,0x84,0xe6,0x96,0x99,0x2f,0x44,0x45,0x45,0x50,0
mkdir_keep_path:
    .byte 0xe9,0xa1,0xb9,0xe7,0x9b,0xae,0xf0,0x9f,0x98,0x80,0x2f
    .byte 0xe8,0xb5,0x84,0xe6,0x96,0x99,0x2f,0x44,0x45,0x45,0x50,0x2f
    .ascii "KEEP.TXT"
    .byte 0
mkdir_delete_path:
    .byte 0xe9,0xa1,0xb9,0xe7,0x9b,0xae,0xf0,0x9f,0x98,0x80,0x2f
    .byte 0xe8,0xb5,0x84,0xe6,0x96,0x99,0x2f,0x44,0x45,0x45,0x50,0x2f
    .ascii "DELETE.TMP"
    .byte 0
mkdir_remove_unicode_path:
    .byte 0xe9,0xa1,0xb9,0xe7,0x9b,0xae,0xf0,0x9f,0x98,0x80,0x2f
    .byte 0xe8,0xb5,0x84,0xe6,0x96,0x99,0x2f
    .ascii "EMPTY"
    .byte 0xf0,0x9f,0x98,0x80,0
mkdir_remove_short_path:
    .ascii "TMPDIR"
    .byte 0
mkdir_dot_path:
    .byte 0xe9,0xa1,0xb9,0xe7,0x9b,0xae,0xf0,0x9f,0x98,0x80,0x2f,0x2e,0
mkdir_dotdot_path:
    .byte 0xe9,0xa1,0xb9,0xe7,0x9b,0xae,0xf0,0x9f,0x98,0x80,0x2f,0x2e,0x2e,0
remove_tree_marker_path:
    .ascii "TREE-DONE.FLG"
    .byte 0
remove_tree_root_path:
    .byte 0x54,0x72,0x65,0x65,0xf0,0x9f,0x98,0x80,0
remove_tree_empty_child_path:
    .byte 0x54,0x72,0x65,0x65,0xf0,0x9f,0x98,0x80,0x2f
    .byte 0xe5,0xad,0x90,0xe7,0x9b,0xae,0x2f,0x45,0x4d,0x50,0x54,0x59
    .byte 0xf0,0x9f,0x98,0x80,0
remove_tree_file_path:
    .byte 0x54,0x72,0x65,0x65,0xf0,0x9f,0x98,0x80,0x2f
    .byte 0xe6,0x96,0x87,0xe6,0xa1,0xa3,0xf0,0x9f,0x98,0x80
    .ascii ".TXT"
    .byte 0
remove_tree_short_file_path:
    .byte 0x54,0x72,0x65,0x65,0xf0,0x9f,0x98,0x80,0x2f
    .byte 0xe5,0xad,0x90,0xe7,0x9b,0xae,0x2f,0x41,0x2e,0x54,0x58,0x54,0
remove_tree_empty_root_path:
    .ascii "EMPTYTREE"
    .byte 0
remove_tree_reuse_dir_path:
    .ascii "RECYCLE"
    .byte 0
remove_tree_reuse_file_path:
    .ascii "RECYCLE/NEW.TXT"
    .byte 0
rename_recycle_unicode_path:
    .ascii "RECYCLE/"
    .byte 0xe5,0xb7,0xb2,0xe7,0xa7,0xbb,0xe5,0x8a,0xa8,0xf0,0x9f,0x98,0x80
    .ascii ".TXT"
    .byte 0
rename_source_directory_path:
    .ascii "MOVE-SOURCE/CHILD"
    .byte 0
rename_destination_directory_path:
    .ascii "MOVE-DEST"
    .byte 0
rename_source_file_path:
    .ascii "MOVE-SOURCE/CHILD/KEEP.TXT"
    .byte 0
rename_source_dot_path:
    .ascii "MOVE-SOURCE/./CHILD"
    .byte 0
rename_destination_dotdot_path:
    .ascii "MOVE-DEST/../MOVE-DEST/Moved"
    .byte 0xf0,0x9f,0x98,0x80,0
rename_destination_keep_dot_path:
    .ascii "MOVE-DEST/Moved"
    .byte 0xf0,0x9f,0x98,0x80
    .ascii "/./KEEP.TXT"
    .byte 0
rename_destination_file_dotdot_path:
    .ascii "MOVE-DEST/../MOVE-DEST/Moved"
    .byte 0xf0,0x9f,0x98,0x80
    .ascii "/MOVED.BIN"
    .byte 0
rename_move_directory_path:
    .ascii "MOVE-DEST/Moved"
    .byte 0xf0,0x9f,0x98,0x80,0
rename_old_directory_path:
    .ascii "MOVE-SOURCE/CHILD"
    .byte 0
rename_move_file_path:
    .ascii "MOVE-DEST/Moved"
    .byte 0xf0,0x9f,0x98,0x80
    .ascii "/MOVED.BIN"
    .byte 0
rename_old_file_path:
    .ascii "MOVE-SOURCE/CHILD/KEEP.TXT"
    .byte 0
reuse_short_name:
    .ascii "REUSE   BIN"
mkdir_keep_short_name:
    .ascii "KEEP    TXT"
mkdir_root_name:
    .byte 0xe9,0xa1,0xb9,0xe7,0x9b,0xae,0xf0,0x9f,0x98,0x80,0
boot_marker_short_name:
    .ascii "ABI-BOOTFLG"
mutation_file_short_name:
    .ascii "ABI-DATABIN"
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
malformed_flag_path:
    .ascii "MALFORM.FLG"
    .byte 0
no_space_flag_path:
    .ascii "NOSPACE.FLG"
    .byte 0
expected_bytes:
    .byte 0x37,0x48,0x59,0x6a,0x7b,0x8c,0x9d,0xae
    .byte 0xbf,0xd0,0xe1,0xf2,0x03,0x14,0x25,0x36
    .byte 0x47,0x58,0x69,0x7a,0x8b,0x9c,0xad,0xbe
mutation_payload:
    .ascii "FAT32-REBOOT"
old_long_payload:
    .ascii "old-long-payload"
old_short_payload:
    .ascii "old-short"
reuse_payload:
    .ascii "replacement"
mkdir_payload:
    .ascii "mkdir-data!!!"
extension_payload:
    .fill 3488,1,0x5a
out_of_space_probe:
    .fill 85,1,0x33
remove_tree_old_payload:
    .fill 700,1,0x6b
remove_tree_short_payload:
    .ascii "short"
remove_tree_new_payload:
    .ascii "NEW"
rename_move_payload:
    .ascii "directory-data"
.section .data,"aw",@progbits
.align 8
stat_record:
    .zero 16
.align 8
directory_record:
    .zero 788
read_buffer:
    .zero 24
mutation_readback:
    .zero 12
extension_readback:
    .zero 3488
reuse_readback:
    .zero 32
.align 8
mkdir_readback:
    .zero 16
remove_tree_readback:
    .zero 32
