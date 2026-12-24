.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    /* Establish that this ELF is actually running as an untrusted CPL3 task. */
    movq $1, %rax
    movq $1, %rdi
    int $0x80

    /* Prove the ELF's separate writable PT_LOAD remains usable. */
    movq $0x4e535441, user_data_probe(%rip)
    cmpq $0x4e535441, user_data_probe(%rip)
    jne user_a_unexpected_return
    movq $1, %rax
    movq $5, %rdi
    int $0x80

    /* Invalid user path and malformed/missing names must return bounded errno. */
    movq $10, %rax
    movabsq $0x50002000, %rdi
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return

    movq $10, %rax
    leaq invalid_path(%rip), %rdi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return

    movq $10, %rax
    leaq missing_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return

    /* The additive long-name ABI rejects inaccessible and oversized buffers. */
    movq $79, %rax
    leaq root_path(%rip), %rdi
    movabsq $0x50002000, %rsi
    movq $1, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return

    movq $79, %rax
    leaq root_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $33, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-7, %rax
    jne user_a_unexpected_return

    /* Legacy syscall 44 keeps its stable short-name record ABI. */
    movq $44, %rax
    leaq root_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $1, %rax
    jb user_a_unexpected_return
    cmpq $32, %rax
    ja user_a_unexpected_return

    movq $44, %rax
    leaq bigdir_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $32, %rax
    jne user_a_unexpected_return
    cmpq $32, %rcx
    jne user_a_unexpected_return

    movq $44, %rax
    leaq bigdir_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    movq $32, %rcx
    int $0x80
    cmpq $8, %rax
    jne user_a_unexpected_return
    cmpq $40, %rcx
    jne user_a_unexpected_return
    leaq directory_buffer(%rip), %rdi
    leaq page_two_first_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return

    movq $44, %rax
    leaq bigdir_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    movq $40, %rcx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    cmpq $40, %rcx
    jne user_a_unexpected_return

    movq $44, %rax
    leaq web_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $2, %rax
    jne user_a_unexpected_return
    leaq directory_buffer(%rip), %rdi
    leaq assets_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    cmpb $0x10, directory_buffer+11(%rip)
    jne user_a_unexpected_return
    leaq directory_buffer+16(%rip), %rdi
    leaq hello_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    cmpb $0x20, directory_buffer+27(%rip)
    jne user_a_unexpected_return
    cmpl $6, directory_buffer+28(%rip)
    jne user_a_unexpected_return

    movq $44, %rax
    leaq assets_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $1, %rax
    jb user_a_unexpected_return
    cmpq $32, %rax
    ja user_a_unexpected_return
    leaq directory_buffer(%rip), %rdi
    leaq note_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    cmpb $0x20, directory_buffer+11(%rip)
    jne user_a_unexpected_return
    cmpl $4, directory_buffer+12(%rip)
    je user_a_assets_note_size_ok
    cmpl $6, directory_buffer+12(%rip)
    jne user_a_unexpected_return
user_a_assets_note_size_ok:

    /* Invalid path components, output addresses and unbounded requests fail closed. */
    movq $44, %rax
    leaq bad_directory_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return
    movq $44, %rax
    leaq web_path(%rip), %rdi
    movabsq $0x50002000, %rsi
    movq $1, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $44, %rax
    leaq web_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    xorq %rdx, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-7, %rax
    jne user_a_unexpected_return
    movq $44, %rax
    leaq web_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $1, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    cmpq $1, %rcx
    jne user_a_unexpected_return
    leaq directory_buffer(%rip), %rdi
    leaq assets_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $44, %rax
    leaq web_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    cmpq $2, %rcx
    jne user_a_unexpected_return
    leaq directory_buffer(%rip), %rdi
    leaq hello_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $44, %rax
    leaq web_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $1, %rdx
    movq $2, %rcx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    cmpq $2, %rcx
    jne user_a_unexpected_return
    movq $44, %rax
    leaq web_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $33, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-7, %rax
    jne user_a_unexpected_return

    /* stat returns one 16-byte metadata record for a path, without opening it. */
    movq $56, %rax
    leaq root_path(%rip), %rdi
    leaq stat_buffer(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    leaq stat_buffer(%rip), %rdi
    leaq root_stat_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    cmpb $0x10, stat_buffer+11(%rip)
    jne user_a_unexpected_return
    cmpl $0, stat_buffer+12(%rip)
    jne user_a_unexpected_return

    movq $56, %rax
    leaq web_path(%rip), %rdi
    leaq stat_buffer(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    leaq stat_buffer(%rip), %rdi
    leaq web_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    cmpb $0x10, stat_buffer+11(%rip)
    jne user_a_unexpected_return
    cmpl $0, stat_buffer+12(%rip)
    jne user_a_unexpected_return

    movq $56, %rax
    leaq read_only_path(%rip), %rdi
    leaq stat_buffer(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    leaq stat_buffer(%rip), %rdi
    leaq readonly_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    cmpb $0x21, stat_buffer+11(%rip)
    jne user_a_unexpected_return
    cmpl $9, stat_buffer+12(%rip)
    jne user_a_unexpected_return

    movq $56, %rax
    leaq nested_note_path(%rip), %rdi
    leaq stat_buffer(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    leaq stat_buffer(%rip), %rdi
    leaq note_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    cmpb $0x20, stat_buffer+11(%rip)
    jne user_a_unexpected_return
    cmpl $4, stat_buffer+12(%rip)
    je user_a_stat_note_size_ok
    cmpl $6, stat_buffer+12(%rip)
    jne user_a_unexpected_return
user_a_stat_note_size_ok:

    movq $56, %rax
    leaq bad_directory_path(%rip), %rdi
    leaq stat_buffer(%rip), %rsi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return
    movq $56, %rax
    leaq missing_path(%rip), %rdi
    leaq stat_buffer(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $56, %rax
    leaq file_as_dir_path(%rip), %rdi
    leaq stat_buffer(%rip), %rsi
    int $0x80
    cmpq $-20, %rax
    jne user_a_unexpected_return
    movq $56, %rax
    movabsq $0x50002000, %rdi
    leaq stat_buffer(%rip), %rsi
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $56, %rax
    leaq read_only_path(%rip), %rdi
    movabsq $0x50002000, %rsi
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $76, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    movq $1, %rax
    movq $56, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    /* Open the known disk file and retain its task-bound opaque handle. */
    movq $10, %rax
    leaq probe_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    je user_a_open_persisted_probe
    testq %rax, %rax
    jle user_a_unexpected_return
    movq $0, rename_cold_mode(%rip)
    jmp user_a_probe_opened
user_a_open_persisted_probe:
    movq $10, %rax
    leaq persist_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    je user_a_open_moved_probe
    testq %rax, %rax
    jle user_a_unexpected_return
    movq $1, rename_cold_mode(%rip)
    jmp user_a_probe_opened
user_a_open_moved_probe:
    movq $10, %rax
    leaq nested_move_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq $2, rename_cold_mode(%rip)
user_a_probe_opened:
    movq %rax, %r12

    /* Append-open is root-only, existing-file-only, and starts at the exact EOF. */
    movq $49, %rax
    leaq missing_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $49, %rax
    leaq web_path(%rip), %rdi
    int $0x80
    cmpq $-21, %rax
    jne user_a_unexpected_return
    movq $49, %rax
    leaq read_only_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne user_a_unexpected_return
    cmpq $0, rename_cold_mode(%rip)
    jne user_a_append_readback
    movq $49, %rax
    leaq nested_note_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $18, %rax
    movq %r13, %rdi
    leaq append_tail(%rip), %rsi
    movq $2, %rdx
    int $0x80
    cmpq $2, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
user_a_append_readback:
    movq $10, %rax
    leaq nested_note_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $11, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $6, %rdx
    int $0x80
    cmpq $6, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq append_expected(%rip), %rsi
    movq $6, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $68, %rdi
    int $0x80

    /* chmod is root-only, accepts only boolean modes, and preserves file data. */
    movq $51, %rax
    movabsq $0x50002000, %rdi
    xorq %rsi, %rsi
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $51, %rax
    leaq chmod_path(%rip), %rdi
    movq $2, %rsi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return
    movq $51, %rax
    leaq invalid_path(%rip), %rdi
    xorq %rsi, %rsi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return
    movq $51, %rax
    leaq missing_path(%rip), %rdi
    xorq %rsi, %rsi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $51, %rax
    leaq web_path(%rip), %rdi
    xorq %rsi, %rsi
    int $0x80
    cmpq $-21, %rax
    jne user_a_unexpected_return
    cmpq $0, rename_cold_mode(%rip)
    jne user_a_chmod_cold_boot
    movq $51, %rax
    leaq chmod_path(%rip), %rdi
    movq $1, %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $49, %rax
    leaq chmod_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne user_a_unexpected_return
    movq $51, %rax
    leaq chmod_path(%rip), %rdi
    xorq %rsi, %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $49, %rax
    leaq chmod_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    movq $51, %rax
    leaq chmod_path(%rip), %rdi
    movq $1, %rsi
    int $0x80
    cmpq $-16, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r14, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $51, %rax
    leaq chmod_path(%rip), %rdi
    movq $1, %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $71, %rdi
    int $0x80
    jmp user_a_chmod_done
user_a_chmod_cold_boot:
    /* The prior BIOS/QEMU run left CHMOD.TXT read-only on persistent media. */
    movq $49, %rax
    leaq chmod_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne user_a_unexpected_return
    movq $51, %rax
    leaq chmod_path(%rip), %rdi
    xorq %rsi, %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $49, %rax
    leaq chmod_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    movq $51, %rax
    leaq chmod_path(%rip), %rdi
    movq $1, %rsi
    int $0x80
    cmpq $-16, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r14, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $51, %rax
    leaq chmod_path(%rip), %rdi
    movq $1, %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $72, %rdi
    int $0x80
user_a_chmod_done:
    cmpq $0, rename_cold_mode(%rip)
    jne user_a_truncate_cold_boot
    /* truncate is OS_ROOT-only, rejects unsafe/busy targets and frees a multi-cluster chain. */
    movq $50, %rax
    movabsq $0x50002000, %rdi
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $50, %rax
    leaq invalid_path(%rip), %rdi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return
    movq $50, %rax
    leaq missing_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $50, %rax
    leaq web_path(%rip), %rdi
    int $0x80
    cmpq $-21, %rax
    jne user_a_unexpected_return
    movq $50, %rax
    leaq read_only_path(%rip), %rdi
    int $0x80
    cmpq $-13, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq truncate_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    movq $50, %rax
    leaq truncate_path(%rip), %rdi
    int $0x80
    cmpq $-16, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r14, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $50, %rax
    leaq truncate_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq truncate_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    movq $11, %rax
    movq %r14, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r14, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $44, %rax
    leaq root_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    xorq %r15, %r15
user_a_truncate_directory_loop:
    cmpq %r14, %r15
    jae user_a_unexpected_return
    movq %r15, %rbx
    shlq $4, %rbx
    leaq directory_buffer(%rip), %rdi
    addq %rbx, %rdi
    leaq truncate_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    je user_a_truncate_directory_match
    incq %r15
    jmp user_a_truncate_directory_loop
user_a_truncate_directory_match:
    leaq directory_buffer(%rip), %rdi
    addq %rbx, %rdi
    cmpb $0x20, 11(%rdi)
    jne user_a_unexpected_return
    cmpl $0, 12(%rdi)
    jne user_a_unexpected_return
    movq $19, %rax
    leaq truncate_reuse_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    leaq user_buffer(%rip), %rdi
    movq $700, %rcx
    movb $0x5a, %al
    cld
    rep stosb
    movq $18, %rax
    movq %r14, %rdi
    leaq user_buffer(%rip), %rsi
    movq $700, %rdx
    int $0x80
    cmpq $700, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r14, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $69, %rdi
    int $0x80
    jmp user_a_after_truncate_tests

user_a_truncate_cold_boot:
    /* A second BIOS/QEMU boot must still see the same directory entry as empty. */
    movq $10, %rax
    leaq truncate_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    movq $11, %rax
    movq %r14, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r14, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq truncate_reuse_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    movq $11, %rax
    movq %r14, %rdi
    leaq user_buffer(%rip), %rsi
    movq $700, %rdx
    int $0x80
    cmpq $700, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    xorq %r15, %r15
user_a_truncate_reuse_verify_loop:
    cmpq $700, %r15
    jae user_a_truncate_reuse_verify_done
    cmpb $0x5a, (%rdi)
    jne user_a_unexpected_return
    incq %rdi
    incq %r15
    jmp user_a_truncate_reuse_verify_loop
user_a_truncate_reuse_verify_done:
    movq $12, %rax
    movq %r14, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $70, %rdi
    int $0x80
user_a_after_truncate_tests:

    /* Invalid descriptor, excessive count and bad output pointer are rejected. */
    movq $11, %rax
    movq $99, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-9, %rax
    jne user_a_unexpected_return

    movq $11, %rax
    movq %r12, %rdi
    leaq user_buffer(%rip), %rsi
    movq $4097, %rdx
    int $0x80
    cmpq $-7, %rax
    jne user_a_unexpected_return

    movq $11, %rax
    movq %r12, %rdi
    movabsq $0x50002000, %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return

    /* Absolute seek supports rereads, rejects out-of-range offsets without moving, and permits EOF. */
    movq $55, %rax
    movq %r12, %rdi
    xorq %rsi, %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $11, %rax
    movq %r12, %rdi
    leaq user_buffer(%rip), %rsi
    movq $7, %rdx
    int $0x80
    cmpq $7, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq probe_text(%rip), %rsi
    movq $7, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $55, %rax
    movq %r12, %rdi
    movq $2, %rsi
    int $0x80
    cmpq $2, %rax
    jne user_a_unexpected_return
    movq $11, %rax
    movq %r12, %rdi
    leaq user_buffer+8(%rip), %rsi
    movq $5, %rdx
    int $0x80
    cmpq $5, %rax
    jne user_a_unexpected_return
    leaq user_buffer+8(%rip), %rdi
    leaq probe_text+2(%rip), %rsi
    movq $5, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $55, %rax
    movq %r12, %rdi
    movq $41, %rsi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return
    movq $55, %rax
    movq %r12, %rdi
    movq $-1, %rsi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return
    movq $11, %rax
    movq %r12, %rdi
    leaq user_buffer+7(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    leaq user_buffer+7(%rip), %rdi
    leaq probe_text+7(%rip), %rsi
    movq $1, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $11, %rax
    movq %r12, %rdi
    leaq user_buffer+8(%rip), %rsi
    movq $32, %rdx
    int $0x80
    cmpq $32, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq probe_text(%rip), %rsi
    movq $40, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $55, %rax
    movq %r12, %rdi
    movq $40, %rsi
    int $0x80
    cmpq $40, %rax
    jne user_a_unexpected_return
    /* A read exactly at EOF returns zero without changing the buffer. */
    movq $11, %rax
    movq %r12, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $55, %rax
    movq $99, %rdi
    xorq %rsi, %rsi
    int $0x80
    cmpq $-9, %rax
    jne user_a_unexpected_return

    /* Positioned reads return bytes at any offset without moving the read cursor. */
    movq $55, %rax
    movq %r12, %rdi
    movq $7, %rsi
    int $0x80
    cmpq $7, %rax
    jne user_a_unexpected_return
    movq $57, %rax
    movq %r12, %rdi
    movq $2, %rsi
    leaq user_buffer(%rip), %rdx
    movq $5, %rcx
    int $0x80
    cmpq $5, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq probe_text+2(%rip), %rsi
    movq $5, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $11, %rax
    movq %r12, %rdi
    leaq user_buffer+8(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    leaq user_buffer+8(%rip), %rdi
    leaq probe_text+7(%rip), %rsi
    movq $1, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $57, %rax
    movq %r12, %rdi
    movq $39, %rsi
    leaq user_buffer+16(%rip), %rdx
    movq $4, %rcx
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    leaq user_buffer+16(%rip), %rdi
    leaq probe_text+39(%rip), %rsi
    movq $1, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $57, %rax
    movq %r12, %rdi
    movq $40, %rsi
    leaq user_buffer(%rip), %rdx
    movq $1, %rcx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $57, %rax
    movq %r12, %rdi
    movq $99, %rsi
    leaq user_buffer(%rip), %rdx
    movq $1, %rcx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $57, %rax
    movq %r12, %rdi
    movq $-1, %rsi
    leaq user_buffer(%rip), %rdx
    movq $1, %rcx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $11, %rax
    movq %r12, %rdi
    leaq user_buffer(%rip), %rsi
    movq $32, %rdx
    int $0x80
    cmpq $32, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq probe_text+8(%rip), %rsi
    movq $32, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $57, %rax
    movq %r12, %rdi
    xorq %rsi, %rsi
    movabsq $0x50002000, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $57, %rax
    movq %r12, %rdi
    xorq %rsi, %rsi
    leaq user_buffer(%rip), %rdx
    movq $4097, %rcx
    int $0x80
    cmpq $-7, %rax
    jne user_a_unexpected_return
    movq $57, %rax
    movq $99, %rdi
    xorq %rsi, %rsi
    leaq user_buffer(%rip), %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-9, %rax
    jne user_a_unexpected_return
    /* RAX=58 overwrites or extends at EOF; sequential write must use the latest EOF. */
    cmpq $0, rename_cold_mode(%rip)
    jne user_a_pwrite_cold_boot
    movq $19, %rax
    leaq pwrite_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    movq $18, %rax
    movq %r14, %rdi
    leaq pwrite_base(%rip), %rsi
    movq $3, %rdx
    int $0x80
    cmpq $3, %rax
    jne user_a_unexpected_return

    movq $58, %rax
    movq $99, %rdi
    xorq %rsi, %rsi
    leaq pwrite_middle(%rip), %rdx
    movq $2, %rcx
    int $0x80
    cmpq $-9, %rax
    jne user_a_unexpected_return
    movq $58, %rax
    movq %r12, %rdi
    xorq %rsi, %rsi
    leaq pwrite_middle(%rip), %rdx
    movq $2, %rcx
    int $0x80
    cmpq $-13, %rax
    jne user_a_unexpected_return
    movq $58, %rax
    movq %r14, %rdi
    movq $4, %rsi
    leaq pwrite_middle(%rip), %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return
    movq $58, %rax
    movq %r14, %rdi
    xorq %rsi, %rsi
    movabsq $0x50002000, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $58, %rax
    movq %r14, %rdi
    xorq %rsi, %rsi
    leaq pwrite_middle(%rip), %rdx
    movq $4097, %rcx
    int $0x80
    cmpq $-7, %rax
    jne user_a_unexpected_return

    movq $58, %rax
    movq %r14, %rdi
    movq $1, %rsi
    leaq pwrite_middle(%rip), %rdx
    movq $2, %rcx
    int $0x80
    cmpq $2, %rax
    jne user_a_unexpected_return
    movq $58, %rax
    movq %r14, %rdi
    movq $3, %rsi
    leaq pwrite_extension(%rip), %rdx
    movq $1, %rcx
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movq $58, %rax
    movq %r14, %rdi
    movq $4, %rsi
    xorq %rdx, %rdx
    xorq %rcx, %rcx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $18, %rax
    movq %r14, %rdi
    leaq pwrite_suffix(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r14, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq pwrite_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    jmp user_a_pwrite_verify

user_a_pwrite_cold_boot:
    movq $10, %rax
    leaq pwrite_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
user_a_pwrite_verify:
    movq $11, %rax
    movq %r14, %rdi
    leaq user_buffer(%rip), %rsi
    movq $5, %rdx
    int $0x80
    cmpq $5, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq pwrite_expected(%rip), %rsi
    movq $5, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r14, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $77, %rdi
    int $0x80
    movq $1, %rax
    movq $75, %rdi
    int $0x80

    /* RAX=48 renames or moves only closed regular files; it never replaces. */
    cmpq $0, rename_cold_mode(%rip)
    jne user_a_rename_busy_cold
    movq $48, %rax
    leaq probe_path(%rip), %rdi
    leaq persist_path(%rip), %rsi
    int $0x80
    jmp user_a_rename_busy_checked
user_a_rename_busy_cold:
    cmpq $2, rename_cold_mode(%rip)
    je user_a_rename_busy_moved
    movq $48, %rax
    leaq persist_path(%rip), %rdi
    leaq probe_path(%rip), %rsi
    int $0x80
    jmp user_a_rename_busy_checked
user_a_rename_busy_moved:
    movq $48, %rax
    leaq nested_move_path(%rip), %rdi
    leaq persist_path(%rip), %rsi
    int $0x80
user_a_rename_busy_checked:
    cmpq $-16, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    cmpq $0, rename_cold_mode(%rip)
    jne user_a_rename_cold_persistence

    movq $48, %rax
    leaq invalid_path(%rip), %rdi
    leaq persist_path(%rip), %rsi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return
    movq $48, %rax
    leaq probe_path(%rip), %rdi
    leaq invalid_path(%rip), %rsi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return
    movq $48, %rax
    leaq probe_path(%rip), %rdi
    movabsq $0x50002000, %rsi
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $48, %rax
    leaq missing_unlink_path(%rip), %rdi
    leaq persist_path(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $48, %rax
    leaq probe_path(%rip), %rdi
    leaq missing_parent_move_path(%rip), %rsi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $48, %rax
    leaq web_path(%rip), %rdi
    leaq assets_path(%rip), %rsi
    int $0x80
    cmpq $-40, %rax
    jne user_a_unexpected_return
    movq $48, %rax
    leaq probe_path(%rip), %rdi
    leaq web_path(%rip), %rsi
    int $0x80
    cmpq $-17, %rax
    jne user_a_unexpected_return
    movq $48, %rax
    leaq probe_path(%rip), %rdi
    leaq nested_note_path(%rip), %rsi
    int $0x80
    cmpq $-17, %rax
    jne user_a_unexpected_return
    movq $48, %rax
    leaq probe_path(%rip), %rdi
    leaq persist_path(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $48, %rax
    leaq persist_path(%rip), %rdi
    leaq nested_persist_path(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq probe_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq nested_persist_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r12
    movq $11, %rax
    movq %r12, %rdi
    leaq user_buffer(%rip), %rsi
    movq $40, %rdx
    int $0x80
    cmpq $40, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq probe_text(%rip), %rsi
    movq $40, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $48, %rax
    leaq nested_persist_path(%rip), %rdi
    leaq persist_path(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq probe_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq persist_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r12
    movq $11, %rax
    movq %r12, %rdi
    leaq user_buffer(%rip), %rsi
    movq $40, %rdx
    int $0x80
    cmpq $40, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq probe_text(%rip), %rsi
    movq $40, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    cmpq $0, rename_cold_mode(%rip)
    jne user_a_after_rename_persistence
    movq $1, %rax
    movq $66, %rdi
    int $0x80
    jmp user_a_after_rename_persistence

user_a_rename_cold_persistence:
    cmpq $2, rename_cold_mode(%rip)
    je user_a_move_cold_persistence
    movq $48, %rax
    leaq persist_path(%rip), %rdi
    leaq probe_path(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $48, %rax
    leaq probe_path(%rip), %rdi
    leaq persist_path(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $67, %rdi
    int $0x80
    jmp user_a_after_rename_persistence
user_a_move_cold_persistence:
    movq $48, %rax
    leaq nested_move_path(%rip), %rdi
    leaq persist_path(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq nested_move_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $67, %rdi
    int $0x80
user_a_after_rename_persistence:
    movq $10, %rax
    leaq persist_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r12

    /* Create a new regular file, append in two writes, then read it back. */
    movq $19, %rax
    movabsq $0x50002000, %rdi
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $19, %rax
    leaq invalid_path(%rip), %rdi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return
    movq $19, %rax
    leaq write_path(%rip), %rdi
    int $0x80
    cmpq $-17, %rax
    je user_a_cold_boot_readback
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13

    /* Exclusive create must reject duplicates without consuming another fd. */
    movq $19, %rax
    leaq write_path(%rip), %rdi
    int $0x80
    cmpq $-17, %rax
    jne user_a_unexpected_return

    movq $55, %rax
    movq %r13, %rdi
    xorq %rsi, %rsi
    int $0x80
    cmpq $-13, %rax
    jne user_a_unexpected_return
    movq $57, %rax
    movq %r13, %rdi
    xorq %rsi, %rsi
    leaq user_buffer(%rip), %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-13, %rax
    jne user_a_unexpected_return

    /* Read-only descriptors, invalid pointers, and oversized writes are denied. */
    movq $18, %rax
    movq %r12, %rdi
    leaq write_text(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-13, %rax
    jne user_a_unexpected_return
    movq $18, %rax
    movq %r13, %rdi
    movabsq $0x50002000, %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $18, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $4097, %rdx
    int $0x80
    cmpq $-7, %rax
    jne user_a_unexpected_return
    movq $18, %rax
    movq %r13, %rdi
    leaq write_text(%rip), %rsi
    movq $17, %rdx
    int $0x80
    cmpq $17, %rax
    jne user_a_unexpected_return
    movq $18, %rax
    movq %r13, %rdi
    leaq write_text+17(%rip), %rsi
    movq $write_text_len-17, %rdx
    int $0x80
    cmpq $write_text_len-17, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq write_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $11, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $write_text_len, %rdx
    int $0x80
    cmpq $write_text_len, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq write_text(%rip), %rsi
    movq $write_text_len, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    /* The same append API must create and read back a file in an existing subdirectory. */
    movq $19, %rax
    leaq nested_write_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $18, %rax
    movq %r13, %rdi
    leaq nested_write_text(%rip), %rsi
    movq $11, %rdx
    int $0x80
    cmpq $11, %rax
    jne user_a_unexpected_return
    movq $18, %rax
    movq %r13, %rdi
    leaq nested_write_text+11(%rip), %rsi
    movq $nested_write_text_len-11, %rdx
    int $0x80
    cmpq $nested_write_text_len-11, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq nested_write_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $11, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $nested_write_text_len, %rdx
    int $0x80
    cmpq $nested_write_text_len, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq nested_write_text(%rip), %rsi
    movq $nested_write_text_len, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    /* mkdir creates one 8.3 directory; list it and write/read a child file. */
    movq $45, %rax
    leaq mkdir_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $45, %rax
    leaq mkdir_path(%rip), %rdi
    int $0x80
    cmpq $-17, %rax
    jne user_a_unexpected_return
    movq $45, %rax
    leaq mkdir_bad_path(%rip), %rdi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return
    movq $44, %rax
    leaq assets_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $3, %rax
    jne user_a_unexpected_return
    leaq directory_buffer+32(%rip), %rdi
    leaq created_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    cmpb $0x10, directory_buffer+43(%rip)
    jne user_a_unexpected_return
    movq $44, %rax
    leaq mkdir_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $19, %rax
    leaq mkdir_file_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $18, %rax
    movq %r13, %rdi
    leaq mkdir_test_text(%rip), %rsi
    movq $mkdir_test_text_len, %rdx
    int $0x80
    cmpq $mkdir_test_text_len, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq mkdir_file_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $11, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $mkdir_test_text_len, %rdx
    int $0x80
    cmpq $mkdir_test_text_len, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq mkdir_test_text(%rip), %rsi
    movq $mkdir_test_text_len, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    /* syscall 52 reuses existing prefixes, creates missing levels, and is idempotent. */
    movq $52, %rax
    movabsq $0x50002000, %rdi
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $52, %rax
    leaq mkdir_bad_path(%rip), %rdi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return
    movq $52, %rax
    leaq mkdir_p_conflict_path(%rip), %rdi
    int $0x80
    cmpq $-20, %rax
    jne user_a_unexpected_return
    movq $52, %rax
    leaq mkdir_p_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $52, %rax
    leaq mkdir_p_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $44, %rax
    leaq mkdir_p_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    /* syscall 53 removes a nested tree after validation and leaves siblings intact. */
    movq $52, %rax
    leaq remove_tree_nested_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $19, %rax
    leaq remove_tree_file_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    movq $12, %rax
    movq %r14, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $53, %rax
    leaq remove_tree_root_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq remove_tree_file_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $44, %rax
    leaq remove_tree_root_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq persist_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    movq $12, %rax
    movq %r14, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $73, %rdi
    int $0x80
    /* rmdir is root-only, rejects the volume root/files, and removes only empties. */
    movq $47, %rax
    leaq root_path(%rip), %rdi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return
    movq $47, %rax
    leaq invalid_path(%rip), %rdi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return
    movq $47, %rax
    leaq missing_rmdir_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $47, %rax
    leaq mkdir_file_path(%rip), %rdi
    int $0x80
    cmpq $-20, %rax
    jne user_a_unexpected_return
    movq $47, %rax
    leaq mkdir_path(%rip), %rdi
    int $0x80
    cmpq $-39, %rax
    jne user_a_unexpected_return
    movq $45, %rax
    leaq rmdir_temp_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $47, %rax
    leaq rmdir_temp_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $47, %rax
    leaq rmdir_temp_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $44, %rax
    leaq assets_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $3, %rax
    jne user_a_unexpected_return
    movq $45, %rax
    leaq rmdir_recover_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $64, %rdi
    int $0x80
    /* unlink is root-only, path-bounded, and refuses a live descriptor. */
    movq $46, %rax
    movabsq $0x50002000, %rdi
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $46, %rax
    leaq invalid_path(%rip), %rdi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return
    movq $46, %rax
    leaq missing_unlink_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $46, %rax
    leaq web_path(%rip), %rdi
    int $0x80
    cmpq $-21, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq unlink_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    movq $46, %rax
    leaq unlink_path(%rip), %rdi
    int $0x80
    cmpq $-16, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r14, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $46, %rax
    leaq unlink_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $46, %rax
    leaq unlink_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $44, %rax
    leaq root_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    xorq %r15, %r15
user_a_unlink_enum_loop:
    cmpq %r14, %r15
    jae user_a_unlink_enum_done
    movq %r15, %rbx
    shlq $5, %rbx
    leaq directory_buffer(%rip), %rdi
    addq %rbx, %rdi
    leaq unlink_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    je user_a_unexpected_return
    incq %r15
    jmp user_a_unlink_enum_loop
user_a_unlink_enum_done:
    movq $19, %rax
    leaq unlink_reuse_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    movq $18, %rax
    movq %r14, %rdi
    leaq unlink_test_text(%rip), %rsi
    movq $unlink_test_text_len, %rdx
    int $0x80
    cmpq $unlink_test_text_len, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r14, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $62, %rdi
    int $0x80

    /* Exercise UTF-8 paths, surrogate-pair VFAT names, and additive syscall 80. */
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq $52, %rax
    leaq unicode_directory_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $52, %rax
    leaq unicode_directory_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    movq $19, %rax
    leaq unicode_first_file_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $18, %rax
    movq %r13, %rdi
    leaq unicode_test_text(%rip), %rsi
    movq $unicode_test_text_len, %rdx
    int $0x80
    cmpq $unicode_test_text_len, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    movq $19, %rax
    leaq unicode_second_file_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    /* 255 BMP characters occupy 255 VFAT UTF-16 units but 765 UTF-8 bytes. */
    movq $19, %rax
    leaq unicode_long_file_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    movq $19, %rax
    leaq unicode_invalid_utf8_path(%rip), %rdi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return

    /* Syscall 79 keeps its record size and safely substitutes the long alias. */
    movq $79, %rax
    leaq unicode_directory_path(%rip), %rdi
    leaq unicode_legacy_record(%rip), %rsi
    movq $1, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    cmpq $1, %rcx
    jne user_a_unexpected_return
    leaq unicode_legacy_record(%rip), %rdi
    leaq unicode_first_name(%rip), %rsi
    movq $unicode_first_name_len, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    cmpb $0, unicode_legacy_record+unicode_first_name_len(%rip)
    jne user_a_unexpected_return
    cmpb $1, unicode_legacy_record+272(%rip)
    jne user_a_unexpected_return

    movq $79, %rax
    leaq unicode_directory_path(%rip), %rdi
    leaq unicode_legacy_record(%rip), %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    cmpq $2, %rcx
    jne user_a_unexpected_return
    leaq unicode_legacy_record(%rip), %rdi
    leaq unicode_second_name(%rip), %rsi
    movq $unicode_second_name_len, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    cmpb $1, unicode_legacy_record+272(%rip)
    jne user_a_unexpected_return

    movq $79, %rax
    leaq unicode_directory_path(%rip), %rdi
    leaq unicode_legacy_record(%rip), %rsi
    movq $1, %rdx
    movq $2, %rcx
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    cmpq $3, %rcx
    jne user_a_unexpected_return
    cmpb $0, unicode_legacy_record+272(%rip)
    jne user_a_unexpected_return
    cmpb $'F', unicode_legacy_record(%rip)
    jne user_a_unexpected_return
    cmpb $'~', unicode_legacy_record+1(%rip)
    jne user_a_unexpected_return
    cmpb $'1', unicode_legacy_record+2(%rip)
    jne user_a_unexpected_return
    cmpb $0, unicode_legacy_record+3(%rip)
    jne user_a_unexpected_return

    /* Syscall 80 returns full UTF-8 records and a stable visible-entry cursor. */
    movq $80, %rax
    leaq unicode_directory_path(%rip), %rdi
    leaq unicode_full_record(%rip), %rsi
    movq $1, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    cmpq $1, %rcx
    jne user_a_unexpected_return
    leaq unicode_full_record(%rip), %rdi
    leaq unicode_first_name(%rip), %rsi
    movq $unicode_first_name_len, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    cmpb $0, unicode_full_record+unicode_first_name_len(%rip)
    jne user_a_unexpected_return
    cmpb $1, unicode_full_record+784(%rip)
    jne user_a_unexpected_return

    movq $80, %rax
    leaq unicode_directory_path(%rip), %rdi
    leaq unicode_full_record(%rip), %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    cmpq $2, %rcx
    jne user_a_unexpected_return
    leaq unicode_full_record(%rip), %rdi
    leaq unicode_second_name(%rip), %rsi
    movq $unicode_second_name_len, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    cmpb $1, unicode_full_record+784(%rip)
    jne user_a_unexpected_return

    movq $80, %rax
    leaq unicode_directory_path(%rip), %rdi
    leaq unicode_full_record(%rip), %rsi
    movq $1, %rdx
    movq $2, %rcx
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    cmpq $3, %rcx
    jne user_a_unexpected_return
    leaq unicode_full_record(%rip), %rdi
    leaq unicode_long_name(%rip), %rsi
    movq $765, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    cmpb $0, unicode_full_record+765(%rip)
    jne user_a_unexpected_return
    cmpb $1, unicode_full_record+784(%rip)
    jne user_a_unexpected_return

    movq $80, %rax
    leaq unicode_directory_path(%rip), %rdi
    leaq unicode_full_record(%rip), %rsi
    movq $1, %rdx
    movq $3, %rcx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    cmpq $3, %rcx
    jne user_a_unexpected_return

    movq $80, %rax
    leaq unicode_invalid_utf8_path(%rip), %rdi
    leaq unicode_full_record(%rip), %rsi
    movq $1, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return
    movq $80, %rax
    leaq unicode_directory_path(%rip), %rdi
    movabsq $0x50002000, %rsi
    movq $1, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $80, %rax
    leaq unicode_directory_path(%rip), %rdi
    leaq unicode_full_record(%rip), %rsi
    movq $33, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-7, %rax
    jne user_a_unexpected_return

    popq %r15
    popq %r14
    popq %r13
    popq %r12
    /* Emit evidence only after UTF-8 paths, both directory ABIs, paging, and errors pass. */
    movq $1, %rax
    movq $80, %rdi
    int $0x80
    movq $1, %rax
    movq $59, %rdi
    int $0x80

    /* The exact file limit is writable in bounded chunks; one more byte is EFBIG. */
    movq $19, %rax
    leaq capacity_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    leaq user_buffer(%rip), %rdi
    movq $4096, %rcx
    movb $0xa5, %al
    cld
    rep stosb
    leaq capacity_expected_buffer(%rip), %rdi
    movq $4096, %rcx
    movb $0xa5, %al
    cld
    rep stosb
    movq $15, %r14
user_a_capacity_write_loop:
    movq $18, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $4096, %rdx
    int $0x80
    cmpq $4096, %rax
    jne user_a_unexpected_return
    decq %r14
    jne user_a_capacity_write_loop
    movq $18, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-27, %rax
    jne user_a_unexpected_return
    movq $49, %rax
    leaq capacity_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    movq $18, %rax
    movq %r14, %rdi
    leaq append_tail(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-27, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r14, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq capacity_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $15, %r14
user_a_capacity_read_loop:
    movq $11, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $4096, %rdx
    int $0x80
    cmpq $4096, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq capacity_expected_buffer(%rip), %rsi
    movq $4096, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    decq %r14
    jne user_a_capacity_read_loop
    movq $11, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $57, %rdi
    int $0x80
    movq $1, %rax
    movq $53, %rdi
    int $0x80
    jmp user_a_write_test_done

user_a_cold_boot_readback:
    /* A fresh QEMU process starts here only if NEW.TXT survived the prior boot. */
    movq $10, %rax
    leaq write_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $11, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $write_text_len, %rdx
    int $0x80
    cmpq $write_text_len, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq write_text(%rip), %rsi
    movq $write_text_len, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq unlink_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $47, %rax
    leaq rmdir_temp_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $47, %rax
    leaq rmdir_recover_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $44, %rax
    leaq rmdir_recover_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $19, %rax
    leaq afterdir_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $18, %rax
    movq %r13, %rdi
    leaq unlink_test_text(%rip), %rsi
    movq $unlink_test_text_len, %rdx
    int $0x80
    cmpq $unlink_test_text_len, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq afterdir_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $11, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $unlink_test_text_len, %rdx
    int $0x80
    cmpq $unlink_test_text_len, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq unlink_test_text(%rip), %rsi
    movq $unlink_test_text_len, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $65, %rdi
    int $0x80
    movq $10, %rax
    leaq unlink_reuse_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $11, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $unlink_test_text_len, %rdx
    int $0x80
    cmpq $unlink_test_text_len, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq unlink_test_text(%rip), %rsi
    movq $unlink_test_text_len, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq nested_write_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $11, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $nested_write_text_len, %rdx
    int $0x80
    cmpq $nested_write_text_len, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq nested_write_text(%rip), %rsi
    movq $nested_write_text_len, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $45, %rax
    leaq mkdir_path(%rip), %rdi
    int $0x80
    cmpq $-17, %rax
    jne user_a_unexpected_return
    movq $44, %rax
    leaq assets_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $3, %rax
    jne user_a_unexpected_return
    xorq %r14, %r14
user_a_cold_mkdir_find_created:
    cmpq $3, %r14
    jae user_a_unexpected_return
    movq %r14, %rbx
    shlq $4, %rbx
    leaq directory_buffer(%rip), %rdi
    addq %rbx, %rdi
    leaq created_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    je user_a_cold_mkdir_created_found
    incq %r14
    jmp user_a_cold_mkdir_find_created
user_a_cold_mkdir_created_found:
    leaq directory_buffer(%rip), %rdi
    addq %rbx, %rdi
    cmpb $0x10, 11(%rdi)
    jne user_a_unexpected_return
    movq $44, %rax
    leaq mkdir_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $2, %rax
    jne user_a_unexpected_return
    leaq directory_buffer(%rip), %rdi
    leaq note_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    leaq directory_buffer+16(%rip), %rdi
    leaq mkdir_p_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    cmpb $0x10, directory_buffer+27(%rip)
    jne user_a_unexpected_return
    movq $10, %rax
    leaq mkdir_file_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $11, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $mkdir_test_text_len, %rdx
    int $0x80
    cmpq $mkdir_test_text_len, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq mkdir_test_text(%rip), %rsi
    movq $mkdir_test_text_len, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $44, %rax
    leaq mkdir_p_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $60, %rdi
    int $0x80
    /* Cold reboot retains the exact maximum size, and its EOF stays exact. */
    movq $10, %rax
    leaq capacity_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    leaq capacity_expected_buffer(%rip), %rdi
    movq $4096, %rcx
    movb $0xa5, %al
    cld
    rep stosb
    movq $15, %r14
user_a_capacity_cold_read_loop:
    movq $11, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $4096, %rdx
    int $0x80
    cmpq $4096, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq capacity_expected_buffer(%rip), %rsi
    movq $4096, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    decq %r14
    jne user_a_capacity_cold_read_loop
    movq $11, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $57, %rdi
    int $0x80
    /* Cluster exhaustion must not publish a partial directory entry. */
    movq $45, %rax
    leaq mkdir_no_space_path(%rip), %rdi
    int $0x80
    cmpq $-28, %rax
    jne user_a_unexpected_return
    movq $52, %rax
    leaq mkdir_no_space_path(%rip), %rdi
    int $0x80
    cmpq $-28, %rax
    jne user_a_unexpected_return
    movq $44, %rax
    leaq assets_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $3, %rax
    jne user_a_unexpected_return
    leaq directory_buffer+32(%rip), %rdi
    leaq created_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $44, %rax
    leaq mkdir_no_space_path(%rip), %rdi
    leaq directory_buffer(%rip), %rsi
    movq $32, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $61, %rdi
    int $0x80
    /* With free clusters exhausted, failed append must leave an empty file. */
    movq $19, %rax
    leaq no_space_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $18, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-28, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq no_space_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $11, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $58, %rdi
    int $0x80
    /* With no free clusters, deleting NEW.TXT must free one for a replacement. */
    movq $46, %rax
    leaq write_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq write_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $19, %rax
    leaq unlink_after_full_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $18, %rax
    movq %r13, %rdi
    leaq unlink_test_text(%rip), %rsi
    movq $unlink_test_text_len, %rdx
    int $0x80
    cmpq $unlink_test_text_len, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $63, %rdi
    int $0x80
    movq $1, %rax
    movq $54, %rdi
    int $0x80
user_a_write_test_done:

    /* A closed generation stays stale even after its slot has been reused. */
    movq %r13, %rbx
    movq $10, %rax
    leaq persist_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    cmpq %rbx, %rax
    je user_a_unexpected_return
    movq %rax, %r13
    movq $11, %rax
    movq %rbx, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-9, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %rbx, %rdi
    int $0x80
    cmpq $-9, %rax
    jne user_a_unexpected_return

    /* One live root handle plus three more fills all four slots. */
    movq $10, %rax
    leaq persist_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $10, %rax
    leaq persist_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    movq $10, %rax
    leaq persist_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r15
    movq $10, %rax
    leaq persist_path(%rip), %rdi
    int $0x80
    cmpq $-24, %rax
    jne user_a_unexpected_return

    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $11, %rax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-9, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq persist_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    cmpq %r13, %rax
    je user_a_unexpected_return
    movq %rax, %r13
    movq $12, %rax
    movq $99, %rdi
    int $0x80
    cmpq $-9, %rax
    jne user_a_unexpected_return

    /* Report only after contents, EOF, capacity, close/reuse and errors pass. */
    movq $1, %rax
    movq $74, %rdi
    int $0x80
    movq $1, %rax
    movq $51, %rdi
    int $0x80

    /* Persist the cross-directory move only after all root-path tests finish. */
    cmpq $0, rename_cold_mode(%rip)
    jne user_a_persistence_setup_done
    movq $12, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r14, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq %r15, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $48, %rax
    leaq persist_path(%rip), %rdi
    leaq nested_move_path(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq persist_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq nested_move_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r12
    movq $10, %rax
    leaq nested_move_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r13
    movq $10, %rax
    leaq nested_move_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r14
    movq $10, %rax
    leaq nested_move_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jle user_a_unexpected_return
    movq %rax, %r15
user_a_persistence_setup_done:

    /* Wake task 3, let it test its own empty fd table, then resume and fault. */
    movq $5, %rax
    movq $3, %rdi
    movq %r12, %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    cmpq $1, %rdx
    jne user_a_unexpected_return
    movq $1, %rax
    movq $10, %rdi
    int $0x80

    /* Give the non-root worker CPU; it exits itself after the denial probes. */
    movq $2, %rax
    int $0x80
    movq $1, %rax
    movq $3, %rdi
    int $0x80

    movq $2, %rax
    int $0x80

    /* Task A cannot access task B's private page; fault cleanup must close fds. */
    movabsq $0x401fd000, %rbx
    movb $0x42, (%rbx)

user_a_unexpected_return:
    movq $3, %rax
    movq $99, %rdi
    int $0x80
1:
    jmp 1b
.size user_entry, .-user_entry

.section .rodata.probe,"a",@progbits
probe_path:
    .asciz "PROBE.TXT"
read_only_path:
    .asciz "READONLY.TXT"
chmod_path:
    .asciz "CHMOD.TXT"
persist_path:
    .asciz "PERSIST.TXT"
nested_persist_path:
    .asciz "WEB/ASSETS/PERSIST.TXT"
nested_move_path:
    .asciz "WEB/ASSETS/MOVED.TXT"
nested_note_path:
    .asciz "WEB/ASSETS/NOTE.TXT"
file_as_dir_path:
    .asciz "READONLY.TXT/CHILD.TXT"
missing_parent_move_path:
    .asciz "WEB/MISSING/MOVED.TXT"
unlink_path:
    .asciz "DELETE.TXT"
truncate_path:
    .asciz "TRUNC.TXT"
truncate_reuse_path:
    .asciz "TREREUSE.TXT"
unlink_reuse_path:
    .asciz "REUSE.TXT"
unlink_after_full_path:
    .asciz "AFTER.TXT"
missing_unlink_path:
    .asciz "NOFILE.TXT"
missing_rmdir_path:
    .asciz "MISSING"
invalid_path:
    .asciz "BAD?.TXT"
missing_path:
    .asciz "MISSING.TXT"
write_path:
    .asciz "NEW.TXT"
pwrite_path:
    .asciz "PWRITE.TXT"
capacity_path:
    .asciz "CAPACITY.TXT"
no_space_path:
    .asciz "WEB/ASSETS/NOSPACE.TXT"
nested_write_path:
    .asciz "WEB/ASSETS/NESTED.TXT"
mkdir_path:
    .asciz "WEB/ASSETS/CREATED"
unicode_directory_path:
    .byte 0xe6,0x96,0x87,0xe6,0xa1,0xa3,0xf0,0x9f,0x8c,0x9f,0x2f
    .byte 0xe5,0xb9,0xb4,0xe5,0xba,0xa6,0
unicode_first_file_path:
    .byte 0xe6,0x96,0x87,0xe6,0xa1,0xa3,0xf0,0x9f,0x8c,0x9f,0x2f
    .byte 0xe5,0xb9,0xb4,0xe5,0xba,0xa6,0x2f
    .byte 0x52,0xc3,0xa9,0x73,0x75,0x6d,0xc3,0xa9,0xf0,0x9f,0x8c,0x9f,0x2e,0x74,0x78,0x74,0
unicode_second_file_path:
    .byte 0xe6,0x96,0x87,0xe6,0xa1,0xa3,0xf0,0x9f,0x8c,0x9f,0x2f
    .byte 0xe5,0xb9,0xb4,0xe5,0xba,0xa6,0x2f
    .byte 0xe7,0x8c,0xab,0xf0,0x9f,0x9a,0x80,0x2e,0x74,0x78,0x74,0
unicode_long_file_path:
    .byte 0xe6,0x96,0x87,0xe6,0xa1,0xa3,0xf0,0x9f,0x8c,0x9f,0x2f
    .byte 0xe5,0xb9,0xb4,0xe5,0xba,0xa6,0x2f
unicode_long_name:
    .rept 255
    .byte 0xe7,0x95,0x8c
    .endr
    .byte 0
unicode_invalid_utf8_path:
    .byte 0xc0,0xaf,0
unicode_first_name:
    .byte 0x52,0xc3,0xa9,0x73,0x75,0x6d,0xc3,0xa9,0xf0,0x9f,0x8c,0x9f,0x2e,0x74,0x78,0x74
.set unicode_first_name_len, .-unicode_first_name
unicode_second_name:
    .byte 0xe7,0x8c,0xab,0xf0,0x9f,0x9a,0x80,0x2e,0x74,0x78,0x74
.set unicode_second_name_len, .-unicode_second_name
unicode_test_text:
    .ascii "Unicode BIOS ABI"
.set unicode_test_text_len, .-unicode_test_text
mkdir_file_path:
    .asciz "WEB/ASSETS/CREATED/NOTE.TXT"
mkdir_p_path:
    .asciz "WEB/ASSETS/CREATED/SUB"
mkdir_p_name:
    .ascii "SUB        "
mkdir_p_conflict_path:
    .asciz "WEB/ASSETS/NOTE.TXT/CHILD"
remove_tree_root_path:
    .asciz "RMROOT"
remove_tree_nested_path:
    .asciz "RMROOT/RMNEST/LEAF"
remove_tree_file_path:
    .asciz "RMROOT/RMNEST/LEAF/GONE.TXT"
mkdir_bad_path:
    .asciz "WEB/INVALID?"
mkdir_no_space_path:
    .asciz "WEB/ASSETS/NOSPACE"
rmdir_temp_path:
    .asciz "WEB/ASSETS/RMDIRTMP"
rmdir_recover_path:
    .asciz "RECOVER"
afterdir_path:
    .asciz "AFTERDIR.TXT"
unlink_name:
    .ascii "DELETE  TXT"
truncate_name:
    .ascii "TRUNC   TXT"
root_path:
    .byte 0
root_stat_name:
    .ascii "           "
readonly_name:
    .ascii "READONLYTXT"
bigdir_path:
    .asciz "BIGDIR"
web_path:
    .asciz "WEB"
assets_path:
    .asciz "WEB/ASSETS"
bad_directory_path:
    .asciz "WEB/INVALID?.TXT"
web_name:
    .ascii "WEB        "
page_two_first_name:
    .ascii "F0000032TXT"
assets_name:
    .ascii "ASSETS     "
hello_name:
    .ascii "HELLO   TXT"
note_name:
    .ascii "NOTE    TXT"
created_name:
    .ascii "CREATED    "
probe_text:
    .ascii "Northstar FAT16 read-only ABI probe v1.\n"
append_tail:
    .ascii "++"
append_expected:
    .ascii "note++"
pwrite_base:
    .ascii "abc"
pwrite_middle:
    .ascii "XY"
pwrite_extension:
    .ascii "!"
pwrite_suffix:
    .ascii "Z"
pwrite_expected:
    .ascii "aXY!Z"
write_text:
    .ascii "Northstar ATA write survives a cold reboot.\n"
.set write_text_len, .-write_text
nested_write_text:
    .ascii "Nested FAT16 append survives a cold reboot.\n"
.set nested_write_text_len, .-nested_write_text
mkdir_test_text:
    .ascii "mkdir nested file"
.set mkdir_test_text_len, .-mkdir_test_text
unlink_test_text:
    .ascii "deleted cluster reused"
.set unlink_test_text_len, .-unlink_test_text

.section .data.probe,"aw",@progbits
.align 8
user_data_probe:
    .quad 0
rename_cold_mode:
    .quad 0
.section .bss.probe,"aw",@nobits
.align 16
user_buffer:
    .skip 4096
capacity_expected_buffer:
    .skip 4096
directory_buffer:
    .skip 32*16
unicode_legacy_record:
    .skip 276
unicode_full_record:
    .skip 788
stat_buffer:
    .skip 16
