.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    /* Establish that this ELF is actually running as an untrusted CPL3 task. */
    movl $1, %eax
    movl $1, %edi
    int $0x80

    /* Prove the ELF's separate writable PT_LOAD remains usable. */
    movq $0x4e535441, user_data_probe(%rip)
    cmpq $0x4e535441, user_data_probe(%rip)
    jne user_a_unexpected_return
    movq $1, %rax
    movq $5, %rdi
    int $0x80

    /* Enumerate the fixed FAT16 root directory through the real CPL3 ABI. */
    movq $17, %rax
    leaq user_list(%rip), %rdi
    movq $32, %rsi
    int $0x80
    movq %rax, %r12
    movq %r12, user_stat+16(%rip)
    cmpq $2, %r12
    je user_a_list_count_ok
    cmpq $3, %r12
    je user_a_list_count_lfn_ok
    cmpq $4, %r12
    je user_a_list_count_lfn_ok
    cmpq $5, %r12
    jne user_a_unexpected_return
user_a_list_count_ok:
    cmpq $2, %r12
    jne user_a_list_count_lfn_ok
    leaq user_list(%rip), %rdi
    leaq init_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    leaq user_list+11(%rip), %rdi
    leaq probe_name(%rip), %rsi
    movq $11, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
user_a_list_count_lfn_ok:
    movq $17, %rax
    movabsq $0x40002000, %rdi
    movq $1, %rsi
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $17, %rax
    leaq user_list(%rip), %rdi
    movq $33, %rsi
    int $0x80
    cmpq $-7, %rax
    jne user_a_unexpected_return
    movq user_stat+16(%rip), %r12
    movq $1, %rax
    cmpq $2, %r12
    je user_a_list_initial_marker
    cmpq $4, %r12
    je user_a_list_cold_marker
    cmpq $5, %r12
    je user_a_list_cold_marker
    movq $60, %rdi
    int $0x80
    jmp user_a_list_marker_done
user_a_list_initial_marker:
    movq $59, %rdi
    int $0x80
    jmp user_a_list_marker_done
user_a_list_cold_marker:
    movq $66, %rdi
    int $0x80
user_a_list_marker_done:

    /* FAT16 LFN: create on first boot, then verify persistence on cold boot. */
    movq $19, %rax
    leaq lfn_path(%rip), %rdi
    int $0x80
    cmpq $0, %rax
    je user_a_lfn_create_returned_fd
    cmpq $-17, %rax
    jne user_a_unexpected_return
user_a_lfn_created_early:
    jmp user_a_lfn_open_check
user_a_lfn_create_returned_fd:
    movq $12, %rax
    xorq %rdi, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
user_a_lfn_open_check:
    movq $10, %rax
    leaq lfn_path(%rip), %rdi
    int $0x80
    cmpq $0, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    xorq %rdi, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq lfn_alias_path(%rip), %rdi
    int $0x80
    cmpq $0, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    xorq %rdi, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    /* Create, delete, and rebuild a real empty LFN directory from CPL3. */
    movl $38, %eax
    leaq subdir_lfn_directory_path(%rip), %rdi
    int $0x80
    cmpq $0, %rax
    je user_a_lfn_directory_rebuild
    cmpq $-17, %rax
    jne user_a_unexpected_return
user_a_lfn_directory_rebuild:
    movl $37, %eax
    leaq subdir_lfn_directory_path(%rip), %rdi
    int $0x80
    cmpq $0, %rax
    jne user_a_unexpected_return
    movl $38, %eax
    leaq subdir_lfn_directory_path(%rip), %rdi
    int $0x80
    cmpq $0, %rax
    jne user_a_unexpected_return
    /* Invalid user path and malformed/missing names must return bounded errno. */
    movq $10, %rax
    movabsq $0x40002000, %rdi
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

    movq $34, %rax
    movabsq $0x40002000, %rdi
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $34, %rax
    leaq invalid_path(%rip), %rdi
    int $0x80
    cmpq $-22, %rax
    jne user_a_unexpected_return

    /* Open the known disk file; first descriptor is task-local fd 0. */
    movq $10, %rax
    leaq probe_path(%rip), %rdi
    int $0x80
    cmpq $0, %rax
    jne user_a_unexpected_return

    /* Query stable file metadata through the real fstat syscall. */
    movq $31, %rax
    xorq %rdi, %rdi
    leaq user_stat(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    cmpq $40, user_stat(%rip)
    jne user_a_unexpected_return
    cmpq $0, user_stat+8(%rip)
    jne user_a_unexpected_return
    cmpq $0, user_stat+16(%rip)
    jne user_a_unexpected_return
    movq $31, %rax
    movq $99, %rdi
    leaq user_stat(%rip), %rsi
    int $0x80
    cmpq $-9, %rax
    jne user_a_unexpected_return
    movq $31, %rax
    xorq %rdi, %rdi
    movabsq $0x40002000, %rsi
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $56, %rdi
    int $0x80

    /* Invalid descriptor, excessive count and bad output pointer are rejected. */
    movq $11, %rax
    movq $99, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-9, %rax
    jne user_a_unexpected_return

    movq $11, %rax
    xorq %rdi, %rdi
    leaq user_buffer(%rip), %rsi
    movq $4097, %rdx
    int $0x80
    cmpq $-7, %rax
    jne user_a_unexpected_return

    movq $11, %rax
    xorq %rdi, %rdi
    movabsq $0x40002000, %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return

    /* Read the 40-byte probe in two pieces, including sector-safe offsets. */
    movq $11, %rax
    xorq %rdi, %rdi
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

    /* Positional read returns the prefix without changing the live offset. */
    movq $32, %rax
    xorq %rdi, %rdi
    leaq user_buffer(%rip), %rsi
    movq $7, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $7, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq probe_text(%rip), %rsi
    movq $7, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $31, %rax
    xorq %rdi, %rdi
    leaq user_stat(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    cmpq $7, user_stat+8(%rip)
    jne user_a_unexpected_return
    movq $32, %rax
    movq $99, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-9, %rax
    jne user_a_unexpected_return
    movq $32, %rax
    xorq %rdi, %rdi
    movabsq $0x40002000, %rsi
    movq $1, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $57, %rdi
    int $0x80

    movq $11, %rax
    xorq %rdi, %rdi
    leaq user_buffer+7(%rip), %rsi
    movq $33, %rdx
    int $0x80
    cmpq $33, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq probe_text(%rip), %rsi
    movq $40, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return

    /* Rewind the descriptor through the real seek syscall and re-read all 40 bytes. */
    movq $30, %rax
    xorq %rdi, %rdi
    movq $41, %rsi
    int $0x80
    cmpq $-5, %rax
    jne user_a_unexpected_return
    movq $30, %rax
    xorq %rdi, %rdi
    xorq %rsi, %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $11, %rax
    xorq %rdi, %rdi
    leaq user_buffer(%rip), %rsi
    movq $40, %rdx
    int $0x80
    cmpq $40, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $55, %rdi
    int $0x80

    /* A read exactly at EOF returns zero without changing the buffer. */
    movq $11, %rax
    xorq %rdi, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    /* Probe persisted delete/reuse state through the replacement file. */
    movl $10, %eax
    leaq delete_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    je user_a_create_initial_file
    testq %rax, %rax
    js user_a_unexpected_return
    movl %eax, %edi
    movl $12, %eax
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    jmp user_a_cold_boot_readback
user_a_create_initial_file:
    /* Create a new regular file, append in two writes, then read it back. */
    movq $19, %rax
    movabsq $0x40002000, %rdi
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
    cmpq $1, %rax
    jne user_a_unexpected_return
    movq %rax, %r13

    /* Positional write creates the first 17 bytes without moving fd 1. */
    movq $33, %rax
    movq %r13, %rdi
    leaq write_text(%rip), %rsi
    movq $17, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $17, %rax
    jne user_a_unexpected_return
    movq $31, %rax
    movq %r13, %rdi
    leaq user_stat(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    cmpq $17, user_stat(%rip)
    jne user_a_unexpected_return
    cmpq $0, user_stat+8(%rip)
    jne user_a_unexpected_return
    movq $33, %rax
    movq %r13, %rdi
    leaq write_text(%rip), %rsi
    movq $1, %rdx
    movq $1, %rcx
    int $0x80
    cmpq $-38, %rax
    jne user_a_unexpected_return
    movq $33, %rax
    movq %r13, %rdi
    movabsq $0x40002000, %rsi
    movq $1, %rdx
    movq $17, %rcx
    int $0x80
    cmpq $-14, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $58, %rdi
    int $0x80
    movq $30, %rax
    movq %r13, %rdi
    movq $17, %rsi
    int $0x80
    cmpq $17, %rax
    jne user_a_unexpected_return

    /* Exclusive create must reject duplicates without consuming another fd. */
    movq $19, %rax
    leaq write_path(%rip), %rdi
    int $0x80
    cmpq $-17, %rax
    jne user_a_unexpected_return

    /* Read-only descriptors, invalid pointers, and oversized writes are denied. */
    movq $18, %rax
    xorq %rdi, %rdi
    leaq write_text(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-13, %rax
    jne user_a_unexpected_return
    movq $18, %rax
    movq %r13, %rdi
    movabsq $0x40002000, %rsi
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
    movq $34, %rax
    leaq write_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movq $31, %rax
    movq $1, %rdi
    leaq user_stat(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    cmpq $1, user_stat+16(%rip)
    jne user_a_unexpected_return
    movq $1, %rax
    movq $61, %rdi
    int $0x80
    movq $30, %rax
    movq $1, %rdi
    movq $write_text_len, %rsi
    int $0x80
    cmpq $write_text_len, %rax
    jne user_a_unexpected_return
    movq $18, %rax
    movq $1, %rdi
    leaq append_text(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movq $18, %rax
    movq $1, %rdi
    leaq cluster_fill(%rip), %rsi
    movq $cluster_fill_len, %rdx
    int $0x80
    cmpq $cluster_fill_len, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $62, %rdi
    int $0x80
    movq $35, %rax
    movq $1, %rdi
    movq $truncate_text_len, %rsi
    int $0x80
    cmpq $truncate_text_len, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $64, %rdi
    int $0x80
    movq $35, %rax
    movq $1, %rdi
    movq $557, %rsi
    int $0x80
    cmpq $557, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq $1, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq write_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movq $31, %rax
    movq $1, %rdi
    leaq user_stat(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    cmpq $557, user_stat(%rip)
    jne user_a_unexpected_return
    movq $30, %rax
    movq $1, %rdi
    movq $17, %rsi
    int $0x80
    cmpq $17, %rax
    jne user_a_unexpected_return
    movq $8, %r8
user_a_check_zero_chunk:
    movq $11, %rax
    movq $1, %rdi
    leaq user_buffer(%rip), %rsi
    movq $64, %rdx
    int $0x80
    cmpq $64, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    xorq %rax, %rax
    movq $64, %rcx
    cld
    repe scasb
    jne user_a_unexpected_return
    decq %r8
    jnz user_a_check_zero_chunk
    movq $11, %rax
    movq $1, %rdi
    leaq user_buffer(%rip), %rsi
    movq $28, %rdx
    int $0x80
    cmpq $28, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    xorq %rax, %rax
    movq $28, %rcx
    cld
    repe scasb
    jne user_a_unexpected_return
    movq $12, %rax
    movq $1, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $34, %rax
    leaq write_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $75, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $35, %rax
    movq $1, %rdi
    movq $17, %rsi
    int $0x80
    cmpq $17, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq $1, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $19, %rax
    leaq reuse_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movq $33, %rax
    movq $1, %rdi
    leaq cluster_fill(%rip), %rsi
    movq $cluster_fill_len, %rdx
    xorq %rcx, %rcx
    int $0x80
    cmpq $cluster_fill_len, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq $1, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $74, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $36, %eax
    leaq write_path(%rip), %rdi
    leaq rename_path(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq write_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movl $36, %eax
    leaq rename_path(%rip), %rdi
    leaq reuse_path(%rip), %rsi
    int $0x80
    cmpq $-17, %rax
    jne user_a_unexpected_return
    movl $37, %eax
    leaq rename_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq rename_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movl $19, %eax
    leaq delete_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movl $33, %eax
    movl $1, %edi
    leaq cluster_fill(%rip), %rsi
    movl $cluster_fill_len, %edx
    xorq %rcx, %rcx
    int $0x80
    cmpq $cluster_fill_len, %rax
    jne user_a_unexpected_return
    movl $12, %eax
    movl $1, %edi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $1, %eax
    movl $76, %edi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $1, %eax
    movl $77, %edi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $38, %eax
    leaq subdir_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $38, %eax
    leaq subdir_path(%rip), %rdi
    int $0x80
    cmpq $-17, %rax
    jne user_a_unexpected_return
    movl $19, %eax
    leaq subdir_inner_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movq $18, %rax
    movq $1, %rdi
    leaq subdir_text(%rip), %rsi
    movq $subdir_text_len, %rdx
    int $0x80
    cmpq $subdir_text_len, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq $1, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq subdir_inner_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movq $11, %rax
    movq $1, %rdi
    leaq user_buffer(%rip), %rsi
    movq $subdir_text_len, %rdx
    int $0x80
    cmpq $subdir_text_len, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq subdir_text(%rip), %rsi
    movq $subdir_text_len, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $12, %rax
    movq $1, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $36, %eax
    leaq subdir_inner_path(%rip), %rdi
    leaq subdir_renamed_path(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq subdir_inner_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movl $37, %eax
    leaq subdir_renamed_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq subdir_renamed_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movl $19, %eax
    leaq subdir_persist_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movq $18, %rax
    movq $1, %rdi
    leaq subdir_persist_text(%rip), %rsi
    movq $subdir_persist_text_len, %rdx
    int $0x80
    cmpq $subdir_persist_text_len, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq $1, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq missing_subdir_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movl $38, %eax
    leaq subdir_sub2_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $38, %eax
    leaq subdir_sub2_path(%rip), %rdi
    int $0x80
    cmpq $-17, %rax
    jne user_a_unexpected_return
    movl $19, %eax
    leaq subdir_sub2_file_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movl $18, %eax
    movl $1, %edi
    leaq subdir_sub2_text(%rip), %rsi
    movl $subdir_sub2_text_len, %edx
    int $0x80
    cmpq $subdir_sub2_text_len, %rax
    jne user_a_unexpected_return
    movl $12, %eax
    movl $1, %edi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq subdir_sub2_file_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movl $11, %eax
    movl $1, %edi
    leaq user_buffer(%rip), %rsi
    movl $subdir_sub2_text_len, %edx
    int $0x80
    cmpq $subdir_sub2_text_len, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq subdir_sub2_text(%rip), %rsi
    movl $subdir_sub2_text_len, %ecx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movl $12, %eax
    movl $1, %edi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    /* Exercise append and truncate on the same two-level file. */
    movl $34, %eax
    leaq subdir_sub2_file_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movl $30, %eax
    movl $1, %edi
    movl $subdir_sub2_text_len, %esi
    int $0x80
    cmpq $subdir_sub2_text_len, %rax
    jne user_a_unexpected_return
    movl $18, %eax
    movl $1, %edi
    leaq cluster_fill(%rip), %rsi
    movl $cluster_fill_len, %edx
    int $0x80
    cmpq $cluster_fill_len, %rax
    jne user_a_unexpected_return
    movl $12, %eax
    movl $1, %edi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    movl $34, %eax
    leaq subdir_sub2_file_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movl $35, %eax
    movl $1, %edi
    movl $17, %esi
    int $0x80
    cmpq $17, %rax
    jne user_a_unexpected_return
    movl $12, %eax
    movl $1, %edi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    movl $34, %eax
    leaq subdir_sub2_file_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movl $35, %eax
    movl $1, %edi
    movl $557, %esi
    int $0x80
    cmpq $557, %rax
    jne user_a_unexpected_return
    movl $31, %eax
    movl $1, %edi
    leaq user_stat(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    cmpq $557, user_stat(%rip)
    jne user_a_unexpected_return
    movl $12, %eax
    movl $1, %edi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    movl $19, %eax
    leaq subdir_sub2_persist_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movl $18, %eax
    movl $1, %edi
    leaq subdir_sub2_persist_text(%rip), %rsi
    movl $subdir_sub2_persist_text_len, %edx
    int $0x80
    cmpq $subdir_sub2_persist_text_len, %rax
    jne user_a_unexpected_return
    movl $12, %eax
    movl $1, %edi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    movl $10, %eax
    leaq missing_subdir_sub2_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movl $19, %eax
    leaq subdir_lfn_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    js user_a_unexpected_return
    movq %rax, %r13
    movl $18, %eax
    movq %r13, %rdi
    leaq subdir_lfn_text(%rip), %rsi
    movl $subdir_lfn_text_len, %edx
    int $0x80
    cmpq $subdir_lfn_text_len, %rax
    jne user_a_unexpected_return
    movl $12, %eax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq subdir_lfn_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    js user_a_unexpected_return
    movq %rax, %r13
    movl $11, %eax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movl $subdir_lfn_text_len, %edx
    int $0x80
    cmpq $subdir_lfn_text_len, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq subdir_lfn_text(%rip), %rsi
    movl $subdir_lfn_text_len, %ecx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movl $12, %eax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    leaq subdir_lfn_path(%rip), %rdi
    leaq subdir_lfn_renamed_path(%rip), %rsi
    movl $36, %eax
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq subdir_lfn_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq subdir_lfn_renamed_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    js user_a_unexpected_return
    movq %rax, %r13
    movl $12, %eax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $37, %eax
    leaq subdir_lfn_renamed_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $19, %eax
    leaq subdir_lfn_reuse_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    js user_a_unexpected_return
    movq %rax, %r13
    movl $12, %eax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $37, %eax
    leaq subdir_lfn_reuse_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $19, %eax
    leaq subdir_lfn_persist_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    js user_a_unexpected_return
    movq %rax, %r13
    movl $18, %eax
    movq %r13, %rdi
    leaq subdir_lfn_persist_text(%rip), %rsi
    movl $subdir_lfn_persist_text_len, %edx
    int $0x80
    cmpq $subdir_lfn_persist_text_len, %rax
    jne user_a_unexpected_return
    movl $12, %eax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    /* Move a non-empty LFN directory across parents; its child must follow. */
    movl $38, %eax
    leaq subdir_moved_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $36, %eax
    leaq subdir_moved_path(%rip), %rdi
    leaq subdir_moved_renamed_path(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $19, %eax
    leaq subdir_moved_renamed_child_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movl $18, %eax
    movl $1, %edi
    leaq subdir_text(%rip), %rsi
    movl $subdir_text_len, %edx
    int $0x80
    cmpq $subdir_text_len, %rax
    jne user_a_unexpected_return
    movl $12, %eax
    movl $1, %edi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $38, %eax
    leaq other_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $36, %eax
    leaq subdir_moved_renamed_path(%rip), %rdi
    leaq other_moved_dir_path(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $36, %eax
    leaq other_moved_child_path(%rip), %rdi
    leaq other_arrived_path(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    /* Move an LFN file across parents and verify the new entry survives. */
    movl $36, %eax
    leaq subdir_lfn_persist_path(%rip), %rdi
    leaq other_lfn_arrived_path(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq subdir_lfn_persist_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq other_lfn_arrived_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    js user_a_unexpected_return
    movq %rax, %r13
    movl $31, %eax
    movq %r13, %rdi
    leaq user_stat(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    cmpq $subdir_lfn_persist_text_len, user_stat(%rip)
    jne user_a_unexpected_return
    movl $12, %eax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return

    movq $1, %rax
    movq $81, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $79, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $53, %rdi
    int $0x80
    jmp user_a_write_test_done

user_a_cold_boot_readback:
    movl $10, %eax
    leaq subdir_sub2_file_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    js user_a_unexpected_return
    movq %rax, %r13
    movl $31, %eax
    movq %r13, %rdi
    leaq user_stat(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    cmpq $557, user_stat(%rip)
    jne user_a_unexpected_return
    movl $11, %eax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movl $17, %edx
    int $0x80
    cmpq $17, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq subdir_sub2_text(%rip), %rsi
    movl $17, %ecx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movl $8, %r8d
user_a_check_truncated_zero:
    movl $11, %eax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movl $64, %edx
    int $0x80
    cmpq $64, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    xorq %rax, %rax
    movl $64, %ecx
    cld
    repe scasb
    jne user_a_unexpected_return
    decq %r8
    jnz user_a_check_truncated_zero
    movl $11, %eax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movl $28, %edx
    int $0x80
    cmpq $28, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    xorq %rax, %rax
    movl $28, %ecx
    cld
    repe scasb
    jne user_a_unexpected_return
    movl $12, %eax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $37, %eax
    leaq subdir_sub2_file_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $19, %eax
    leaq subdir_sub2_file_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    js user_a_unexpected_return
    movq %rax, %r13
    movl $12, %eax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq subdir_sub2_file_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    js user_a_unexpected_return
    movq %rax, %r13
    movl $12, %eax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $37, %eax
    leaq subdir_sub2_file_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq subdir_sub2_file_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq subdir_persist_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movq $11, %rax
    movq $1, %rdi
    leaq user_buffer(%rip), %rsi
    movq $subdir_persist_text_len, %rdx
    int $0x80
    cmpq $subdir_persist_text_len, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq subdir_persist_text(%rip), %rsi
    movq $subdir_persist_text_len, %rcx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movq $12, %rax
    movq $1, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq missing_subdir_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq subdir_sub2_persist_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movl $11, %eax
    movl $1, %edi
    leaq user_buffer(%rip), %rsi
    movl $subdir_sub2_persist_text_len, %edx
    int $0x80
    cmpq $subdir_sub2_persist_text_len, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq subdir_sub2_persist_text(%rip), %rsi
    movl $subdir_sub2_persist_text_len, %ecx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movl $12, %eax
    movl $1, %edi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq other_lfn_arrived_path(%rip), %rdi
    int $0x80
    testq %rax, %rax
    js user_a_unexpected_return
    movq %rax, %r13
    movl $11, %eax
    movq %r13, %rdi
    leaq user_buffer(%rip), %rsi
    movl $subdir_lfn_persist_text_len, %edx
    int $0x80
    cmpq $subdir_lfn_persist_text_len, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq subdir_lfn_persist_text(%rip), %rsi
    movl $subdir_lfn_persist_text_len, %ecx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movl $12, %eax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq subdir_lfn_persist_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    /* The child was moved to OTHER during the first boot. */
    movl $10, %eax
    leaq other_arrived_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movl $11, %eax
    movl $1, %edi
    leaq user_buffer(%rip), %rsi
    movl $subdir_text_len, %edx
    int $0x80
    cmpq $subdir_text_len, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    leaq subdir_text(%rip), %rsi
    movl $subdir_text_len, %ecx
    cld
    repe cmpsb
    jne user_a_unexpected_return
    movl $12, %eax
    movl $1, %edi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $82, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    /* A fresh QEMU process must retain deletion and the replacement file. */
    movl $34, %eax
    leaq delete_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movl $31, %eax
    movl $1, %edi
    leaq user_stat(%rip), %rsi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    cmpq $512, user_stat(%rip)
    jne user_a_unexpected_return
    movq $1, %rax
    movq $61, %rdi
    int $0x80
    movl $12, %eax
    movl $1, %edi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq rename_path(%rip), %rdi
    int $0x80
    cmpq $-2, %rax
    jne user_a_unexpected_return
    movl $10, %eax
    leaq delete_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movl $11, %eax
    movl $1, %edi
    leaq user_buffer(%rip), %rsi
    movl $cluster_fill_len, %edx
    int $0x80
    cmpq $cluster_fill_len, %rax
    jne user_a_unexpected_return
    leaq user_buffer(%rip), %rdi
    movl $0x52, %eax
    movl $cluster_fill_len, %ecx
    cld
    repe scasb
    jne user_a_unexpected_return
    movl $12, %eax
    movl $1, %edi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movl $38, %eax
    leaq subdir_path(%rip), %rdi
    int $0x80
    cmpq $-17, %rax
    jne user_a_unexpected_return
    movq $1, %rax
    movq $80, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
user_a_write_test_done:
    /* Fill four slots; the fifth open is bounded, and close permits reuse. */
    movq $10, %rax
    leaq probe_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq probe_path(%rip), %rdi
    int $0x80
    cmpq $2, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq probe_path(%rip), %rdi
    int $0x80
    cmpq $3, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq probe_path(%rip), %rdi
    int $0x80
    cmpq $-24, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq $1, %rdi
    int $0x80
    testq %rax, %rax
    jne user_a_unexpected_return
    movq $11, %rax
    movq $1, %rdi
    leaq user_buffer(%rip), %rsi
    movq $1, %rdx
    int $0x80
    cmpq $-9, %rax
    jne user_a_unexpected_return
    movq $10, %rax
    leaq probe_path(%rip), %rdi
    int $0x80
    cmpq $1, %rax
    jne user_a_unexpected_return
    movq $12, %rax
    movq $99, %rdi
    int $0x80
    cmpq $-9, %rax
    jne user_a_unexpected_return
    /* Report only after contents, EOF, capacity, close/reuse and errors pass. */
    movq $1, %rax
    movq $51, %rdi
    int $0x80

    /* Wake task 3, let it test its own empty fd table, then resume and fault. */
    movq $5, %rax
    movq $3, %rdi
    movabsq $0x0123456789abcdef, %rsi
    int $0x80
    testq %rax, %rax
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

    /* Task A cannot access task B's private page; fault cleanup must close fds. */
    movabsq $0x401fe000, %rbx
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
init_name:
    .ascii "INIT    ELF"
probe_name:
    .ascii "PROBE   TXT"
invalid_path:
    .asciz "../PROBE.TXT"
missing_path:
    .asciz "MISSING.TXT"
write_path:
    .asciz "NEW.TXT"
rename_path:
    .asciz "RENAMED.TXT"
delete_path:
    .asciz "DELETE.TXT"
reuse_path:
    .asciz "REUSE.TXT"
subdir_path:
    .asciz "SUBDIR"
subdir_inner_path:
    .asciz "SUBDIR/INNER.TXT"
subdir_renamed_path:
    .asciz "SUBDIR/RENAMED.TXT"
subdir_persist_path:
    .asciz "SUBDIR/PERSIST.TXT"
missing_subdir_path:
    .asciz "MISSING/FILE.TXT"
subdir_sub2_path:
    .asciz "SUBDIR/SUB2"
subdir_sub2_file_path:
    .asciz "SUBDIR/SUB2/FILE.TXT"
subdir_sub2_renamed_path:
    .asciz "SUBDIR/SUB2/RENAMED.TXT"
subdir_sub2_persist_path:
    .asciz "SUBDIR/SUB2/PERSIST.TXT"
subdir_moved_path:
    .asciz "SUBDIR/LONGDIRXY"
subdir_moved_renamed_path:
    .asciz "SUBDIR/RENAMED1"
subdir_moved_child_path:
    .asciz "SUBDIR/LONGDIRXY/CHILD.TXT"
subdir_moved_renamed_child_path:
    .asciz "SUBDIR/RENAMED1/CHILD.TXT"
other_path:
    .asciz "OTHER"
other_moved_dir_path:
    .asciz "OTHER/ARRIVEDDIR"
other_moved_child_path:
    .asciz "OTHER/ARRIVEDDIR/CHILD.TXT"
other_arrived_path:
    .asciz "OTHER/ARRIVED.TXT"
other_lfn_arrived_path:
    .asciz "OTHER/Arrived LFN File.txt"
subdir_lfn_path:
    .asciz "SUBDIR/Long LFN Filename.txt"
subdir_lfn_renamed_path:
    .asciz "SUBDIR/Renamed LFN Filename.txt"
subdir_lfn_reuse_path:
    .asciz "SUBDIR/Reused LFN File.bin"
subdir_lfn_persist_path:
    .asciz "SUBDIR/Persisted LFN File.txt"
subdir_lfn_directory_path:
    .asciz "LFN Directory"
lfn_path:
    .asciz "LFN_SAMPLE_FILE.TXT"
lfn_alias_path:
    .asciz "LFN~3863.TXT"
missing_subdir_sub2_path:
    .asciz "MISSING/SUB2/FILE.TXT"
subdir_text:
    .ascii "Northstar subdirectory file.\n"
.set subdir_text_len, .-subdir_text
subdir_persist_text:
    .ascii "Northstar subdirectory persistence.\n"
.set subdir_persist_text_len, .-subdir_persist_text
subdir_sub2_text:
    .ascii "Northstar two-level subdirectory file.\n"
.set subdir_sub2_text_len, .-subdir_sub2_text
subdir_sub2_persist_text:
    .ascii "Northstar two-level persistence.\n"
.set subdir_sub2_persist_text_len, .-subdir_sub2_persist_text
subdir_lfn_text:
    .ascii "Northstar subdirectory LFN payload.\n"
.set subdir_lfn_text_len, .-subdir_lfn_text
subdir_lfn_persist_text:
    .ascii "Northstar subdirectory LFN persistence.\n"
.set subdir_lfn_persist_text_len, .-subdir_lfn_persist_text
probe_text:
    .ascii "Northstar FAT16 read-only ABI probe v1.\n"
write_text:
    .ascii "Northstar ATA write survives a cold reboot.\n"
.set write_text_len, .-write_text
append_text:
    .ascii "!"
truncate_text:
    .ascii "Northstar ATA wri"
.set truncate_text_len, .-truncate_text
cluster_fill:
    .rept 512
    .byte 0x52
    .endr
.set cluster_fill_len, .-cluster_fill

.section .data.probe,"aw",@progbits
.align 8
user_data_probe:
    .quad 0

.section .bss.probe,"aw",@nobits
.align 16
user_buffer:
    .skip 64
.align 16
.align 16
user_list:
    .skip 32 * 11
.align 8
user_stat:
    .skip 24
