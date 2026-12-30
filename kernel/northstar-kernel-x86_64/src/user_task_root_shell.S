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
    movq $640, %rsi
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
check_copy_command:
    cmpq $2, %r12
    jb check_basic_commands
    leaq input_buffer(%rip), %rdi
    leaq cp_literal(%rip), %rsi
    movq $2, %rcx
    repe cmpsb
    jne check_basic_commands
    cmpq $2, %r12
    je cp_usage
    cmpb $' ', input_buffer+2(%rip)
    jne unknown_command
    cmpq $6, %r12
    jb cp_usage
    cmpb $'-', input_buffer+3(%rip)
    je cp_recursive_parse
    movq $0, %r15
    leaq input_buffer+3(%rip), %r13
    jmp cp_parse_arguments
cp_recursive_parse:
    cmpq $9, %r12
    jb cp_usage
    cmpb $'r', input_buffer+4(%rip)
    jne cp_usage
    cmpb $' ', input_buffer+5(%rip)
    jne cp_usage
    movq $1, %r15
    leaq input_buffer+6(%rip), %r13
cp_parse_arguments:
    leaq input_buffer(%rip), %rax
    addq %r12, %rax
    movq %rax, %rcx
    subq %r13, %rcx
    movq %r13, %rdi
    movb $' ', %al
    repne scasb
    jne cp_usage
    leaq -1(%rdi), %rax
    cmpq %r13, %rax
    je cp_usage
    movq %rdi, %rbx
    movb $0, -1(%rdi)
    leaq input_buffer(%rip), %rax
    addq %r12, %rax
    cmpq %rax, %rbx
    jae cp_usage
    movq %rax, %rcx
    subq %rbx, %rcx
    movq %rbx, %rdi
    movb $' ', %al
    repne scasb
    je cp_usage
    testq %r15, %r15
    jnz cp_recursive_run
    movq $10, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    js cp_source_open_failed
    movq %rax, %r12
    movq $19, %rax
    movq %rbx, %rdi
    int $0x80
    testq %rax, %rax
    js cp_target_open_failed
    movq %rax, %r13
cp_read_loop:
    movq $11, %rax
    movq %r12, %rdi
    leaq cp_buffer(%rip), %rsi
    movq $512, %rdx
    int $0x80
    testq %rax, %rax
    js cp_read_failed
    jz cp_copy_complete
    movq %rax, %r14
    movq $18, %rax
    movq %r13, %rdi
    leaq cp_buffer(%rip), %rsi
    movq %r14, %rdx
    int $0x80
    cmpq %r14, %rax
    jne cp_write_failed
    jmp cp_read_loop
cp_copy_complete:
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    js cp_close_failed
    movq $12, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    js cp_close_failed
    leaq cp_success_text(%rip), %rdi
    movq $cp_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
cp_recursive_run:
    movq $74, %rax
    movq %r13, %rdi
    movq %rbx, %rsi
    int $0x80
    testq %rax, %rax
    js cp_recursive_failed
    leaq cp_tree_success_text(%rip), %rdi
    movq $cp_tree_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
cp_recursive_failed:
    cmpq $-17, %rax
    je cp_destination_exists
    cmpq $-28, %rax
    je cp_tree_disk_full
    cmpq $-27, %rax
    je cp_too_large
    leaq cp_tree_error_text(%rip), %rdi
    movq $cp_tree_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
cp_source_open_failed:
    jmp fileop_failed
cp_target_open_failed:
    movq %rax, %r15
    movq $12, %rax
    movq %r12, %rdi
    int $0x80
    cmpq $-17, %r15
    je cp_destination_exists
    movq %r15, %rax
    jmp fileop_failed
cp_read_failed:
cp_write_failed:
cp_close_failed:
    movq %rax, %r15
    movq $12, %rax
    movq %r13, %rdi
    int $0x80
    movq $12, %rax
    movq %r12, %rdi
    int $0x80
    movq $46, %rax
    movq %rbx, %rdi
    int $0x80
    testq %rax, %rax
    js cp_cleanup_failed
    cmpq $-28, %r15
    je cp_disk_full
    cmpq $-27, %r15
    je cp_too_large
    jmp cp_io_failed
cp_usage:
    leaq cp_usage_text(%rip), %rdi
    movq $cp_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
cp_destination_exists:
    leaq cp_exists_text(%rip), %rdi
    movq $cp_exists_text_len, %rsi
    call tty_write
    jmp shell_prompt
cp_disk_full:
    leaq cp_disk_full_text(%rip), %rdi
    movq $cp_disk_full_text_len, %rsi
    call tty_write
    jmp shell_prompt
cp_tree_disk_full:
    leaq cp_tree_disk_full_text(%rip), %rdi
    movq $cp_tree_disk_full_text_len, %rsi
    call tty_write
    jmp shell_prompt
cp_too_large:
    leaq cp_too_large_text(%rip), %rdi
    movq $cp_too_large_text_len, %rsi
    call tty_write
    jmp shell_prompt
cp_io_failed:
    leaq cp_io_error_text(%rip), %rdi
    movq $cp_io_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
cp_cleanup_failed:
    leaq cp_cleanup_error_text(%rip), %rdi
    movq $cp_cleanup_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
check_basic_commands:
    cmpq $4, %r12
    jb check_cd_command
    leaq input_buffer(%rip), %rdi
    leaq help_literal(%rip), %rsi
    movq $4, %rcx
    repe cmpsb
    je show_help
    leaq input_buffer(%rip), %rdi
    leaq list_literal(%rip), %rsi
    movq $4, %rcx
    repe cmpsb
    jne check_cd_command
    cmpq $4, %r12
    je list_root
    jmp check_list_path
check_cd_command:
    cmpq $2, %r12
    jb check_pwd_command
    leaq input_buffer(%rip), %rdi
    leaq cd_literal(%rip), %rsi
    movq $2, %rcx
    repe cmpsb
    jne check_pwd_command
    cmpq $2, %r12
    je cd_to_root
    cmpb $' ', input_buffer+2(%rip)
    jne unknown_command
    cmpq $4, %r12
    jb cd_usage
    leaq input_buffer+3(%rip), %rdi
    jmp cd_call
cd_to_root:
    leaq root_path(%rip), %rdi
cd_call:
    movq $75, %rax
    int $0x80
    testq %rax, %rax
    js cd_error
    jmp shell_prompt
cd_usage:
    leaq cd_usage_text(%rip), %rdi
    movq $cd_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
cd_error:
    cmpq $-2, %rax
    je file_not_found
    cmpq $-20, %rax
    je list_not_directory
    cmpq $-22, %rax
    je invalid_filename
    cmpq $-36, %rax
    je filename_too_long
    leaq cwd_error_text(%rip), %rdi
    movq $cwd_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
check_pwd_command:
    cmpq $3, %r12
    jne check_df_command
    leaq input_buffer(%rip), %rdi
    leaq pwd_literal(%rip), %rsi
    movq $3, %rcx
    repe cmpsb
    jne check_df_command
    movq $76, %rax
    leaq cwd_buffer(%rip), %rdi
    movq $1025, %rsi
    int $0x80
    testq %rax, %rax
    js cwd_query_failed
    leaq cwd_buffer(%rip), %rdi
    movq %rax, %rsi
    call tty_write
    leaq line_break(%rip), %rdi
    movq $2, %rsi
    call tty_write
    jmp shell_prompt
cwd_query_failed:
    leaq cwd_error_text(%rip), %rdi
    movq $cwd_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
check_df_command:
    cmpq $2, %r12
    jne check_list_path
    leaq input_buffer(%rip), %rdi
    leaq df_literal(%rip), %rsi
    movq $2, %rcx
    repe cmpsb
    jne check_list_path
    movq $54, %rax
    int $0x80
    testq %rax, %rax
    js df_unavailable
    movq %rax, %r12
    movq %rdx, %r13
    movq %rcx, %r14
    leaq df_prefix(%rip), %rdi
    movq $df_prefix_len, %rsi
    call tty_write
    movq %r12, %rax
    call df_write_u64
    leaq df_middle(%rip), %rdi
    movq $df_middle_len, %rsi
    call tty_write
    movq %r13, %rax
    call df_write_u64
    leaq df_cluster_prefix(%rip), %rdi
    movq $df_cluster_prefix_len, %rsi
    call tty_write
    movq %r14, %rax
    call df_write_u64
    leaq df_suffix(%rip), %rdi
    movq $df_suffix_len, %rsi
    call tty_write
    jmp shell_prompt
df_unavailable:
    leaq df_error_text(%rip), %rdi
    movq $df_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
check_list_path:
    cmpq $5, %r12
    jb check_stat_command
    leaq input_buffer(%rip), %rdi
    leaq list_literal(%rip), %rsi
    movq $4, %rcx
    repe cmpsb
    jne check_stat_command
    cmpb $' ', input_buffer+4(%rip)
    jne check_stat_command
    cmpq $6, %r12
    jb list_usage
    movq %r12, %r14
    leaq input_buffer+5(%rip), %r12
    movq %r12, %rdi
    movq %r14, %rcx
    subq $5, %rcx
    jmp list_files
list_root:
    leaq list_current_path(%rip), %r12
    jmp list_files
check_stat_command:
    cmpq $4, %r12
    jb check_dhcp_command
    leaq input_buffer(%rip), %rdi
    leaq stat_literal(%rip), %rsi
    movq $4, %rcx
    repe cmpsb
    jne check_dhcp_command
    cmpq $4, %r12
    je stat_usage
    cmpb $' ', input_buffer+4(%rip)
    jne unknown_command
    cmpq $5, %r12
    jbe stat_usage
stat_syscall:
    movq $56, %rax
    leaq input_buffer+5(%rip), %rdi
    leaq stat_entry(%rip), %rsi
    int $0x80
    testq %rax, %rax
    js stat_read_error
    leaq stat_entry(%rip), %rbx
    jmp stat_found
stat_usage:
    leaq stat_usage_text(%rip), %rdi
    movq $stat_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
stat_found:
    testb $0x10, 11(%rbx)
    jnz stat_directory_result
    movl 12(%rbx), %r12d
    leaq stat_size_prefix(%rip), %rdi
    movq $stat_size_prefix_len, %rsi
    call tty_write
    leaq stat_number_buffer+12(%rip), %rdi
    movb $'\n', -1(%rdi)
    movb $'\r', -2(%rdi)
    leaq stat_number_buffer+10(%rip), %rdi
    movq %r12, %rax
    movq $10, %r10
stat_format_size:
    xorq %rdx, %rdx
    divq %r10
    addb $'0', %dl
    decq %rdi
    movb %dl, (%rdi)
    testq %rax, %rax
    jne stat_format_size
    leaq stat_number_buffer+12(%rip), %rsi
    subq %rdi, %rsi
    call tty_write
    jmp shell_prompt
stat_directory_result:
    leaq stat_directory_text(%rip), %rdi
    movq $stat_directory_text_len, %rsi
    call tty_write
    jmp shell_prompt
stat_read_error:
    cmpq $-2, %rax
    je file_not_found
    cmpq $-20, %rax
    je list_not_directory
    cmpq $-22, %rax
    je invalid_filename
    cmpq $-36, %rax
    je filename_too_long
    cmpq $-7, %rax
    je list_too_many_entries
    jmp list_failed
check_dhcp_command:
    cmpq $4, %r12
    jne check_route_command
    leaq input_buffer(%rip), %rdi
    leaq dhcp_literal(%rip), %rsi
    movq $4, %rcx
    repe cmpsb
    jne check_route_command
    movq $25, %rax
    int $0x80
    testq %rax, %rax
    jz dhcp_success
    cmpq $-19, %rax
    je dhcp_no_device
    cmpq $-110, %rax
    je dhcp_timeout
    cmpq $-113, %rax
    je dhcp_rejected
    cmpq $-2, %rax
    je ping_denied
    jmp dhcp_error
check_route_command:
    cmpq $5, %r12
    jne check_dns_prefix
    leaq input_buffer(%rip), %rdi
    leaq route_literal(%rip), %rsi
    movq $5, %rcx
    repe cmpsb
    jne check_dns_prefix
    movq $27, %rax
    int $0x80
    testq %rax, %rax
    jz shell_prompt
    cmpq $-2, %rax
    je ping_denied
    jmp ping_io_error
check_dns_prefix:
    cmpq $3, %r12
    jb check_ping_prefix
    leaq input_buffer(%rip), %rdi
    leaq dns_literal(%rip), %rsi
    movq $3, %rcx
    repe cmpsb
    jne check_ping_prefix
    cmpq $3, %r12
    je dns_usage
    cmpb $' ', input_buffer+3(%rip)
    jne unknown_command
    cmpq $5, %r12
    jb dns_usage
    movq $26, %rax
    leaq input_buffer+4(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jz shell_prompt
    cmpq $-19, %rax
    je ping_no_device
    cmpq $-110, %rax
    je dns_timeout
    cmpq $-101, %rax
    je dns_unreachable
    cmpq $-90, %rax
    je dns_too_large
    cmpq $-71, %rax
    je dns_protocol
    cmpq $-68, %rax
    je dns_not_found
    cmpq $-6, %rax
    je dns_no_server
    cmpq $-22, %rax
    je dns_invalid_name
    cmpq $-14, %rax
    je dns_invalid_name
    cmpq $-2, %rax
    je ping_denied
    cmpq $-5, %rax
    je ping_io_error
    jmp dns_protocol
check_ping_prefix:
    cmpq $4, %r12
    jb check_cat_prefix
    leaq input_buffer(%rip), %rdi
    leaq ping_literal(%rip), %rsi
    movq $4, %rcx
    repe cmpsb
    jne check_udp_send_prefix
    cmpq $4, %r12
    je ping_usage
    cmpb $' ', input_buffer+4(%rip)
    jne unknown_command
    cmpq $5, %r12
    jbe ping_usage
    leaq input_buffer+5(%rip), %r13
    movq %r12, %rcx
    subq $5, %rcx
    movq %r13, %rdi
    movb $' ', %al
    repne scasb
    je ping_usage
    movq $22, %rax
    leaq input_buffer+5(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jz ping_success
    cmpq $-19, %rax
    je ping_no_device
    cmpq $-110, %rax
    je ping_timeout
    cmpq $-101, %rax
    je ping_same_link_only
    cmpq $-22, %rax
    je ping_invalid_address
    cmpq $-14, %rax
    je ping_invalid_address
    cmpq $-2, %rax
    je ping_denied
    jmp ping_io_error
check_udp_send_prefix:
    cmpq $8, %r12
    jb check_udp_recv_prefix
    leaq input_buffer(%rip), %rdi
    leaq udp_send_literal(%rip), %rsi
    movq $8, %rcx
    repe cmpsb
    jne check_udp_recv_prefix
    cmpq $8, %r12
    je udp_send_usage
    cmpb $' ', input_buffer+8(%rip)
    jne unknown_command
    cmpq $9, %r12
    jbe udp_send_usage
    movq $23, %rax
    leaq input_buffer+9(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jz udp_send_success
    cmpq $-19, %rax
    je udp_no_device
    cmpq $-110, %rax
    je udp_timeout
    cmpq $-101, %rax
    je udp_unreachable
    cmpq $-90, %rax
    je udp_too_large
    cmpq $-22, %rax
    je udp_invalid_arguments
    cmpq $-14, %rax
    je udp_invalid_arguments
    cmpq $-7, %rax
    je udp_too_large
    cmpq $-2, %rax
    je ping_denied
    jmp udp_io_error
check_udp_recv_prefix:
    cmpq $8, %r12
    jb check_cat_prefix
    leaq input_buffer(%rip), %rdi
    leaq udp_recv_literal(%rip), %rsi
    movq $8, %rcx
    repe cmpsb
    jne check_tcp_echo_prefix
    cmpq $8, %r12
    je udp_recv_usage
    cmpb $' ', input_buffer+8(%rip)
    jne check_cat_prefix
    cmpq $10, %r12
    jb udp_recv_usage
    movq $24, %rax
    leaq input_buffer+9(%rip), %rdi
    leaq udp_receive_buffer(%rip), %rsi
    movq $512, %rdx
    int $0x80
    testq %rax, %rax
    jns udp_receive_success
    cmpq $-19, %rax
    je udp_no_device
    cmpq $-110, %rax
    je udp_timeout
    cmpq $-90, %rax
    je udp_truncated
    cmpq $-22, %rax
    je udp_invalid_arguments
    cmpq $-14, %rax
    je udp_invalid_arguments
    cmpq $-2, %rax
    je ping_denied
    jmp udp_io_error
check_tcp_echo_prefix:
    cmpq $8, %r12
    jb check_cat_prefix
    leaq input_buffer(%rip), %rdi
    leaq tcp_echo_literal(%rip), %rsi
    movq $8, %rcx
    repe cmpsb
    jne check_tcp_serve_prefix
    cmpq $8, %r12
    je tcp_echo_usage
    cmpb $' ', input_buffer+8(%rip)
    jne unknown_command
    cmpq $10, %r12
    jb tcp_echo_usage
    movq $28, %rax
    leaq input_buffer+9(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jz tcp_echo_success
    cmpq $-19, %rax
    je tcp_echo_no_device
    cmpq $-110, %rax
    je tcp_echo_timeout
    cmpq $-101, %rax
    je tcp_echo_unreachable
    cmpq $-111, %rax
    je tcp_echo_refused
    cmpq $-104, %rax
    je tcp_echo_reset
    cmpq $-90, %rax
    je tcp_echo_too_large
    cmpq $-22, %rax
    je tcp_echo_invalid_arguments
    cmpq $-2, %rax
    je ping_denied
    jmp tcp_echo_io_error
check_tcp_serve_prefix:
    cmpq $9, %r12
    jb check_cat_prefix
    leaq input_buffer(%rip), %rdi
    leaq tcp_serve_literal(%rip), %rsi
    movq $9, %rcx
    repe cmpsb
    jne check_cat_prefix
    cmpq $9, %r12
    je tcp_serve_usage
    cmpb $' ', input_buffer+9(%rip)
    jne unknown_command
    cmpq $11, %r12
    jb tcp_serve_usage
    movq $29, %rax
    leaq input_buffer+10(%rip), %rdi
    int $0x80
    testq %rax, %rax
    jz tcp_serve_success
    cmpq $-19, %rax
    je tcp_serve_no_device
    cmpq $-110, %rax
    je tcp_serve_timeout
    cmpq $-104, %rax
    je tcp_serve_reset
    cmpq $-90, %rax
    je tcp_serve_too_large
    cmpq $-22, %rax
    je tcp_serve_invalid_arguments
    cmpq $-14, %rax
    je tcp_serve_invalid_arguments
    cmpq $-7, %rax
    je tcp_serve_too_large
    cmpq $-2, %rax
    je ping_denied
    jmp tcp_serve_io_error
check_cat_prefix:
    cmpq $3, %r12
    jb check_append_prefix
    leaq input_buffer(%rip), %rdi
    leaq cat_literal(%rip), %rsi
    movq $3, %rcx
    repe cmpsb
    jne check_append_prefix
    cmpq $3, %r12
    je cat_missing_path
    cmpb $' ', input_buffer+3(%rip)
    jne unknown_command
    cmpq $4, %r12
    je cat_missing_path
    leaq input_buffer+4(%rip), %r13
    movq %r12, %rcx
    subq $4, %rcx
    movq %r13, %rdi
    movq $10, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    js cat_open_failed
    movq %rax, %r12
cat_read_loop:
    movq $11, %rax
    movq %r12, %rdi
    leaq cat_buffer(%rip), %rsi
    movq $512, %rdx
    int $0x80
    testq %rax, %rax
    js cat_read_failed
    jz cat_eof
    movq %rax, %r13
    movq $16, %rax
    leaq cat_buffer(%rip), %rdi
    movq %r13, %rsi
    int $0x80
    cmpq %r13, %rax
    jne cat_output_failed
    jmp cat_read_loop
cat_eof:
    movq $12, %rax
    movq %r12, %rdi
    int $0x80
    testq %rax, %rax
    js cat_close_failed
    leaq line_break(%rip), %rdi
    movq $2, %rsi
    call tty_write
    jmp shell_prompt
check_append_prefix:
    cmpq $6, %r12
    jb check_pwrite_prefix
    leaq input_buffer(%rip), %rdi
    leaq append_literal(%rip), %rsi
    movq $6, %rcx
    repe cmpsb
    jne check_pwrite_prefix
    cmpq $6, %r12
    je append_usage
    cmpb $' ', input_buffer+6(%rip)
    jne unknown_command
    cmpq $10, %r12
    jb append_usage
    leaq input_buffer+7(%rip), %r13
    movq %r12, %rcx
    subq $7, %rcx
    movq %r13, %rdi
    movb $' ', %al
    repne scasb
    jne append_usage
    leaq -1(%rdi), %rax
    cmpq %r13, %rax
    je append_usage
    movb $0, -1(%rdi)
    movq %rdi, %r15
    leaq input_buffer(%rip), %rax
    addq %r12, %rax
    movq %rax, %r14
    subq %r15, %r14
    testq %r14, %r14
    jz append_usage
    movq $49, %rax
    leaq input_buffer+7(%rip), %rdi
    int $0x80
    testq %rax, %rax
    js append_open_failed
    movq %rax, %rbx
    movq $18, %rax
    movq %rbx, %rdi
    movq %r15, %rsi
    movq %r14, %rdx
    int $0x80
    cmpq %r14, %rax
    jne append_write_failed
    movq $12, %rax
    movq %rbx, %rdi
    int $0x80
    testq %rax, %rax
    js append_close_failed
    leaq append_success_text(%rip), %rdi
    movq $append_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
check_pwrite_prefix:
    cmpq $6, %r12
    jb check_touch_prefix
    leaq input_buffer(%rip), %rdi
    leaq pwrite_literal(%rip), %rsi
    movq $6, %rcx
    repe cmpsb
    jne check_touch_prefix
    cmpq $6, %r12
    je pwrite_usage
    cmpb $' ', input_buffer+6(%rip)
    jne unknown_command
    cmpq $10, %r12
    jb pwrite_usage
    leaq input_buffer+7(%rip), %r13
    movq %r12, %rcx
    subq $7, %rcx
    movq %r13, %rdi
    movb $' ', %al
    repne scasb
    jne pwrite_usage
    leaq -1(%rdi), %rax
    cmpq %r13, %rax
    je pwrite_usage
    movb $0, -1(%rdi)
    xorq %r14, %r14
    xorq %r10, %r10
pwrite_parse_offset:
    movb (%rdi), %al
    cmpb $' ', %al
    je pwrite_offset_ready
    testb %al, %al
    jz pwrite_usage
    cmpb $'0', %al
    jb pwrite_invalid_offset
    cmpb $'9', %al
    ja pwrite_invalid_offset
    subb $'0', %al
    movzbq %al, %rax
    imulq $10, %r14, %r14
    jo pwrite_invalid_offset
    addq %rax, %r14
    cmpq $61440, %r14
    ja pwrite_invalid_offset
    incq %r10
    incq %rdi
    jmp pwrite_parse_offset
pwrite_offset_ready:
    testq %r10, %r10
    jz pwrite_usage
    incq %rdi
    cmpb $0, (%rdi)
    je pwrite_usage
    movq %rdi, %r15
    leaq input_buffer(%rip), %rax
    addq %r12, %rax
    movq %rax, %r9
    subq %r15, %r9
    movq $49, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    js pwrite_open_failed
    movq %rax, %rbx
    movq $58, %rax
    movq %rbx, %rdi
    movq %r14, %rsi
    movq %r15, %rdx
    movq %r9, %rcx
    int $0x80
    cmpq %r9, %rax
    jne pwrite_write_failed
    movq $12, %rax
    movq %rbx, %rdi
    int $0x80
    testq %rax, %rax
    js pwrite_close_failed
    leaq pwrite_success_text(%rip), %rdi
    movq $pwrite_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
pwrite_open_failed:
    jmp fileop_failed
pwrite_write_failed:
    movq %rax, %r15
    movq $12, %rax
    movq %rbx, %rdi
    int $0x80
    cmpq $-22, %r15
    je pwrite_hole
    cmpq $-27, %r15
    je pwrite_too_large
    cmpq $-28, %r15
    je fileop_no_space
    movq %r15, %rax
    jmp fileop_failed
pwrite_close_failed:
    leaq file_close_error_text(%rip), %rdi
    movq $file_close_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
pwrite_hole:
    leaq pwrite_hole_text(%rip), %rdi
    movq $pwrite_hole_text_len, %rsi
    call tty_write
    jmp shell_prompt
pwrite_too_large:
    leaq pwrite_too_large_text(%rip), %rdi
    movq $pwrite_too_large_text_len, %rsi
    call tty_write
    jmp shell_prompt
pwrite_usage:
    leaq pwrite_usage_text(%rip), %rdi
    movq $pwrite_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
pwrite_invalid_offset:
    leaq pwrite_invalid_offset_text(%rip), %rdi
    movq $pwrite_invalid_offset_text_len, %rsi
    call tty_write
    jmp shell_prompt
check_touch_prefix:
    cmpq $5, %r12
    jb check_write_prefix
    leaq input_buffer(%rip), %rdi
    leaq touch_literal(%rip), %rsi
    movq $5, %rcx
    repe cmpsb
    jne check_write_prefix
    cmpq $5, %r12
    je touch_usage
    cmpb $' ', input_buffer+5(%rip)
    jne unknown_command
    cmpq $7, %r12
    jb touch_usage
    leaq input_buffer+6(%rip), %r13
    movq %r12, %rcx
    subq $6, %rcx
    movq %r13, %rdi
    movb $' ', %al
    repne scasb
    je touch_usage
touch_path_ready:
    movq $19, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    js touch_create_failed
    movq %rax, %rdi
    movq $12, %rax
    int $0x80
    testq %rax, %rax
    js fileop_failed
    jmp touch_success
check_write_prefix:
    cmpq $5, %r12
    jb check_run_prefix
    leaq input_buffer(%rip), %rdi
    leaq write_literal(%rip), %rsi
    movq $5, %rcx
    repe cmpsb
    jne check_http_get_prefix
    cmpq $5, %r12
    je write_missing_arguments
    cmpb $' ', input_buffer+5(%rip)
    jne unknown_command
    cmpq $6, %r12
    jbe write_missing_arguments
    leaq input_buffer+6(%rip), %r13
    movq %r12, %r14
    subq $6, %r14
    movq %r13, %rdi
    movq %r14, %rcx
    movb $' ', %al
    repne scasb
    jne write_missing_text
    movq %rdi, %r15
    movq %r15, %r11
    subq %r13, %r11
    cmpq $2, %r11
    jb write_missing_name
    movb $0, -1(%r15)
    subq %r11, %r14
    testq %r14, %r14
    jz write_missing_text
    movq %r13, %rdi
    movq $19, %rax
    int $0x80
    testq %rax, %rax
    js write_create_failed
    movq %rax, %r12
    movq $18, %rax
    movq %r12, %rdi
    movq %r15, %rsi
    movq %r14, %rdx
    int $0x80
    cmpq %r14, %rax
    jne write_data_failed
    movq %r12, %rdi
    movq $12, %rax
    int $0x80
    testq %rax, %rax
    js write_close_failed
    leaq write_success_text(%rip), %rdi
    movq $write_success_text_len, %rsi
    call tty_write
    jmp shell_prompt

check_http_get_prefix:
    cmpq $8, %r12
    jb check_http_serve_prefix
    leaq input_buffer(%rip), %rdi
    leaq http_get_literal(%rip), %rsi
    movq $8, %rcx
    repe cmpsb
    jne check_http_serve_prefix
    cmpq $8, %r12
    je http_get_usage
    cmpb $' ', input_buffer+8(%rip)
    jne unknown_command
    cmpq $10, %r12
    jb http_get_usage
    movq %r12, %rdx
    subq $9, %rdx
    cmpq $128, %rdx
    ja http_get_url_too_long
    movq $13, %rax
    leaq httpget_elf_path(%rip), %rdi
    leaq input_buffer+9(%rip), %rsi
    int $0x80
    testq %rax, %rax
    js http_get_launch_failed
    movq %rax, %r13
    movq $14, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    js http_get_wait_failed
    movq %rax, %r14
    leaq child_status_prefix(%rip), %rdi
    movq $child_status_prefix_len, %rsi
    call tty_write
    movq %r14, %rax
    call df_write_u64
    leaq line_break(%rip), %rdi
    movq $2, %rsi
    call tty_write
    jmp shell_prompt
http_get_usage:
    leaq http_get_usage_text(%rip), %rdi
    movq $http_get_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
http_get_url_too_long:
    leaq http_get_url_too_long_text(%rip), %rdi
    movq $http_get_url_too_long_text_len, %rsi
    call tty_write
    jmp shell_prompt
http_get_launch_failed:
    leaq http_get_launch_error_text(%rip), %rdi
    movq $http_get_launch_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
http_get_wait_failed:
    leaq http_get_wait_error_text(%rip), %rdi
    movq $http_get_wait_error_text_len, %rsi
    call tty_write
    jmp shell_prompt

check_http_serve_prefix:
    cmpq $10, %r12
    jb check_run_prefix
    leaq input_buffer(%rip), %rdi
    leaq http_serve_literal(%rip), %rsi
    movq $10, %rcx
    repe cmpsb
    jne check_run_prefix
    cmpq $10, %r12
    jne http_serve_usage
    movq $13, %rax
    leaq httpd_elf_path(%rip), %rdi
    xorq %rsi, %rsi
    xorq %rdx, %rdx
    int $0x80
    testq %rax, %rax
    js http_serve_launch_failed
    movq %rax, %r13
    movq $14, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    js http_serve_wait_failed
    movq %rax, %r14
    leaq child_status_prefix(%rip), %rdi
    movq $child_status_prefix_len, %rsi
    call tty_write
    movq %r14, %rax
    call df_write_u64
    leaq line_break(%rip), %rdi
    movq $2, %rsi
    call tty_write
    jmp shell_prompt
http_serve_usage:
    leaq http_serve_usage_text(%rip), %rdi
    movq $http_serve_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
http_serve_launch_failed:
    leaq http_serve_launch_error_text(%rip), %rdi
    movq $http_serve_launch_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
http_serve_wait_failed:
    leaq http_serve_wait_error_text(%rip), %rdi
    movq $http_serve_wait_error_text_len, %rsi
    call tty_write
    jmp shell_prompt

check_run_prefix:
    cmpq $3, %r12
    jb check_fileop_prefix
    leaq input_buffer(%rip), %rdi
    leaq run_literal(%rip), %rsi
    movq $3, %rcx
    repe cmpsb
    jne check_fileop_prefix
    cmpq $3, %r12
    je run_usage
    cmpb $' ', input_buffer+3(%rip)
    jne check_fileop_prefix
    cmpq $4, %r12
    je run_usage
    cmpb $' ', input_buffer+4(%rip)
    je run_usage

    leaq input_buffer+4(%rip), %rdi
    leaq input_buffer(%rip), %r8
    addq %r12, %r8
    movq %r8, %rcx
    subq %rdi, %rcx
    movb $' ', %al
    repne scasb
    jne run_without_arguments
    leaq -1(%rdi), %r9
    movb $0, (%r9)
    movq %rdi, %rsi
    movq %r8, %rdx
    subq %rsi, %rdx
    testq %rdx, %rdx
    jz run_usage
    cmpq $128, %rdx
    ja run_arguments_too_long
    jmp run_spawn
run_without_arguments:
    xorq %rsi, %rsi
    xorq %rdx, %rdx
run_spawn:
    movq $13, %rax
    leaq input_buffer+4(%rip), %rdi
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

run_usage:
    leaq run_usage_text(%rip), %rdi
    movq $run_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
run_arguments_too_long:
    leaq run_arguments_too_long_text(%rip), %rdi
    movq $run_arguments_too_long_text_len, %rsi
    call tty_write
    jmp shell_prompt

check_fileop_prefix:
check_chmod_prefix:
    cmpq $5, %r12
    jb check_truncate_prefix
    leaq input_buffer(%rip), %rdi
    leaq chmod_literal(%rip), %rsi
    movq $5, %rcx
    repe cmpsb
    jne check_truncate_prefix
    cmpq $5, %r12
    je chmod_usage
    cmpb $' ', input_buffer+5(%rip)
    jne unknown_command
    cmpq $10, %r12
    jb chmod_usage
    cmpb $'w', input_buffer+7(%rip)
    jne chmod_usage
    cmpb $' ', input_buffer+8(%rip)
    jne chmod_usage
    cmpb $'+', input_buffer+6(%rip)
    je chmod_make_writable
    cmpb $'-', input_buffer+6(%rip)
    jne chmod_usage
    movq $1, %rsi
    jmp chmod_invoke
chmod_make_writable:
    xorq %rsi, %rsi
chmod_invoke:
    leaq input_buffer+9(%rip), %r13
    movq %r12, %rcx
    subq $9, %rcx
    movq %r13, %rdi
    movb $' ', %al
    repne scasb
    jne chmod_path_ready
    jmp chmod_usage
chmod_path_ready:
    movq $51, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jz chmod_success
    jmp fileop_failed
check_truncate_prefix:
    cmpq $8, %r12
    jb check_mkdir_prefix
    leaq input_buffer(%rip), %rdi
    leaq truncate_literal(%rip), %rsi
    movq $8, %rcx
    repe cmpsb
    jne check_mkdir_prefix
    cmpq $8, %r12
    je truncate_usage
    cmpb $' ', input_buffer+8(%rip)
    jne unknown_command
    cmpq $10, %r12
    jb truncate_usage
    leaq input_buffer+9(%rip), %r13
    movq %r12, %rcx
    subq $9, %rcx
    movq %r13, %rdi
    movb $' ', %al
    repne scasb
    je truncate_usage
    movq $50, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jz truncate_success
    cmpq $-21, %rax
    je truncate_is_directory
    jmp fileop_failed

check_mkdir_prefix:
    cmpq $5, %r12
    jb check_rmdir_prefix
    leaq input_buffer(%rip), %rdi
    leaq mkdir_literal(%rip), %rsi
    movq $5, %rcx
    repe cmpsb
    jne check_rmdir_prefix
    cmpq $5, %r12
    je mkdir_usage
    cmpb $' ', input_buffer+5(%rip)
    jne unknown_command
    cmpq $8, %r12
    jb mkdir_usage
    cmpb $'-', input_buffer+6(%rip)
    je mkdir_option_prefix
mkdir_single_path:
    cmpq $7, %r12
    jb mkdir_usage
    leaq input_buffer+6(%rip), %r13
    movq $45, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jz mkdir_success
    jmp fileop_failed
mkdir_option_prefix:
    cmpb $'p', input_buffer+7(%rip)
    jne mkdir_usage
    cmpb $' ', input_buffer+8(%rip)
    jne mkdir_p_usage
    cmpq $10, %r12
    jb mkdir_p_usage
    leaq input_buffer+9(%rip), %r13
    movq $52, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jz mkdir_p_success
    jmp fileop_failed

check_rmdir_prefix:
    cmpq $5, %r12
    jb check_rm_prefix
    leaq input_buffer(%rip), %rdi
    leaq rmdir_literal(%rip), %rsi
    movq $5, %rcx
    repe cmpsb
    jne check_rm_prefix
    cmpq $5, %r12
    je rmdir_usage
    cmpb $' ', input_buffer+5(%rip)
    jne unknown_command
    cmpq $7, %r12
    jb rmdir_usage
    leaq input_buffer+6(%rip), %r13
    movq %r12, %rcx
    subq $6, %rcx
    movq %r13, %rdi
    movb $' ', %al
    repne scasb
    je rmdir_usage
    movq $47, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jz rmdir_success
    jmp fileop_failed

check_rm_prefix:
    cmpq $2, %r12
    jb check_mv_prefix
    leaq input_buffer(%rip), %rdi
    leaq rm_literal(%rip), %rsi
    movq $2, %rcx
    repe cmpsb
    jne check_mv_prefix
    cmpq $2, %r12
    je rm_usage
    cmpb $' ', input_buffer+2(%rip)
    jne unknown_command
    cmpq $4, %r12
    jb rm_usage
    cmpb $'-', input_buffer+3(%rip)
    jne rm_regular
    cmpq $5, %r12
    je rm_recursive_usage
    cmpb $'r', input_buffer+4(%rip)
    jne rm_regular
    cmpb $' ', input_buffer+5(%rip)
    je rm_recursive
rm_regular:
    leaq input_buffer+3(%rip), %r13
    movq %r12, %rcx
    subq $3, %rcx
    movq %r13, %rdi
    movb $' ', %al
    repne scasb
    je rm_usage
    movq $46, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jz rm_success
    jmp fileop_failed
rm_recursive:
    cmpq $7, %r12
    jb rm_recursive_usage
    cmpb $'r', input_buffer+4(%rip)
    jne rm_recursive_usage
    cmpb $' ', input_buffer+5(%rip)
    jne rm_recursive_usage
    leaq input_buffer+6(%rip), %r13
    movq %r12, %rcx
    subq $6, %rcx
    movq %r13, %rdi
    movb $' ', %al
    repne scasb
    je rm_recursive_usage
    movq $53, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jz rm_recursive_success
    jmp fileop_failed

check_mv_prefix:
    jmp check_fat32_remove_prefix
check_fat32_remove_prefix:
    cmpq $13, %r12
    jb check_fat32_rmdir_prefix
    leaq input_buffer(%rip), %rdi
    leaq fat32_rm_tree_literal(%rip), %rsi
    movq $13, %rcx
    repe cmpsb
    jne check_fat32_rmdir_prefix
    cmpq $13, %r12
    je fat32_rm_tree_usage
    cmpb $' ', input_buffer+13(%rip)
    jne unknown_command
    movq $67, %r14
    leaq input_buffer+14(%rip), %r13
    jmp fat32_remove_parse_path
check_fat32_rmdir_prefix:
    cmpq $11, %r12
    jb check_fat32_rm_prefix
    leaq input_buffer(%rip), %rdi
    leaq fat32_rmdir_literal(%rip), %rsi
    movq $11, %rcx
    repe cmpsb
    jne check_fat32_rm_prefix
    cmpq $11, %r12
    je fat32_rmdir_usage
    cmpb $' ', input_buffer+11(%rip)
    jne unknown_command
    movq $66, %r14
    leaq input_buffer+12(%rip), %r13
    jmp fat32_remove_parse_path
check_fat32_rm_prefix:
    cmpq $8, %r12
    jb check_mv_command
    leaq input_buffer(%rip), %rdi
    leaq fat32_rm_literal(%rip), %rsi
    movq $8, %rcx
    repe cmpsb
    jne check_mv_command
    cmpq $8, %r12
    je fat32_rm_usage
    cmpb $' ', input_buffer+8(%rip)
    jne unknown_command
    movq $64, %r14
    leaq input_buffer+9(%rip), %r13
fat32_remove_parse_path:
    leaq input_buffer(%rip), %rbx
    addq %r12, %rbx
    cmpq %rbx, %r13
    jae fat32_remove_usage
    cmpb $'"', (%r13)
    je fat32_remove_quoted_path
    movq %r13, %rdi
    movq %rbx, %rcx
    subq %r13, %rcx
    movb $' ', %al
    repne scasb
    jne fat32_remove_check_components
    jmp fat32_remove_usage
fat32_remove_quoted_path:
    incq %r13
    movq %rbx, %rcx
    subq %r13, %rcx
    movq %r13, %rdi
    movb $'"', %al
    repne scasb
    jne fat32_remove_usage
    leaq -1(%rdi), %rax
    cmpq %r13, %rax
    je fat32_remove_usage
    movb $0, (%rax)
    movq %rdi, %r15
fat32_remove_check_quote_tail:
    cmpq %rbx, %r15
    jae fat32_remove_check_components
    cmpb $' ', (%r15)
    jne fat32_remove_usage
    incq %r15
    jmp fat32_remove_check_quote_tail
fat32_remove_check_components:
    movq %r13, %rsi
fat32_remove_component_start:
    cmpq %rbx, %rsi
    jae fat32_remove_invoke
    cmpb $'/', (%rsi)
    jne fat32_remove_component_scan
    incq %rsi
    jmp fat32_remove_component_start
fat32_remove_component_scan:
    movq %rsi, %rax
fat32_remove_component_loop:
    cmpq %rbx, %rsi
    jae fat32_remove_component_check
    cmpb $'/', (%rsi)
    je fat32_remove_component_check
    incq %rsi
    jmp fat32_remove_component_loop
fat32_remove_component_check:
    movq %rsi, %rdx
    subq %rax, %rdx
    cmpq $1, %rdx
    jne fat32_remove_check_parent_dot
    cmpb $'.', (%rax)
    je fat32_remove_invalid_path
fat32_remove_check_parent_dot:
    cmpq $2, %rdx
    jne fat32_remove_component_next
    cmpb $'.', (%rax)
    jne fat32_remove_component_next
    cmpb $'.', 1(%rax)
    je fat32_remove_invalid_path
fat32_remove_component_next:
    cmpq %rbx, %rsi
    jae fat32_remove_invoke
    incq %rsi
    jmp fat32_remove_component_start
fat32_remove_invoke:
    movq %r14, %rax
    movq %r13, %rdi
    int $0x80
    testq %rax, %rax
    jnz fat32_remove_failed
    cmpq $64, %r14
    je fat32_unlink_success
    cmpq $66, %r14
    je fat32_rmdir_success
    jmp fat32_remove_tree_success
fat32_remove_usage:
    cmpq $64, %r14
    je fat32_rm_usage
    cmpq $66, %r14
    je fat32_rmdir_usage
    jmp fat32_rm_tree_usage
fat32_remove_failed:
    cmpq $-2, %rax
    je file_not_found
    cmpq $-13, %rax
    je fat32_remove_denied
    cmpq $-20, %rax
    je fileop_not_directory
    cmpq $-21, %rax
    je fat32_remove_is_directory
    cmpq $-28, %rax
    je fat32_remove_no_space
    cmpq $-36, %rax
    je fat32_remove_path_too_long
    cmpq $-39, %rax
    je fileop_not_empty
    cmpq $-22, %rax
    je fat32_remove_invalid_path
    cmpq $-7, %rax
    je fat32_remove_too_large
    leaq fat32_remove_error_text(%rip), %rdi
    movq $fat32_remove_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
fat32_remove_is_directory:
    leaq fat32_remove_is_directory_text(%rip), %rdi
    movq $fat32_remove_is_directory_text_len, %rsi
    call tty_write
    jmp shell_prompt
fat32_remove_invalid_path:
    leaq fat32_remove_invalid_path_text(%rip), %rdi
    movq $fat32_remove_invalid_path_text_len, %rsi
    call tty_write
    jmp shell_prompt
fat32_remove_path_too_long:
    leaq fat32_remove_path_too_long_text(%rip), %rdi
    movq $fat32_remove_path_too_long_text_len, %rsi
    call tty_write
    jmp shell_prompt
fat32_remove_denied:
    leaq fat32_remove_denied_text(%rip), %rdi
    movq $fat32_remove_denied_text_len, %rsi
    call tty_write
    jmp shell_prompt
fat32_remove_no_space:
    leaq fat32_remove_no_space_text(%rip), %rdi
    movq $fat32_remove_no_space_text_len, %rsi
    call tty_write
    jmp shell_prompt
fat32_remove_too_large:
    leaq fat32_remove_too_large_text(%rip), %rdi
    movq $fat32_remove_too_large_text_len, %rsi
    call tty_write
    jmp shell_prompt
fat32_unlink_success:
    leaq fat32_unlink_success_text(%rip), %rdi
    movq $fat32_unlink_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
fat32_rmdir_success:
    leaq fat32_rmdir_success_text(%rip), %rdi
    movq $fat32_rmdir_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
fat32_remove_tree_success:
    leaq fat32_remove_tree_success_text(%rip), %rdi
    movq $fat32_remove_tree_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
fat32_rm_usage:
    leaq fat32_rm_usage_text(%rip), %rdi
    movq $fat32_rm_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
fat32_rmdir_usage:
    leaq fat32_rmdir_usage_text(%rip), %rdi
    movq $fat32_rmdir_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
fat32_rm_tree_usage:
    leaq fat32_rm_tree_usage_text(%rip), %rdi
    movq $fat32_rm_tree_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
check_mv_command:
    cmpq $2, %r12
    jb check_rename_prefix
    leaq input_buffer(%rip), %rdi
    leaq mv_literal(%rip), %rsi
    movq $2, %rcx
    repe cmpsb
    jne check_rename_prefix
    cmpq $2, %r12
    je mv_usage
    cmpb $' ', input_buffer+2(%rip)
    jne unknown_command
    cmpq $6, %r12
    jb mv_usage
    cmpb $' ', input_buffer+3(%rip)
    je mv_usage
    leaq input_buffer+3(%rip), %r13
    movq %r12, %rcx
    subq $3, %rcx
    movq %r13, %rdi
    movb $' ', %al
    repne scasb
    jne mv_usage
    leaq input_buffer(%rip), %rax
    addq %r12, %rax
    cmpq %rax, %rdi
    je mv_usage
    movq %rdi, %r15
    leaq -1(%rdi), %rax
    movb $0, (%rax)
    leaq input_buffer(%rip), %rax
    addq %r12, %rax
    movq %rax, %rcx
    subq %r15, %rcx
    movq %r15, %rdi
    movb $' ', %al
    repne scasb
    je mv_usage
    leaq input_buffer+3(%rip), %rdi
    movq %r15, %rsi
    movq $48, %rax
    int $0x80
    testq %rax, %rax
    jz mv_success
    jmp fileop_failed

check_rename_prefix:
    cmpq $6, %r12
    jb unknown_command
    leaq input_buffer(%rip), %rdi
    leaq rename_literal(%rip), %rsi
    movq $6, %rcx
    repe cmpsb
    jne unknown_command
    cmpq $6, %r12
    je rename_usage
    cmpb $' ', input_buffer+6(%rip)
    jne unknown_command
    cmpq $10, %r12
    jb rename_usage
    leaq input_buffer+7(%rip), %r13
    leaq input_buffer(%rip), %rbx
    addq %r12, %rbx
    cmpb $'"', (%r13)
    je rename_quoted_source
rename_unquoted_source:
    movq %r13, %rdi
    movq %rbx, %rcx
    subq %r13, %rcx
    movb $' ', %al
    repne scasb
    jne rename_usage
    leaq -1(%rdi), %rax
    cmpq %r13, %rax
    je rename_usage
    movb $0, (%rax)
    movq %rdi, %r15
    jmp rename_skip_source_spaces
rename_quoted_source:
    incq %r13
    movq %rbx, %rcx
    subq %r13, %rcx
    movq %r13, %rdi
    movb $'"', %al
    repne scasb
    jne rename_usage
    leaq -1(%rdi), %rax
    cmpq %r13, %rax
    je rename_usage
    movb $0, (%rax)
    cmpq %rbx, %rdi
    jae rename_usage
    cmpb $' ', (%rdi)
    jne rename_usage
    movq %rdi, %r15
    incq %r15
rename_skip_source_spaces:
    cmpq %rbx, %r15
    jae rename_usage
    cmpb $' ', (%r15)
    jne rename_parse_target
    incq %r15
    jmp rename_skip_source_spaces
rename_parse_target:
    cmpb $'"', (%r15)
    je rename_quoted_target
    movq %r15, %rdi
    movq %rbx, %rcx
    subq %r15, %rcx
    movb $' ', %al
    repne scasb
    jne rename_invoke
    jmp rename_usage
rename_quoted_target:
    incq %r15
    movq %rbx, %rcx
    subq %r15, %rcx
    movq %r15, %rdi
    movb $'"', %al
    repne scasb
    jne rename_usage
    leaq -1(%rdi), %rax
    cmpq %r15, %rax
    je rename_usage
    movb $0, (%rax)
rename_check_target_tail:
    cmpq %rbx, %rdi
    jae rename_invoke
    cmpb $' ', (%rdi)
    jne rename_usage
    incq %rdi
    jmp rename_check_target_tail
rename_invoke:
    movq $68, %rax
    movq %r13, %rdi
    movq %r15, %rsi
    int $0x80
    testq %rax, %rax
    jz rename_success
    jmp rename_failed
rename_success:
    jmp mv_success
rename_usage:
    leaq rename_usage_text(%rip), %rdi
    movq $rename_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
rename_failed:
    cmpq $-2, %rax
    je file_not_found
    cmpq $-17, %rax
    je fileop_exists
    cmpq $-22, %rax
    je rename_invalid_path
    cmpq $-36, %rax
    je rename_path_too_long
    cmpq $-13, %rax
    je rename_denied
    cmpq $-20, %rax
    je fileop_not_directory
    cmpq $-21, %rax
    je fileop_is_directory
    cmpq $-39, %rax
    je fileop_not_empty
    cmpq $-40, %rax
    je fileop_directory_cycle
    cmpq $-16, %rax
    je fileop_busy
    cmpq $-28, %rax
    je fileop_no_space
    leaq rename_error_text(%rip), %rdi
    movq $rename_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
rename_invalid_path:
    leaq rename_invalid_path_text(%rip), %rdi
    movq $rename_invalid_path_text_len, %rsi
    call tty_write
    jmp shell_prompt
rename_path_too_long:
    leaq rename_path_too_long_text(%rip), %rdi
    movq $rename_path_too_long_text_len, %rsi
    call tty_write
    jmp shell_prompt
rename_denied:
    leaq rename_denied_text(%rip), %rdi
    movq $rename_denied_text_len, %rsi
    call tty_write
    jmp shell_prompt

chmod_success:
    cmpq $0, %rsi
    jne chmod_readonly_success
    leaq chmod_writable_success_text(%rip), %rdi
    movq $chmod_writable_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
chmod_readonly_success:
    leaq chmod_readonly_success_text(%rip), %rdi
    movq $chmod_readonly_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
chmod_usage:
    leaq chmod_usage_text(%rip), %rdi
    movq $chmod_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
touch_create_failed:
    cmpq $-17, %rax
    je touch_exists
    cmpq $-21, %rax
    je touch_exists
    jmp fileop_failed
touch_success:
    leaq touch_success_text(%rip), %rdi
    movq $touch_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
touch_exists:
    leaq touch_exists_text(%rip), %rdi
    movq $touch_exists_text_len, %rsi
    call tty_write
    jmp shell_prompt
touch_usage:
    leaq touch_usage_text(%rip), %rdi
    movq $touch_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
mkdir_success:
    leaq mkdir_success_text(%rip), %rdi
    movq $mkdir_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
mkdir_p_success:
    leaq mkdir_p_success_text(%rip), %rdi
    movq $mkdir_p_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
truncate_success:
    leaq truncate_success_text(%rip), %rdi
    movq $truncate_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
truncate_usage:
    leaq truncate_usage_text(%rip), %rdi
    movq $truncate_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
truncate_is_directory:
    leaq truncate_is_directory_text(%rip), %rdi
    movq $truncate_is_directory_text_len, %rsi
    call tty_write
    jmp shell_prompt
rmdir_success:
    leaq rmdir_success_text(%rip), %rdi
    movq $rmdir_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
rm_success:
    leaq rm_success_text(%rip), %rdi
    movq $rm_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
rm_recursive_success:
    leaq rm_recursive_success_text(%rip), %rdi
    movq $rm_recursive_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
mv_success:
    leaq mv_success_text(%rip), %rdi
    movq $mv_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
mkdir_usage:
    leaq mkdir_usage_text(%rip), %rdi
    movq $mkdir_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
mkdir_p_usage:
    leaq mkdir_p_usage_text(%rip), %rdi
    movq $mkdir_p_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
rmdir_usage:
    leaq rmdir_usage_text(%rip), %rdi
    movq $rmdir_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
rm_usage:
    leaq rm_usage_text(%rip), %rdi
    movq $rm_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
rm_recursive_usage:
    leaq rm_recursive_usage_text(%rip), %rdi
    movq $rm_recursive_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
mv_usage:
    leaq mv_usage_text(%rip), %rdi
    movq $mv_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
fileop_failed:
    cmpq $-2, %rax
    je file_not_found
    cmpq $-17, %rax
    je fileop_exists
    cmpq $-22, %rax
    je invalid_filename
    cmpq $-36, %rax
    je filename_too_long
    cmpq $-13, %rax
    je fileop_read_only
    cmpq $-21, %rax
    je fileop_is_directory
    cmpq $-20, %rax
    je fileop_not_directory
    cmpq $-39, %rax
    je fileop_not_empty
    cmpq $-40, %rax
    je fileop_directory_cycle
    cmpq $-16, %rax
    je fileop_busy
    cmpq $-7, %rax
    je fileop_tree_too_large
    cmpq $-28, %rax
    je fileop_no_space
    leaq fileop_io_error_text(%rip), %rdi
    movq $fileop_io_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
fileop_exists:
    leaq fileop_exists_text(%rip), %rdi
    movq $fileop_exists_text_len, %rsi
    call tty_write
    jmp shell_prompt
fileop_read_only:
    leaq fileop_read_only_text(%rip), %rdi
    movq $fileop_read_only_text_len, %rsi
    call tty_write
    jmp shell_prompt
fileop_is_directory:
    leaq fileop_is_directory_text(%rip), %rdi
    movq $fileop_is_directory_text_len, %rsi
    call tty_write
    jmp shell_prompt
fileop_not_directory:
    leaq fileop_not_directory_text(%rip), %rdi
    movq $fileop_not_directory_text_len, %rsi
    call tty_write
    jmp shell_prompt
fileop_not_empty:
    leaq fileop_not_empty_text(%rip), %rdi
    movq $fileop_not_empty_text_len, %rsi
    call tty_write
    jmp shell_prompt
fileop_directory_cycle:
    leaq fileop_directory_cycle_text(%rip), %rdi
    movq $fileop_directory_cycle_text_len, %rsi
    call tty_write
    jmp shell_prompt
fileop_busy:
    leaq fileop_busy_text(%rip), %rdi
    movq $fileop_busy_text_len, %rsi
    call tty_write
    jmp shell_prompt
fileop_tree_too_large:
    leaq fileop_tree_too_large_text(%rip), %rdi
    movq $fileop_tree_too_large_text_len, %rsi
    call tty_write
    jmp shell_prompt
fileop_no_space:
    leaq fileop_no_space_text(%rip), %rdi
    movq $fileop_no_space_text_len, %rsi
    call tty_write
    jmp shell_prompt

show_help:
    leaq help_text(%rip), %rdi
    movq $help_text_command_len, %rsi
    call tty_write
    leaq help_text_fat32_commands(%rip), %rdi
    movq $help_text_fat32_commands_len, %rsi
    call tty_write
    leaq help_text_network(%rip), %rdi
    movq $help_text_network_len, %rsi
    call tty_write
    leaq help_text_rest_1(%rip), %rdi
    movq $help_text_rest_1_len, %rsi
    call tty_write
    leaq help_text_rest_2(%rip), %rdi
    movq $help_text_rest_2_len, %rsi
    call tty_write
    leaq help_text_rest_3(%rip), %rdi
    movq $help_text_rest_3_len, %rsi
    call tty_write
    leaq help_text_rest_4(%rip), %rdi
    movq $help_text_rest_4_len, %rsi
    call tty_write
    leaq help_text_rest_5(%rip), %rdi
    movq $help_text_rest_5_len, %rsi
    call tty_write
    jmp shell_prompt

list_files:
    xorq %r13, %r13
list_page:
    movq $79, %rax
    movq %r12, %rdi
    leaq root_names(%rip), %rsi
    movq $32, %rdx
    movq %r13, %rcx
    int $0x80
    testq %rax, %rax
    js list_error
    movq %rax, %r14
    movq %rcx, %r13
    testq %r14, %r14
    jz shell_prompt
    xorq %r15, %r15
list_entry:
    cmpq %r14, %r15
    jae list_page
    leaq root_names(%rip), %rbx
    movq %r15, %rax
    imulq $276, %rax, %rax
    addq %rax, %rbx
    leaq list_name_buffer(%rip), %rdi
    xorq %r11, %r11
list_copy_name:
    movb (%rbx,%r11), %al
    testb %al, %al
    jz list_line_end
    movb %al, (%rdi,%r11)
    incq %r11
    jmp list_copy_name
list_line_end:
    testb $0x10, 267(%rbx)
    jz list_line_break
    movb $'/', (%rdi,%r11)
    incq %r11
list_line_break:
    movb $'\r', (%rdi,%r11)
    incq %r11
    movb $'\n', (%rdi,%r11)
    incq %r11
    leaq list_name_buffer(%rip), %rdi
    movq %r11, %rsi
    call tty_write
    incq %r15
    jmp list_entry
list_error:
    cmpq $-2, %rax
    je file_not_found
    cmpq $-20, %rax
    je list_not_directory
    cmpq $-22, %rax
    je invalid_filename
    cmpq $-36, %rax
    je filename_too_long
    cmpq $-7, %rax
    je list_too_many_entries
    jmp list_failed

ping_success:
    leaq ping_reply_prefix(%rip), %rdi
    movq $ping_reply_prefix_len, %rsi
    call tty_write
    leaq input_buffer+5(%rip), %rdi
    movq %r12, %rsi
    subq $5, %rsi
    call tty_write
    leaq ping_reply_suffix(%rip), %rdi
    movq $ping_reply_suffix_len, %rsi
    call tty_write
    jmp shell_prompt
ping_timeout:
    leaq ping_timeout_prefix(%rip), %rdi
    movq $ping_timeout_prefix_len, %rsi
    call tty_write
    leaq input_buffer+5(%rip), %rdi
    movq %r12, %rsi
    subq $5, %rsi
    call tty_write
    leaq line_break(%rip), %rdi
    movq $2, %rsi
    call tty_write
    jmp shell_prompt
ping_usage:
    leaq ping_usage_text(%rip), %rdi
    movq $ping_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
ping_no_device:
    leaq ping_no_device_text(%rip), %rdi
    movq $ping_no_device_text_len, %rsi
    call tty_write
    jmp shell_prompt
ping_same_link_only:
    leaq ping_same_link_text(%rip), %rdi
    movq $ping_same_link_text_len, %rsi
    call tty_write
    jmp shell_prompt
ping_invalid_address:
    leaq ping_invalid_address_text(%rip), %rdi
    movq $ping_invalid_address_text_len, %rsi
    call tty_write
    jmp shell_prompt
ping_denied:
    leaq ping_denied_text(%rip), %rdi
    movq $ping_denied_text_len, %rsi
    call tty_write
    jmp shell_prompt
ping_io_error:
    leaq ping_io_error_text(%rip), %rdi
    movq $ping_io_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
udp_send_success:
    leaq udp_send_success_text(%rip), %rdi
    movq $udp_send_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
udp_receive_success:
    movq %rax, %r13
    leaq udp_receive_prefix(%rip), %rdi
    movq $udp_receive_prefix_len, %rsi
    call tty_write
    leaq udp_receive_buffer(%rip), %rdi
    movq %r13, %rsi
    call tty_write
    leaq line_break(%rip), %rdi
    movq $2, %rsi
    call tty_write
    jmp shell_prompt
udp_send_usage:
    leaq udp_send_usage_text(%rip), %rdi
    movq $udp_send_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
udp_recv_usage:
    leaq udp_recv_usage_text(%rip), %rdi
    movq $udp_recv_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
udp_no_device:
    leaq udp_no_device_text(%rip), %rdi
    movq $udp_no_device_text_len, %rsi
    call tty_write
    jmp shell_prompt
udp_timeout:
    leaq udp_timeout_text(%rip), %rdi
    movq $udp_timeout_text_len, %rsi
    call tty_write
    jmp shell_prompt
udp_unreachable:
    leaq udp_unreachable_text(%rip), %rdi
    movq $udp_unreachable_text_len, %rsi
    call tty_write
    jmp shell_prompt
udp_too_large:
    leaq udp_too_large_text(%rip), %rdi
    movq $udp_too_large_text_len, %rsi
    call tty_write
    jmp shell_prompt
udp_truncated:
    leaq udp_truncated_text(%rip), %rdi
    movq $udp_truncated_text_len, %rsi
    call tty_write
    jmp shell_prompt
udp_invalid_arguments:
    leaq udp_invalid_arguments_text(%rip), %rdi
    movq $udp_invalid_arguments_text_len, %rsi
    call tty_write
    jmp shell_prompt
udp_io_error:
    leaq udp_io_error_text(%rip), %rdi
    movq $udp_io_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_echo_success:
    leaq tcp_echo_success_text(%rip), %rdi
    movq $tcp_echo_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_echo_usage:
    leaq tcp_echo_usage_text(%rip), %rdi
    movq $tcp_echo_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_echo_no_device:
    leaq udp_no_device_text(%rip), %rdi
    movq $udp_no_device_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_echo_timeout:
    leaq tcp_echo_timeout_text(%rip), %rdi
    movq $tcp_echo_timeout_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_echo_unreachable:
    leaq udp_unreachable_text(%rip), %rdi
    movq $udp_unreachable_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_echo_refused:
    leaq tcp_echo_refused_text(%rip), %rdi
    movq $tcp_echo_refused_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_echo_reset:
    leaq tcp_echo_reset_text(%rip), %rdi
    movq $tcp_echo_reset_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_echo_too_large:
    leaq tcp_echo_too_large_text(%rip), %rdi
    movq $tcp_echo_too_large_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_echo_invalid_arguments:
    leaq tcp_echo_invalid_arguments_text(%rip), %rdi
    movq $tcp_echo_invalid_arguments_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_echo_io_error:
    leaq tcp_echo_io_error_text(%rip), %rdi
    movq $tcp_echo_io_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_serve_success:
    leaq tcp_serve_success_text(%rip), %rdi
    movq $tcp_serve_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_serve_usage:
    leaq tcp_serve_usage_text(%rip), %rdi
    movq $tcp_serve_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_serve_no_device:
    leaq tcp_serve_no_device_text(%rip), %rdi
    movq $tcp_serve_no_device_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_serve_timeout:
    leaq tcp_serve_timeout_text(%rip), %rdi
    movq $tcp_serve_timeout_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_serve_reset:
    leaq tcp_serve_reset_text(%rip), %rdi
    movq $tcp_serve_reset_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_serve_too_large:
    leaq tcp_serve_too_large_text(%rip), %rdi
    movq $tcp_serve_too_large_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_serve_invalid_arguments:
    leaq tcp_serve_invalid_arguments_text(%rip), %rdi
    movq $tcp_serve_invalid_arguments_text_len, %rsi
    call tty_write
    jmp shell_prompt
tcp_serve_io_error:
    leaq tcp_serve_io_error_text(%rip), %rdi
    movq $tcp_serve_io_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
dhcp_success:
    leaq dhcp_success_text(%rip), %rdi
    movq $dhcp_success_text_len, %rsi
    call tty_write
    jmp shell_prompt
dhcp_no_device:
    leaq udp_no_device_text(%rip), %rdi
    movq $udp_no_device_text_len, %rsi
    call tty_write
    jmp shell_prompt
dhcp_timeout:
    leaq dhcp_timeout_text(%rip), %rdi
    movq $dhcp_timeout_text_len, %rsi
    call tty_write
    jmp shell_prompt
dhcp_rejected:
    leaq dhcp_rejected_text(%rip), %rdi
    movq $dhcp_rejected_text_len, %rsi
    call tty_write
    jmp shell_prompt
dhcp_error:
    leaq dhcp_error_text(%rip), %rdi
    movq $dhcp_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
dns_usage:
    leaq dns_usage_text(%rip), %rdi
    movq $dns_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
dns_no_server:
    leaq dns_no_server_text(%rip), %rdi
    movq $dns_no_server_text_len, %rsi
    call tty_write
    jmp shell_prompt
dns_not_found:
    leaq dns_not_found_text(%rip), %rdi
    movq $dns_not_found_text_len, %rsi
    call tty_write
    jmp shell_prompt
dns_timeout:
    leaq dns_timeout_text(%rip), %rdi
    movq $dns_timeout_text_len, %rsi
    call tty_write
    jmp shell_prompt
dns_too_large:
    leaq dns_too_large_text(%rip), %rdi
    movq $dns_too_large_text_len, %rsi
    call tty_write
    jmp shell_prompt
dns_protocol:
    leaq dns_protocol_text(%rip), %rdi
    movq $dns_protocol_text_len, %rsi
    call tty_write
    jmp shell_prompt
dns_unreachable:
    leaq dns_unreachable_text(%rip), %rdi
    movq $dns_unreachable_text_len, %rsi
    call tty_write
    jmp shell_prompt
dns_invalid_name:
    leaq dns_invalid_name_text(%rip), %rdi
    movq $dns_invalid_name_text_len, %rsi
    call tty_write
    jmp shell_prompt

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
list_usage:
    leaq list_usage_text(%rip), %rdi
    movq $list_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
list_not_directory:
    leaq list_not_directory_text(%rip), %rdi
    movq $list_not_directory_text_len, %rsi
    call tty_write
    jmp shell_prompt
list_too_many_entries:
    leaq list_too_many_entries_text(%rip), %rdi
    movq $list_too_many_entries_text_len, %rsi
    call tty_write
    jmp shell_prompt
list_failed:
    leaq list_error_text(%rip), %rdi
    movq $list_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
cat_missing_path:
    leaq cat_missing_path_text(%rip), %rdi
    movq $cat_missing_path_text_len, %rsi
    call tty_write
    jmp shell_prompt
cat_bad_syntax:
    leaq cat_usage_text(%rip), %rdi
    movq $cat_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
cat_open_failed:
    cmpq $-2, %rax
    je file_not_found
    cmpq $-22, %rax
    je invalid_filename
    cmpq $-36, %rax
    je filename_too_long
    cmpq $-24, %rax
    je too_many_open_files
    jmp cat_io_failed
cat_read_failed:
    movq $12, %rax
    movq %r12, %rdi
    int $0x80
    jmp cat_io_failed
cat_output_failed:
    movq $12, %rax
    movq %r12, %rdi
    int $0x80
    leaq terminal_output_error_text(%rip), %rdi
    movq $terminal_output_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
cat_close_failed:
    leaq file_close_error_text(%rip), %rdi
    movq $file_close_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
cat_io_failed:
    leaq cat_io_error_text(%rip), %rdi
    movq $cat_io_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
append_usage:
    leaq append_usage_text(%rip), %rdi
    movq $append_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
append_open_failed:
    jmp fileop_failed
append_write_failed:
    movq %rax, %r15
    movq $12, %rax
    movq %rbx, %rdi
    int $0x80
    cmpq $-27, %r15
    je append_file_too_large
    cmpq $-28, %r15
    je fileop_no_space
    leaq fileop_io_error_text(%rip), %rdi
    movq $fileop_io_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
append_file_too_large:
    leaq append_too_large_text(%rip), %rdi
    movq $append_too_large_text_len, %rsi
    call tty_write
    jmp shell_prompt
append_close_failed:
    leaq file_close_error_text(%rip), %rdi
    movq $file_close_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
write_missing_arguments:
    leaq write_usage_text(%rip), %rdi
    movq $write_usage_text_len, %rsi
    call tty_write
    jmp shell_prompt
write_missing_name:
    leaq write_missing_name_text(%rip), %rdi
    movq $write_missing_name_text_len, %rsi
    call tty_write
    jmp shell_prompt
write_missing_text:
    leaq write_missing_text_text(%rip), %rdi
    movq $write_missing_text_len, %rsi
    call tty_write
    jmp shell_prompt
write_create_failed:
    cmpq $-17, %rax
    je write_already_exists
    cmpq $-22, %rax
    je invalid_filename
    cmpq $-36, %rax
    je filename_too_long
    cmpq $-28, %rax
    je write_root_full
    cmpq $-24, %rax
    je too_many_open_files
    jmp write_create_io_failed
write_already_exists:
    leaq file_exists_text(%rip), %rdi
    movq $file_exists_text_len, %rsi
    call tty_write
    jmp shell_prompt
write_root_full:
    leaq root_directory_full_text(%rip), %rdi
    movq $root_directory_full_text_len, %rsi
    call tty_write
    jmp shell_prompt
write_create_io_failed:
    leaq write_create_error_text(%rip), %rdi
    movq $write_create_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
write_data_failed:
    movq %rax, %r15
    movq $12, %rax
    movq %r12, %rdi
    int $0x80
    cmpq $-28, %r15
    je write_disk_full
    cmpq $-27, %r15
    je write_too_large
    jmp write_io_failed
write_disk_full:
    leaq disk_full_text(%rip), %rdi
    movq $disk_full_text_len, %rsi
    call tty_write
    jmp shell_prompt
write_too_large:
    leaq write_too_large_text(%rip), %rdi
    movq $write_too_large_text_len, %rsi
    call tty_write
    jmp shell_prompt
write_io_failed:
    leaq write_error_text(%rip), %rdi
    movq $write_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
write_close_failed:
    leaq file_close_error_text(%rip), %rdi
    movq $file_close_error_text_len, %rsi
    call tty_write
    jmp shell_prompt
invalid_filename:
    leaq invalid_filename_text(%rip), %rdi
    movq $invalid_filename_text_len, %rsi
    call tty_write
    jmp shell_prompt
filename_too_long:
    leaq filename_too_long_text(%rip), %rdi
    movq $filename_too_long_text_len, %rsi
    call tty_write
    jmp shell_prompt
file_not_found:
    leaq file_not_found_text(%rip), %rdi
    movq $file_not_found_text_len, %rsi
    call tty_write
    jmp shell_prompt
too_many_open_files:
    leaq too_many_files_text(%rip), %rdi
    movq $too_many_files_text_len, %rsi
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

df_write_u64:
    leaq stat_number_buffer+20(%rip), %rdi
    movq $10, %r10
df_format_u64_loop:
    xorq %rdx, %rdx
    divq %r10
    addb $'0', %dl
    decq %rdi
    movb %dl, (%rdi)
    testq %rax, %rax
    jne df_format_u64_loop
    leaq stat_number_buffer+20(%rip), %rsi
    subq %rdi, %rsi
    call tty_write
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
df_literal:
    .ascii "df"
list_literal:
    .ascii "list"
list_current_path:
    .asciz "."
root_path:
    .byte 0
cd_literal:
    .ascii "cd"
pwd_literal:
    .ascii "pwd"
stat_literal:
    .ascii "stat"
cat_literal:
    .ascii "cat"
append_literal:
    .ascii "append"
pwrite_literal:
    .ascii "pwrite"
write_literal:
    .ascii "write"
ping_literal:
    .ascii "ping"
udp_send_literal:
    .ascii "udp-send"
udp_recv_literal:
    .ascii "udp-recv"
tcp_echo_literal:
    .ascii "tcp-echo"
tcp_serve_literal:
    .ascii "tcp-serve"
dns_literal:
    .ascii "dns"
dhcp_literal:
    .ascii "dhcp"
route_literal:
    .ascii "route"
run_literal:
    .ascii "run"
http_get_literal:
    .ascii "http-get"
httpget_elf_path:
    .asciz "/HTTPGET.ELF"
http_serve_literal:
    .ascii "http-serve"
httpd_elf_path:
    .asciz "/HTTPD.ELF"
cp_literal:
    .ascii "cp"
mkdir_literal:
    .ascii "mkdir"
rmdir_literal:
    .ascii "rmdir"
rm_literal:
    .ascii "rm"
mv_literal:
    .ascii "mv"
rename_literal:
    .ascii "rename"
fat32_rm_literal:
    .ascii "fat32-rm"
fat32_rmdir_literal:
    .ascii "fat32-rmdir"
fat32_rm_tree_literal:
    .ascii "fat32-rm-tree"
truncate_literal:
    .ascii "truncate"
chmod_literal:
    .ascii "chmod"
touch_literal:
    .ascii "touch"
help_text:
    .ascii "Commands: help, df, pwd, cd [PATH], list [PATH], stat PATH, cat FILE.TXT, cp SRC DST, cp -r SRC DST, touch PATH, write FILE.TXT TEXT, append FILE.TXT TEXT, pwrite FILE OFFSET TEXT, truncate PATH, chmod +/-w PATH, mkdir PATH, mkdir -p PATH, rm FILE, rm -r DIR, rmdir DIR, mv SRC DST, rename SRC DST, run NAME.ELF [ARGS], http-get URL [FILE.EXT], http-serve, dhcp, route, dns HOSTNAME, ping IPv4, udp-send IPv4 SRC DST TEXT, udp-recv PORT, tcp-echo IPv4 PORT TEXT, tcp-serve PORT [PEERS 1|2]\r\n"
.set help_text_command_len, .-help_text
help_text_fat32_commands:
    .ascii "FAT32 (OS_ROOT-only): fat32-rm FILE unlinks files; fat32-rmdir DIR removes empty directories; fat32-rm-tree DIR removes trees (256 entries, 16 levels, 512 clusters). UTF-8 LFN/8.3, quoted spaces, absolute or cwd-relative paths.\r\n"
.set help_text_fat32_commands_len, .-help_text_fat32_commands
help_text_network:
    .ascii "Network starts at 192.0.2.0/24; dhcp installs address, subnet, default gateway and DNS. route shows kernel IPv4 configuration.\r\n"
.set help_text_network_len, .-help_text_network
help_text_rest_1:
    .ascii "TCP echo is one OS_ROOT-only IPv4 byte-stream transaction (up to 512 bytes, MSS 64); no general sockets, congestion control, or IPv6.\r\n"
    .ascii "TCP serve accepts and echoes one OS_ROOT-only IPv4 connection (up to 512 bytes), then closes; no general sockets, congestion control, or IPv6.\r\n"
    .ascii "http-get fetches one bounded HTTP/1.0 response; bodies up to 256 bytes may be saved to a new FAT16 root file (never overwrite).\r\n"
    .ascii "http-serve handles one read-only HTTP/1.0 request on TCP port 8088 from the FAT16 root, then exits; see README for request and response limits.\r\n"
.set help_text_rest_1_len, .-help_text_rest_1
help_text_rest_2:
    .ascii "touch creates a new empty FAT16 8.3 file in the root or an existing subdirectory; it never overwrites an existing file.\r\n"
    .ascii "write creates a new FAT16 8.3 file in the root or an existing subdirectory and never overwrites; each input line is limited to 640 bytes.\r\n"
    .ascii "append adds text to an existing writable FAT16 8.3 file, including nested paths; it never creates or replaces a file.\r\n"
    .ascii "pwrite overwrites or extends an existing writable FAT16 8.3 file at a decimal byte offset (0..EOF); it cannot create holes.\r\n"
.set help_text_rest_2_len, .-help_text_rest_2
help_text_rest_3:
    .ascii "truncate empties a closed writable FAT16 8.3 file in place, preserving its directory entry and freeing its cluster chain.\r\n"
    .ascii "chmod +w/-w toggles the FAT16 read-only flag on a closed regular file without changing its data or other metadata.\r\n"
.set help_text_rest_3_len, .-help_text_rest_3
help_text_rest_4:
    .ascii "cp copies FAT16 files up to 61440 bytes; cp -r copies up to 256 tree entries and uses four ASCII LFN/8.3 path components. Destinations must be new; a full nested destination parent may grow to the 4096-entry scan limit.\r\n"
    .ascii "mkdir PATH creates one directory; mkdir -p PATH creates or reuses ASCII LFN/8.3 directories (up to four components).\r\n"
.set help_text_rest_4_len, .-help_text_rest_4
help_text_rest_5:
    .ascii "rm -r, rmdir and mv accept ASCII LFN/8.3 directory paths up to four components; rm removes files, rm -r removes up to 256-entry trees, rmdir removes empty directories, and mv moves closed files or directories without overwriting.\r\n"
    .ascii "rename moves FAT32 UTF-8 LFN/8.3 files or directories without overwriting; quote either path to preserve spaces. Serial-console input accepts UTF-8; lines remain limited to 640 bytes.\r\n"
    .ascii "fat32-rm FILE, fat32-rmdir DIR and fat32-rm-tree DIR operate on FAT32 (UTF-8 LFN/8.3; quote paths with spaces); tree removal is limited to 256 entries, 16 levels and 512 clusters.\r\n"
    .ascii "cat streams text files up to 61440 bytes; list [PATH] paginates FAT16 directory entries (ASCII LFN/8.3 path defaults to the current directory; directories end in /); stat PATH reports a regular file's byte size or identifies a directory.\r\n"
    .ascii "df reports allocatable FAT16 data bytes and free clusters after checking all FAT copies.\r\n"
    .ascii "run PATH.ELF [ARGS] launches an ELF; ARGS is one unparsed byte string of up to 128 bytes, passed in RDI/RSI to the child entry.\r\n"
.set help_text_rest_5_len, .-help_text_rest_5
child_status_prefix:
    .ascii "child exit code: "
.set child_status_prefix_len, .-child_status_prefix
line_break:
    .ascii "\r\n"
append_success_text:
    .ascii "text appended\r\n"
.set append_success_text_len, .-append_success_text
append_usage_text:
    .ascii "usage: append FILE TEXT (existing writable FAT16 8.3 file; text is the rest of the line)\r\n"
.set append_usage_text_len, .-append_usage_text
pwrite_success_text:
    .ascii "positioned write completed\r\n"
.set pwrite_success_text_len, .-pwrite_success_text
pwrite_usage_text:
    .ascii "usage: pwrite FILE OFFSET TEXT (existing writable FAT16 8.3 file; decimal byte offset)\r\n"
.set pwrite_usage_text_len, .-pwrite_usage_text
pwrite_invalid_offset_text:
    .ascii "error: offset must be decimal and no greater than 61440\r\n"
.set pwrite_invalid_offset_text_len, .-pwrite_invalid_offset_text
pwrite_hole_text:
    .ascii "error: positioned write cannot create a file hole\r\n"
.set pwrite_hole_text_len, .-pwrite_hole_text
pwrite_too_large_text:
    .ascii "error: positioned write exceeds the FAT16 file limit; file unchanged\r\n"
.set pwrite_too_large_text_len, .-pwrite_too_large_text
http_get_usage_text:
    .ascii "usage: http-get URL [FILE.EXT] (http:// only; 8.3 root file, create-only; arguments limited to 128 bytes)\r\n"
.set http_get_usage_text_len, .-http_get_usage_text
http_get_url_too_long_text:
    .ascii "error: http-get arguments exceed the 128-byte limit\r\n"
.set http_get_url_too_long_text_len, .-http_get_url_too_long_text
http_get_launch_error_text:
    .ascii "error: HTTPGET.ELF could not be started\r\n"
.set http_get_launch_error_text_len, .-http_get_launch_error_text
http_get_wait_error_text:
    .ascii "error: HTTPGET.ELF process wait failed\r\n"
.set http_get_wait_error_text_len, .-http_get_wait_error_text
http_serve_usage_text:
    .ascii "usage: http-serve (serves up to 5 sequential read-only HTTP/1.0 requests on TCP port 8088)\r\n"
.set http_serve_usage_text_len, .-http_serve_usage_text
http_serve_launch_error_text:
    .ascii "error: HTTPD.ELF could not be started\r\n"
.set http_serve_launch_error_text_len, .-http_serve_launch_error_text
http_serve_wait_error_text:
    .ascii "error: HTTPD.ELF process wait failed\r\n"
.set http_serve_wait_error_text_len, .-http_serve_wait_error_text
append_too_large_text:
    .ascii "error: append exceeds FAT16 file limit; file unchanged\r\n"
.set append_too_large_text_len, .-append_too_large_text
truncate_success_text:
    .ascii "file truncated\r\n"
touch_success_text:
    .ascii "empty file created\r\n"
.set touch_success_text_len, .-touch_success_text
touch_exists_text:
    .ascii "error: path already exists; touch creates new files only\r\n"
.set touch_exists_text_len, .-touch_exists_text
touch_usage_text:
    .ascii "usage: touch PATH (new empty FAT16 ASCII LFN or 8.3 file)\r\n"
.set touch_usage_text_len, .-touch_usage_text
cd_usage_text:
    .ascii "usage: cd [PATH] (ASCII LFN or 8.3 path; no PATH returns to the FAT16 root)\r\n"
.set cd_usage_text_len, .-cd_usage_text
cwd_error_text:
    .ascii "error: current directory operation failed; cwd unchanged\r\n"
.set cwd_error_text_len, .-cwd_error_text
chmod_writable_success_text:
    .ascii "file made writable\r\n"
.set chmod_writable_success_text_len, .-chmod_writable_success_text
chmod_readonly_success_text:
    .ascii "file made read-only\r\n"
.set chmod_readonly_success_text_len, .-chmod_readonly_success_text
chmod_usage_text:
    .ascii "usage: chmod +w|-w PATH (closed FAT16 8.3 file)\r\n"
.set chmod_usage_text_len, .-chmod_usage_text
.set truncate_success_text_len, .-truncate_success_text
truncate_usage_text:
    .ascii "usage: truncate PATH (closed writable FAT16 8.3 file)\r\n"
.set truncate_usage_text_len, .-truncate_usage_text
truncate_is_directory_text:
    .ascii "error: truncate requires a regular file\r\n"
.set truncate_is_directory_text_len, .-truncate_is_directory_text
cp_success_text:
    .ascii "file copied\r\n"
.set cp_success_text_len, .-cp_success_text
cp_tree_success_text:
    .ascii "directory tree copied\r\n"
.set cp_tree_success_text_len, .-cp_tree_success_text
cp_usage_text:
    .ascii "usage: cp SRC DST | cp -r SRC DST (8.3 file or ASCII LFN/8.3 tree paths; new destination only)\r\n"
.set cp_usage_text_len, .-cp_usage_text
cp_tree_error_text:
    .ascii "error: recursive copy failed; partial destination may remain after a media-write failure\r\n"
.set cp_tree_error_text_len, .-cp_tree_error_text
cp_exists_text:
    .ascii "error: destination already exists; it was not changed\r\n"
.set cp_exists_text_len, .-cp_exists_text
cp_disk_full_text:
    .ascii "error: copy failed because the disk is full; partial destination removed\r\n"
.set cp_disk_full_text_len, .-cp_disk_full_text
cp_tree_disk_full_text:
    .ascii "error: recursive copy failed because the disk is full; no destination was created\r\n"
.set cp_tree_disk_full_text_len, .-cp_tree_disk_full_text
cp_too_large_text:
    .ascii "error: file exceeds the FAT16 copy limit; partial destination removed\r\n"
.set cp_too_large_text_len, .-cp_too_large_text
cp_io_error_text:
    .ascii "error: FAT16 copy failed; partial destination removed\r\n"
.set cp_io_error_text_len, .-cp_io_error_text
cp_cleanup_error_text:
    .ascii "error: FAT16 copy failed and its partial destination could not be removed\r\n"
.set cp_cleanup_error_text_len, .-cp_cleanup_error_text
write_success_text:
    .ascii "file created and text written\r\n"
.set write_success_text_len, .-write_success_text
mkdir_success_text:
    .ascii "directory created\r\n"
.set mkdir_success_text_len, .-mkdir_success_text
mkdir_p_success_text:
    .ascii "directories ready\r\n"
.set mkdir_p_success_text_len, .-mkdir_p_success_text
rm_success_text:
    .ascii "file removed\r\n"
.set rm_success_text_len, .-rm_success_text
rmdir_success_text:
    .ascii "directory removed\r\n"
.set rmdir_success_text_len, .-rmdir_success_text
mv_success_text:
    .ascii "path moved\r\n"
.set mv_success_text_len, .-mv_success_text
mkdir_usage_text:
    .ascii "usage: mkdir PATH (FAT16 ASCII LFN or 8.3 path)\r\n"
.set mkdir_usage_text_len, .-mkdir_usage_text
mkdir_p_usage_text:
    .ascii "usage: mkdir -p PATH (FAT16 ASCII LFN or 8.3 path, up to four components)\r\n"
.set mkdir_p_usage_text_len, .-mkdir_p_usage_text
rm_usage_text:
    .ascii "usage: rm FILE (regular file only)\r\n"
.set rm_usage_text_len, .-rm_usage_text
rm_recursive_success_text:
    .ascii "directory tree removed\r\n"
.set rm_recursive_success_text_len, .-rm_recursive_success_text
rm_recursive_usage_text:
    .ascii "usage: rm -r DIR (FAT16 ASCII LFN or 8.3 tree; max 4 path levels, 256 entries)\r\n"
.set rm_recursive_usage_text_len, .-rm_recursive_usage_text
rmdir_usage_text:
    .ascii "usage: rmdir DIR (empty directory only)\r\n"
.set rmdir_usage_text_len, .-rmdir_usage_text
mv_usage_text:
    .ascii "usage: mv SRC DST (file or directory; no overwrite)\r\n"
.set mv_usage_text_len, .-mv_usage_text
rename_usage_text:
    .ascii "usage: rename SRC DST (FAT32 UTF-8 LFN/8.3 paths; quote names with spaces; no overwrite)\r\n"
.set rename_usage_text_len, .-rename_usage_text
rename_error_text:
    .ascii "error: FAT32 rename failed; check the volume and retry\r\n"
.set rename_error_text_len, .-rename_error_text
rename_invalid_path_text:
    .ascii "error: invalid FAT32 path; root and dot entries cannot be moved\r\n"
.set rename_invalid_path_text_len, .-rename_invalid_path_text
rename_path_too_long_text:
    .ascii "error: FAT32 path exceeds the rename limit\r\n"
.set rename_path_too_long_text_len, .-rename_path_too_long_text
rename_denied_text:
    .ascii "error: FAT32 rename requires OS_ROOT\r\n"
.set rename_denied_text_len, .-rename_denied_text
fat32_rm_usage_text:
    .ascii "usage: fat32-rm FILE (FAT32 regular file; quote paths with spaces)\r\n"
.set fat32_rm_usage_text_len, .-fat32_rm_usage_text
fat32_rmdir_usage_text:
    .ascii "usage: fat32-rmdir DIR (empty FAT32 directory only; quote paths with spaces)\r\n"
.set fat32_rmdir_usage_text_len, .-fat32_rmdir_usage_text
fat32_rm_tree_usage_text:
    .ascii "usage: fat32-rm-tree DIR (FAT32 tree; at most 256 entries, 16 levels, 512 clusters)\r\n"
.set fat32_rm_tree_usage_text_len, .-fat32_rm_tree_usage_text
fat32_unlink_success_text:
    .ascii "FAT32 file removed\r\n"
.set fat32_unlink_success_text_len, .-fat32_unlink_success_text
fat32_rmdir_success_text:
    .ascii "FAT32 empty directory removed\r\n"
.set fat32_rmdir_success_text_len, .-fat32_rmdir_success_text
fat32_remove_tree_success_text:
    .ascii "FAT32 directory tree removed\r\n"
.set fat32_remove_tree_success_text_len, .-fat32_remove_tree_success_text
fat32_remove_error_text:
    .ascii "error: FAT32 removal failed; check the volume and retry\r\n"
.set fat32_remove_error_text_len, .-fat32_remove_error_text
fat32_remove_is_directory_text:
    .ascii "error: fat32-rm removes files only; use fat32-rmdir or fat32-rm-tree for directories\r\n"
.set fat32_remove_is_directory_text_len, .-fat32_remove_is_directory_text
fat32_remove_invalid_path_text:
    .ascii "error: invalid FAT32 path; root, . and .. cannot be removed\r\n"
.set fat32_remove_invalid_path_text_len, .-fat32_remove_invalid_path_text
fat32_remove_path_too_long_text:
    .ascii "error: FAT32 path exceeds the removal limit\r\n"
.set fat32_remove_path_too_long_text_len, .-fat32_remove_path_too_long_text
fat32_remove_denied_text:
    .ascii "error: FAT32 removal requires OS_ROOT\r\n"
.set fat32_remove_denied_text_len, .-fat32_remove_denied_text
fat32_remove_no_space_text:
    .ascii "error: FAT32 removal failed because the volume reports no space\r\n"
.set fat32_remove_no_space_text_len, .-fat32_remove_no_space_text
fat32_remove_too_large_text:
    .ascii "error: FAT32 tree exceeds the safe removal bounds; nothing was removed\r\n"
.set fat32_remove_too_large_text_len, .-fat32_remove_too_large_text
fileop_exists_text:
    .ascii "error: path already exists (moves do not overwrite)\r\n"
.set fileop_exists_text_len, .-fileop_exists_text
fileop_read_only_text:
    .ascii "error: FAT16 path is read-only\r\n"
.set fileop_read_only_text_len, .-fileop_read_only_text
fileop_is_directory_text:
    .ascii "error: path is a directory; rm removes files only\r\n"
.set fileop_is_directory_text_len, .-fileop_is_directory_text
fileop_not_directory_text:
    .ascii "error: path is not a directory\r\n"
.set fileop_not_directory_text_len, .-fileop_not_directory_text
fileop_not_empty_text:
    .ascii "error: directory is not empty\r\n"
.set fileop_not_empty_text_len, .-fileop_not_empty_text
fileop_directory_cycle_text:
    .ascii "error: cannot move a directory into itself or a descendant\r\n"
.set fileop_directory_cycle_text_len, .-fileop_directory_cycle_text
fileop_busy_text:
    .ascii "error: file is open or operation is unsupported\r\n"
.set fileop_busy_text_len, .-fileop_busy_text
fileop_tree_too_large_text:
    .ascii "error: recursive deletion exceeds the four-level or 256-entry limit\r\n"
.set fileop_tree_too_large_text_len, .-fileop_tree_too_large_text
fileop_no_space_text:
    .ascii "error: FAT16 volume has no space for this operation\r\n"
.set fileop_no_space_text_len, .-fileop_no_space_text
fileop_io_error_text:
    .ascii "error: FAT16 path operation failed\r\n"
.set fileop_io_error_text_len, .-fileop_io_error_text
line_too_long_text:
    .ascii "error: input line too long (limit 640); discarded\r\n"
.set line_too_long_text_len, .-line_too_long_text
input_error_text:
    .ascii "error: terminal input failed\r\n"
.set input_error_text_len, .-input_error_text
list_error_text:
    .ascii "error: FAT16 directory listing failed\r\n"
.set list_error_text_len, .-list_error_text
stat_usage_text:
    .ascii "usage: stat PATH (FAT16 ASCII LFN or 8.3 file or directory path)\r\n"
.set stat_usage_text_len, .-stat_usage_text
stat_directory_text:
    .ascii "directory\r\n"
.set stat_directory_text_len, .-stat_directory_text
stat_size_prefix:
    .ascii "file size: "
.set stat_size_prefix_len, .-stat_size_prefix
df_prefix:
    .ascii "FAT16 data: "
.set df_prefix_len, .-df_prefix
df_middle:
    .ascii " bytes free / "
.set df_middle_len, .-df_middle
df_cluster_prefix:
    .ascii " bytes total; "
.set df_cluster_prefix_len, .-df_cluster_prefix
df_suffix:
    .ascii " clusters free\r\n"
.set df_suffix_len, .-df_suffix
df_error_text:
    .ascii "error: FAT16 space query failed (I/O or FAT mirror mismatch)\r\n"
.set df_error_text_len, .-df_error_text
list_usage_text:
    .ascii "usage: list [PATH] (FAT16 ASCII LFN or 8.3 directory path)\r\n"
.set list_usage_text_len, .-list_usage_text
list_not_directory_text:
    .ascii "error: path is not a directory\r\n"
.set list_not_directory_text_len, .-list_not_directory_text
list_too_many_entries_text:
    .ascii "error: directory exceeds the 4096-entry scan limit\r\n"
.set list_too_many_entries_text_len, .-list_too_many_entries_text
cat_missing_path_text:
    .ascii "error: cat requires a FAT16 filename\r\n"
.set cat_missing_path_text_len, .-cat_missing_path_text
cat_usage_text:
    .ascii "usage: cat FILE.TXT (one root filename)\r\n"
.set cat_usage_text_len, .-cat_usage_text
cat_io_error_text:
    .ascii "error: FAT16 file could not be read\r\n"
.set cat_io_error_text_len, .-cat_io_error_text
file_not_found_text:
    .ascii "error: file not found\r\n"
.set file_not_found_text_len, .-file_not_found_text
invalid_filename_text:
    .ascii "error: invalid FAT16 8.3 filename\r\n"
.set invalid_filename_text_len, .-invalid_filename_text
filename_too_long_text:
    .ascii "error: filename exceeds FAT16 8.3 limit\r\n"
.set filename_too_long_text_len, .-filename_too_long_text
too_many_files_text:
    .ascii "error: too many open files\r\n"
.set too_many_files_text_len, .-too_many_files_text
terminal_output_error_text:
    .ascii "error: terminal output failed while displaying file\r\n"
.set terminal_output_error_text_len, .-terminal_output_error_text
file_close_error_text:
    .ascii "error: could not close FAT16 file\r\n"
.set file_close_error_text_len, .-file_close_error_text
write_usage_text:
    .ascii "usage: write FILE.TXT TEXT\r\n"
.set write_usage_text_len, .-write_usage_text
write_missing_name_text:
    .ascii "error: write requires a filename\r\n"
.set write_missing_name_text_len, .-write_missing_name_text
write_missing_text_text:
    .ascii "error: write requires non-empty text after the filename\r\n"
.set write_missing_text_len, .-write_missing_text_text
file_exists_text:
    .ascii "error: file already exists; it was not changed\r\n"
.set file_exists_text_len, .-file_exists_text
root_directory_full_text:
    .ascii "error: FAT16 root directory is full; file was not created\r\n"
.set root_directory_full_text_len, .-root_directory_full_text
write_create_error_text:
    .ascii "error: could not create FAT16 file\r\n"
.set write_create_error_text_len, .-write_create_error_text
disk_full_text:
    .ascii "error: disk full; new file remains empty\r\n"
.set disk_full_text_len, .-disk_full_text
write_too_large_text:
    .ascii "error: text exceeds FAT16 file limit\r\n"
.set write_too_large_text_len, .-write_too_large_text
write_error_text:
    .ascii "error: FAT16 write failed; new file may be empty\r\n"
.set write_error_text_len, .-write_error_text
launch_error_text:
    .ascii "error: launch rejected (8.3 FAT16 ELF path required)\r\n"
.set launch_error_text_len, .-launch_error_text
missing_program_text:
    .ascii "error: run requires a FAT16 ELF filename\r\n"
.set missing_program_text_len, .-missing_program_text
run_usage_text:
    .ascii "usage: run NAME.ELF [ARGS] (ARGS is a flat string up to 128 bytes)\r\n"
.set run_usage_text_len, .-run_usage_text
run_arguments_too_long_text:
    .ascii "error: run arguments exceed the 128-byte limit\r\n"
.set run_arguments_too_long_text_len, .-run_arguments_too_long_text
unknown_command_text:
    .ascii "unknown command; type help\r\n"
.set unknown_command_text_len, .-unknown_command_text
ping_reply_prefix:
    .ascii "reply from "
.set ping_reply_prefix_len, .-ping_reply_prefix
ping_reply_suffix:
    .ascii ": ICMP echo reply received\r\n"
.set ping_reply_suffix_len, .-ping_reply_suffix
ping_timeout_prefix:
    .ascii "request timed out from "
.set ping_timeout_prefix_len, .-ping_timeout_prefix
ping_usage_text:
    .ascii "usage: ping IPv4 (for example, ping 192.0.2.2)\r\n"
.set ping_usage_text_len, .-ping_usage_text
ping_no_device_text:
    .ascii "error: no network device is available\r\n"
.set ping_no_device_text_len, .-ping_no_device_text
ping_same_link_text:
    .ascii "error: no IPv4 route to destination (run dhcp for a default gateway)\r\n"
.set ping_same_link_text_len, .-ping_same_link_text
ping_invalid_address_text:
    .ascii "error: invalid IPv4 address\r\n"
.set ping_invalid_address_text_len, .-ping_invalid_address_text
ping_denied_text:
    .ascii "error: network access is restricted to the OS_ROOT shell\r\n"
.set ping_denied_text_len, .-ping_denied_text
ping_io_error_text:
    .ascii "error: network device I/O failed\r\n"
.set ping_io_error_text_len, .-ping_io_error_text
udp_send_success_text:
    .ascii "UDP datagram sent (no delivery acknowledgement)\r\n"
.set udp_send_success_text_len, .-udp_send_success_text
udp_receive_prefix:
    .ascii "UDP datagram received: "
.set udp_receive_prefix_len, .-udp_receive_prefix
udp_send_usage_text:
    .ascii "usage: udp-send IPv4 SOURCE_PORT DESTINATION_PORT TEXT\r\n"
.set udp_send_usage_text_len, .-udp_send_usage_text
udp_recv_usage_text:
    .ascii "usage: udp-recv PORT (waits for one bounded datagram)\r\n"
.set udp_recv_usage_text_len, .-udp_recv_usage_text
udp_no_device_text:
    .ascii "error: no network device is available\r\n"
.set udp_no_device_text_len, .-udp_no_device_text
udp_timeout_text:
    .ascii "error: UDP peer or receive timed out\r\n"
.set udp_timeout_text_len, .-udp_timeout_text
udp_unreachable_text:
    .ascii "error: no IPv4 route to destination (run dhcp for a default gateway)\r\n"
.set udp_unreachable_text_len, .-udp_unreachable_text
udp_too_large_text:
    .ascii "error: UDP payload exceeds the bounded IPv4/MTU limit\r\n"
.set udp_too_large_text_len, .-udp_too_large_text
udp_truncated_text:
    .ascii "error: received UDP datagram exceeds the shell buffer; full datagram discarded\r\n"
.set udp_truncated_text_len, .-udp_truncated_text
udp_invalid_arguments_text:
    .ascii "error: invalid UDP address, port, or arguments\r\n"
.set udp_invalid_arguments_text_len, .-udp_invalid_arguments_text
udp_io_error_text:
    .ascii "error: UDP network device I/O failed\r\n"
.set udp_io_error_text_len, .-udp_io_error_text
tcp_echo_success_text:
    .ascii "TCP echo verified and connection closed\r\n"
.set tcp_echo_success_text_len, .-tcp_echo_success_text
tcp_echo_usage_text:
    .ascii "usage: tcp-echo IPv4 PORT TEXT (one echo exchange, up to 512 ASCII bytes; MSS 64)\r\n"
.set tcp_echo_usage_text_len, .-tcp_echo_usage_text
tcp_echo_timeout_text:
    .ascii "error: TCP peer timed out or did not complete the bounded exchange\r\n"
.set tcp_echo_timeout_text_len, .-tcp_echo_timeout_text
tcp_echo_refused_text:
    .ascii "error: TCP connection was refused by the peer\r\n"
.set tcp_echo_refused_text_len, .-tcp_echo_refused_text
tcp_echo_reset_text:
    .ascii "error: TCP peer reset the connection\r\n"
.set tcp_echo_reset_text_len, .-tcp_echo_reset_text
tcp_echo_too_large_text:
    .ascii "error: TCP echo text exceeds the 512-byte bound\r\n"
.set tcp_echo_too_large_text_len, .-tcp_echo_too_large_text
tcp_echo_invalid_arguments_text:
    .ascii "error: invalid TCP IPv4 address, port, or text\r\n"
.set tcp_echo_invalid_arguments_text_len, .-tcp_echo_invalid_arguments_text
tcp_echo_io_error_text:
    .ascii "error: TCP network device I/O failed\r\n"
.set tcp_echo_io_error_text_len, .-tcp_echo_io_error_text
tcp_serve_success_text:
    .ascii "TCP server completed requested peers and closed\r\n"
.set tcp_serve_success_text_len, .-tcp_serve_success_text
tcp_serve_usage_text:
    .ascii "usage: tcp-serve PORT [PEERS 1|2] (fixed two-slot maximum; each stream up to 512 bytes, MSS 64)\r\n"
.set tcp_serve_usage_text_len, .-tcp_serve_usage_text
tcp_serve_no_device_text:
    .ascii "error: TCP network device is unavailable\r\n"
.set tcp_serve_no_device_text_len, .-tcp_serve_no_device_text
tcp_serve_timeout_text:
    .ascii "error: TCP listener or peer timed out\r\n"
.set tcp_serve_timeout_text_len, .-tcp_serve_timeout_text
tcp_serve_reset_text:
    .ascii "error: TCP peer reset the connection\r\n"
.set tcp_serve_reset_text_len, .-tcp_serve_reset_text
tcp_serve_too_large_text:
    .ascii "error: TCP server message exceeds the 512-byte limit\r\n"
.set tcp_serve_too_large_text_len, .-tcp_serve_too_large_text
tcp_serve_invalid_arguments_text:
    .ascii "error: invalid TCP listening port\r\n"
.set tcp_serve_invalid_arguments_text_len, .-tcp_serve_invalid_arguments_text
tcp_serve_io_error_text:
    .ascii "error: TCP network device I/O failed\r\n"
.set tcp_serve_io_error_text_len, .-tcp_serve_io_error_text
dhcp_success_text:
    .ascii "DHCP lease installed\r\n"
.set dhcp_success_text_len, .-dhcp_success_text
dhcp_timeout_text:
    .ascii "error: DHCP server did not complete a lease within bounded retries\r\n"
.set dhcp_timeout_text_len, .-dhcp_timeout_text
dhcp_rejected_text:
    .ascii "error: DHCP server rejected the requested lease\r\n"
.set dhcp_rejected_text_len, .-dhcp_rejected_text
dhcp_error_text:
    .ascii "error: DHCP reply or lease configuration was invalid\r\n"
.set dhcp_error_text_len, .-dhcp_error_text
dns_usage_text:
    .ascii "usage: dns HOSTNAME (A record using the DHCP-provided DNS server)\r\n"
.set dns_usage_text_len, .-dns_usage_text
dns_no_server_text:
    .ascii "error: no DNS server is configured; run dhcp first\r\n"
.set dns_no_server_text_len, .-dns_no_server_text
dns_not_found_text:
    .ascii "error: DNS name does not exist (NXDOMAIN)\r\n"
.set dns_not_found_text_len, .-dns_not_found_text
dns_timeout_text:
    .ascii "error: DNS query timed out after bounded retries\r\n"
.set dns_timeout_text_len, .-dns_timeout_text
dns_too_large_text:
    .ascii "error: DNS response exceeds the 512-byte limit\r\n"
.set dns_too_large_text_len, .-dns_too_large_text
dns_protocol_text:
    .ascii "error: DNS response was malformed or used an unsupported response code\r\n"
.set dns_protocol_text_len, .-dns_protocol_text
dns_unreachable_text:
    .ascii "error: no IPv4 route to DNS server (run dhcp for a default gateway)\r\n"
.set dns_unreachable_text_len, .-dns_unreachable_text
dns_invalid_name_text:
    .ascii "error: invalid DNS hostname (ASCII letters, digits and hyphens only)\r\n"
.set dns_invalid_name_text_len, .-dns_invalid_name_text

.section .bss.root_shell,"aw",@nobits
.align 16
input_buffer:
    .skip 641
root_names:
    .skip 32 * 276
list_name_buffer:
    .skip 260
stat_number_buffer:
    .skip 20
cat_buffer:
    .skip 512
cp_buffer:
    .skip 512
udp_receive_buffer:
    .skip 512
status_buffer:
    .skip 16
stat_entry:
    .skip 16
cwd_buffer:
    .skip 1025
