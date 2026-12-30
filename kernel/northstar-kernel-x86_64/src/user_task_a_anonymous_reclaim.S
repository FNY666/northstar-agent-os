.section .text.entry,"ax",@progbits
.global user_entry
.type user_entry,@function
user_entry:
    movq $1, %rax
    movq $1, %rdi
    int $0x80

    /* Grow to the full 16-page heap and keep page zero dirty. */
    movq $9, %rax
    movabsq $0x401fd000, %rdi
    int $0x80
    movabsq $0x401fd000, %rbx
    cmpq %rbx, %rax
    jne user_anon_reclaim_fail
    movabsq $0x401ed000, %r12
    movq (%r12), %rax
    testq %rax, %rax
    jne user_anon_reclaim_fail
    movabsq $0xa11ce55a9badc0de, %rax
    movq %rax, (%r12)

    /* Demand in every remaining page; small-pool pressure must evict clean pages. */
    movabsq $0x401ee000, %r13
    movq $1, %r14
.Lheap_fill:
    cmpq $16, %r14
    jae .Lheap_refault
    movq (%r13), %r15
    testq %r15, %r15
    jne user_anon_reclaim_fail
    addq $4096, %r13
    incq %r14
    jmp .Lheap_fill
.Lheap_refault:
    /* Page one must refault as zero even after repeated pressure. */
    movabsq $0x401ee000, %r13
    movq (%r13), %rax
    testq %rax, %rax
    jne user_anon_reclaim_fail
    movabsq $0xa11ce55a9badc0de, %rax
    cmpq %rax, (%r12)
    jne user_anon_reclaim_fail
    movq $1, %rax
    movq $50, %rdi
    int $0x80
    testq %rax, %rax
    jne user_anon_reclaim_fail

    /* Reserve and fault all 16 anonymous-mmap pages under the same frame limit. */
    movq $20, %rax
    movabsq $0x40200000, %rdi
    movq $65536, %rsi
    int $0x80
    movabsq $0x40200000, %rbx
    cmpq %rbx, %rax
    jne user_anon_reclaim_fail
    movabsq $0x40200000, %r12
    movq (%r12), %rax
    testq %rax, %rax
    jne user_anon_reclaim_fail
    movabsq $0xb16b00b5cafef00d, %rax
    movq %rax, (%r12)
    movabsq $0x40201000, %r13
    movq $1, %r14
.Lmmap_fill:
    cmpq $16, %r14
    jae .Lmmap_refault
    movq (%r13), %r15
    testq %r15, %r15
    jne user_anon_reclaim_fail
    addq $4096, %r13
    incq %r14
    jmp .Lmmap_fill
.Lmmap_refault:
    /* A previously evicted clean mmap page must come back zero-filled. */
    movabsq $0x40201000, %r13
    movq (%r13), %rax
    testq %rax, %rax
    jne user_anon_reclaim_fail
    movabsq $0xb16b00b5cafef00d, %rax
    cmpq %rax, (%r12)
    jne user_anon_reclaim_fail
    movq $21, %rax
    movabsq $0x40200000, %rdi
    movq $65536, %rsi
    int $0x80
    testq %rax, %rax
    jne user_anon_reclaim_fail
    movq $1, %rax
    movq $51, %rdi
    int $0x80
    testq %rax, %rax
    jne user_anon_reclaim_fail

    /* Tell task B to map the same heap VA in its own CR3. */
    movq $5, %rax
    movq $3, %rdi
    movabsq $0x5245434c41494d, %rsi
    int $0x80
    testq %rax, %rax
    jne user_anon_reclaim_fail
    movq $2, %rax
    int $0x80

    /* B must not have changed this task's dirty page at the same virtual address. */
    movabsq $0x401ed000, %r12
    movabsq $0xa11ce55a9badc0de, %rax
    cmpq %rax, (%r12)
    jne user_anon_reclaim_fail
    movq $1, %rax
    movq $52, %rdi
    int $0x80
    testq %rax, %rax
    jne user_anon_reclaim_fail
    movq $3, %rax
    xorq %rdi, %rdi
    int $0x80
.La_halt:
    jmp .La_halt
user_anon_reclaim_fail:
    movq $3, %rax
    movq $77, %rdi
    int $0x80
    jmp user_anon_reclaim_fail
.size user_entry, .-user_entry

.section .data.probe,"aw",@progbits
.align 8
.global user_anon_reclaim_data_probe
user_anon_reclaim_data_probe:
    .quad 0
