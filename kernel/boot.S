.section .multiboot
.align 8
multiboot_header_start:
.long 0xe85250d6
.long 0
.long multiboot_header_end - multiboot_header_start
.long -(0xe85250d6 + 0 + (multiboot_header_end - multiboot_header_start))

# Multiboot2 end tag: type=0, flags=0, size=8.
.short 0
.short 0
.long 8
multiboot_header_end:

.section .bss
.align 16
stack_bottom:
.skip 16384
stack_top:

.section .text
.global _start
.type _start, @function
.extern kernel_main
_start:
    cli
    mov $stack_top, %rsp
    xor %rbp, %rbp
    # Multiboot2 passes magic in eax and boot-info address in ebx.
    # The SysV x86_64 ABI passes the two uint32_t values in edi and esi.
    mov %eax, %edi
    mov %ebx, %esi
    call kernel_main
1:
    cli
    hlt
    jmp 1b
.size _start, .-_start

.section .note.GNU-stack,"",@progbits
