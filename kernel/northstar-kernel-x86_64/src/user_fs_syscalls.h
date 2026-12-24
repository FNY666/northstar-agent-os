#ifndef NORTHSTAR_USER_FS_SYSCALLS_H
#define NORTHSTAR_USER_FS_SYSCALLS_H

#include "user_tcp_syscalls.h"

/* FAT16 writes are available only to tasks authorized by the kernel OS_ROOT ABI. */
struct ns_fat_directory_entry {
    uint8_t name[11];
    uint8_t attributes;
    uint32_t size;
};

/* Layout matches the existing Rust UnicodeLongDirectoryEntry record (788 bytes). */
struct ns_fat_unicode_directory_entry {
    uint8_t name[766];
    uint8_t short_name[11];
    uint8_t attributes;
    uint32_t size;
    uint8_t has_long_name;
};

static inline long ns_fs_create(const char *path) {
    return ns_tcp_syscall1(19, (long)path);
}

static inline long ns_fs_write(long handle, const void *data, size_t length) {
    return ns_tcp_syscall3(18, handle, (long)data, (long)length);
}

static inline long ns_fs_close(long handle) {
    return ns_tcp_syscall1(12, handle);
}

static inline long ns_fs_unlink(const char *path) {
    return ns_tcp_syscall1(46, (long)path);
}

/* FAT32 is read-only; these calls use distinct, additive syscall numbers. */
static inline long ns_fat32_stat(const char *path, struct ns_fat_directory_entry *metadata) {
    return ns_tcp_syscall2(59, (long)path, (long)metadata);
}

static inline long ns_fat32_pread(const char *path, uint64_t offset, void *buffer,
                                  size_t capacity) {
    register long result __asm__("rax") = 60;
    register const char *path_reg __asm__("rdi") = path;
    register uint64_t offset_reg __asm__("rsi") = offset;
    register void *buffer_reg __asm__("rdx") = buffer;
    register size_t capacity_reg __asm__("rcx") = capacity;
    __asm__ volatile("int $0x80"
                     : "+a"(result), "+c"(capacity_reg)
                     : "D"(path_reg), "S"(offset_reg), "d"(buffer_reg)
                     : "r11", "memory");
    return result;
}

static inline long ns_fat32_readdir_unicode(
    const char *path, struct ns_fat_unicode_directory_entry *entries, size_t capacity,
    size_t *cursor) {
    register long result __asm__("rax") = 61;
    register size_t cursor_reg __asm__("rcx") = *cursor;
    __asm__ volatile("int $0x80"
                     : "+a"(result), "+c"(cursor_reg)
                     : "D"(path), "S"(entries), "d"(capacity)
                     : "r11", "memory");
    if (result >= 0) {
        *cursor = cursor_reg;
    }
    return result;
}

#endif
