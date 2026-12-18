#ifndef NORTHSTAR_USER_FS_SYSCALLS_H
#define NORTHSTAR_USER_FS_SYSCALLS_H

#include "user_tcp_syscalls.h"

/* FAT16 writes are available only to tasks authorized by the kernel OS_ROOT ABI. */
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

#endif
