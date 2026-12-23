#ifndef NORTHSTAR_USER_TCP_SYSCALLS_H
#define NORTHSTAR_USER_TCP_SYSCALLS_H

#include <stddef.h>
#include <stdint.h>

#define NS_TCP_ERROR_TIMEOUT (-110L)

static inline long ns_tcp_syscall0(long number) {
    long result;
    __asm__ volatile("int $0x80"
                     : "=a"(result)
                     : "0"(number)
                     : "rcx", "r11", "memory");
    return result;
}

static inline long ns_tcp_syscall3(long number, long first, long second, long third) {
    long result;
    __asm__ volatile("int $0x80"
                     : "=a"(result)
                     : "0"(number), "D"(first), "S"(second), "d"(third)
                     : "rcx", "r11", "memory");
    return result;
}

static inline long ns_tcp_syscall2(long number, long first, long second) {
    long result;
    __asm__ volatile("int $0x80"
                     : "=a"(result)
                     : "0"(number), "D"(first), "S"(second)
                     : "rcx", "r11", "memory");
    return result;
}

static inline long ns_tcp_syscall1(long number, long first) {
    long result;
    __asm__ volatile("int $0x80"
                     : "=a"(result)
                     : "0"(number), "D"(first)
                     : "rcx", "r11", "memory");
    return result;
}

static inline long ns_tcp_connect(uint32_t remote_ipv4, uint16_t remote_port) {
    return ns_tcp_syscall2(30, (long)remote_ipv4, (long)remote_port);
}

static inline long ns_tcp_send(long handle, const void *data, size_t length) {
    return ns_tcp_syscall3(31, handle, (long)data, (long)length);
}

static inline long ns_tcp_receive(long handle, void *data, size_t capacity) {
    return ns_tcp_syscall3(32, handle, (long)data, (long)capacity);
}

static inline long ns_tcp_receive_waitall(long handle, void *data, size_t capacity) {
    return ns_tcp_syscall3(78, handle, (long)data, (long)capacity);
}

static inline long ns_tcp_shutdown_write(long handle) {
    return ns_tcp_syscall1(77, handle);
}

static inline long ns_tcp_close(long handle) {
    return ns_tcp_syscall1(33, handle);
}

static inline long ns_tcp_bind(uint32_t local_ipv4, uint16_t local_port) {
    return ns_tcp_syscall2(34, (long)local_ipv4, (long)local_port);
}

static inline long ns_tcp_listen(long listener, size_t backlog) {
    return ns_tcp_syscall2(35, listener, (long)backlog);
}

static inline long ns_tcp_accept(long listener) {
    return ns_tcp_syscall1(36, listener);
}

static inline long ns_tcp_close_listener(long listener) {
    return ns_tcp_syscall1(37, listener);
}

static inline long ns_tty_write(const void *data, size_t length) {
    return ns_tcp_syscall2(16, (long)data, (long)length);
}

/* Read-only FAT16 ABI: task-bound opaque handles; no user pointer is retained. */
static inline long ns_fat16_open(const char *path) {
    return ns_tcp_syscall1(10, (long)path);
}

static inline long ns_fat16_read(long handle, void *data, size_t length) {
    return ns_tcp_syscall3(11, handle, (long)data, (long)length);
}

static inline long ns_fat16_close(long handle) {
    return ns_tcp_syscall1(12, handle);
}

static inline __attribute__((noreturn)) void ns_process_exit(int status) {
    (void)ns_tcp_syscall1(3, status);
    for (;;) {
        __asm__ volatile("pause");
    }
}

#endif
