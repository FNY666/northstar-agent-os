#ifndef NORTHSTAR_USER_UDP_SYSCALLS_H
#define NORTHSTAR_USER_UDP_SYSCALLS_H

#include <stddef.h>
#include <stdint.h>

static inline long ns_syscall0(long number) {
    long result;
    __asm__ volatile("int $0x80"
                     : "=a"(result)
                     : "0"(number)
                     : "rcx", "r11", "memory");
    return result;
}

static inline long ns_syscall1(long number, long first) {
    long result;
    __asm__ volatile("int $0x80"
                     : "=a"(result)
                     : "0"(number), "D"(first)
                     : "rcx", "r11", "memory");
    return result;
}

static inline long ns_syscall2(long number, long first, long second) {
    long result;
    __asm__ volatile("int $0x80"
                     : "=a"(result)
                     : "0"(number), "D"(first), "S"(second)
                     : "rcx", "r11", "memory");
    return result;
}

static inline long ns_syscall3(long number, long first, long second, long third) {
    long result;
    __asm__ volatile("int $0x80"
                     : "=a"(result)
                     : "0"(number), "D"(first), "S"(second), "d"(third)
                     : "rcx", "r11", "memory");
    return result;
}

static inline long ns_syscall5(long number, long first, long second, long third,
                               long fourth, long fifth) {
    long result;
    register long fourth_register __asm__("r10") = fourth;
    register long fifth_register __asm__("r8") = fifth;
    __asm__ volatile("int $0x80"
                     : "=a"(result)
                     : "0"(number), "D"(first), "S"(second), "d"(third),
                       "r"(fourth_register), "r"(fifth_register)
                     : "rcx", "r11", "memory");
    return result;
}

static inline long ns_udp_open(void) {
    return ns_syscall0(38);
}

static inline long ns_udp_bind(uint64_t handle, uint32_t local_ipv4, uint16_t port) {
    return ns_syscall3(39, (long)handle, (long)local_ipv4, (long)port);
}

static inline long ns_udp_sendto(uint64_t handle, uint32_t remote_ipv4,
                                 uint16_t remote_port, const void *data,
                                 size_t length) {
    return ns_syscall5(40, (long)handle, (long)remote_ipv4, (long)remote_port,
                       (long)data, (long)length);
}

static inline long ns_udp_recvfrom(uint64_t handle, void *data, size_t capacity,
                                   uint32_t *source_ipv4, uint16_t *source_port) {
    return ns_syscall5(41, (long)handle, (long)data, (long)capacity,
                       (long)source_ipv4, (long)source_port);
}

static inline long ns_udp_close(uint64_t handle) {
    return ns_syscall1(42, (long)handle);
}

static inline long ns_sleep_ticks(uint64_t ticks) {
    return ns_syscall1(7, (long)ticks);
}

enum {
    NS_NETWORK_CONFIG_VERSION = 2,
    NS_NETWORK_CONFIG_CONFIGURED = 1u << 0,
    NS_NETWORK_CONFIG_HAS_GATEWAY = 1u << 1,
    NS_NETWORK_CONFIG_HAS_DNS = 1u << 2,
    NS_NETWORK_CONFIG_SOURCE_DHCP = 1u << 3,
    NS_DHCP_STATE_UNCONFIGURED = 0,
    NS_DHCP_STATE_BOUND = 1,
    NS_DHCP_STATE_RENEWING = 2,
    NS_DHCP_STATE_REBINDING = 3,
    NS_DHCP_STATE_EXPIRED = 4,
};

typedef struct ns_network_config_snapshot {
    uint32_t version;
    uint32_t size_bytes;
    uint32_t flags;
    uint8_t ipv4_address[4];
    uint8_t subnet_mask[4];
    uint8_t prefix_length;
    uint8_t reserved[3];
    uint8_t default_gateway[4];
    uint8_t dns_server[4];
    uint8_t dhcp_server[4];
    uint32_t lease_seconds;
    uint32_t lease_seconds_remaining;
    uint32_t dhcp_state;
} ns_network_config_snapshot;

_Static_assert(sizeof(ns_network_config_snapshot) == 48,
               "Northstar network config syscall 43 ABI size changed");

static inline long ns_network_config_get(ns_network_config_snapshot *output,
                                         size_t capacity) {
    return ns_syscall2(43, (long)output, (long)capacity);
}

static inline long ns_tty_write(const void *data, size_t length) {
    return ns_syscall2(16, (long)data, (long)length);
}

static inline __attribute__((noreturn)) void ns_exit(int status) {
    (void)ns_syscall1(3, status);
    for (;;) {
        __asm__ volatile("pause");
    }
}

#endif
