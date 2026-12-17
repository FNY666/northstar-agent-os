#ifndef NORTHSTAR_USER_DNS_MOCK_SYSCALLS_H
#define NORTHSTAR_USER_DNS_MOCK_SYSCALLS_H

#include <stddef.h>
#include <stdint.h>
#include "../src/user_udp_syscalls.h"

long mock_network_config_get(ns_network_config_snapshot *output, size_t capacity);
long mock_udp_open(void);
long mock_udp_bind(uint64_t handle, uint32_t local_ipv4, uint16_t port);
long mock_udp_sendto(uint64_t handle, uint32_t remote_ipv4, uint16_t remote_port,
                     const void *data, size_t length);
long mock_udp_recvfrom(uint64_t handle, void *data, size_t capacity,
                       uint32_t *source_ipv4, uint16_t *source_port);
long mock_udp_close(uint64_t handle);

#endif
