#include "../src/user_dns_resolver.h"
#include "../src/user_dns_wire.h"

#include <stdio.h>
#include <string.h>

static uint8_t saved_query[NS_DNS_MAX_PACKET_BYTES];
static size_t saved_query_length;
static int open_count;
static int close_count;
static long close_result;
static ns_network_config_snapshot network_snapshot;
static long network_config_result;

static void put16(uint8_t *output, uint16_t value) {
    output[0] = (uint8_t)(value >> 8);
    output[1] = (uint8_t)value;
}

long mock_network_config_get(ns_network_config_snapshot *output, size_t capacity) {
    if (network_config_result < 0) {
        return network_config_result;
    }
    if (capacity < sizeof(network_snapshot)) {
        return -22;
    }
    memcpy(output, &network_snapshot, sizeof(network_snapshot));
    return 0;
}

long mock_udp_open(void) {
    ++open_count;
    return 7;
}

long mock_udp_bind(uint64_t handle, uint32_t local_ipv4, uint16_t port) {
    (void)local_ipv4;
    if (handle != 7 || port == 0) {
        return -22;
    }
    return 0;
}

long mock_udp_sendto(uint64_t handle, uint32_t remote_ipv4, uint16_t remote_port,
                     const void *data, size_t length) {
    if (handle != 7 || remote_ipv4 != 0xc0000203u || remote_port != 53
            || length > sizeof(saved_query)) {
        return -22;
    }
    memcpy(saved_query, data, length);
    saved_query_length = length;
    return (long)length;
}

long mock_udp_recvfrom(uint64_t handle, void *data, size_t capacity,
                       uint32_t *source_ipv4, uint16_t *source_port) {
    uint8_t response[NS_DNS_MAX_PACKET_BYTES];
    size_t cursor;
    if (handle != 7 || saved_query_length < NS_DNS_HEADER_BYTES + 4
            || capacity < saved_query_length + 16) {
        return -22;
    }
    memcpy(response, saved_query, saved_query_length);
    put16(response + 2, 0x8180);
    put16(response + 6, 1);
    cursor = saved_query_length;
    response[cursor++] = 0xc0;
    response[cursor++] = 0x0c;
    put16(response + cursor, 1); cursor += 2;
    put16(response + cursor, 1); cursor += 2;
    response[cursor++] = 0;
    response[cursor++] = 0;
    response[cursor++] = 0;
    response[cursor++] = 60;
    put16(response + cursor, 4); cursor += 2;
    response[cursor++] = 10;
    response[cursor++] = 55;
    response[cursor++] = 0;
    response[cursor++] = 42;
    memcpy(data, response, cursor);
    *source_ipv4 = 0xc0000203u;
    *source_port = 53;
    return (long)cursor;
}

long mock_udp_close(uint64_t handle) {
    if (handle != 7) {
        return -9;
    }
    ++close_count;
    return close_result;
}

static int fail(const char *case_name) {
    fprintf(stderr, "FAIL resolver case: %s\n", case_name);
    return 1;
}

int main(void) {
    static const char valid_name[] = "northstar.test";
    uint8_t address[4] = {0xaa, 0xbb, 0xcc, 0xdd};
    uint8_t expected_address[4] = {10, 55, 0, 42};
    char long_name[NS_DNS_MAX_NAME_BYTES + 2];
    int opened_before;
    long result;

    memset(&network_snapshot, 0, sizeof(network_snapshot));
    network_snapshot.version = NS_NETWORK_CONFIG_VERSION;
    network_snapshot.size_bytes = sizeof(network_snapshot);
    network_snapshot.lease_seconds = 3600;
    network_snapshot.lease_seconds_remaining = 3600;
    network_snapshot.dhcp_state = NS_DHCP_STATE_BOUND;
    network_snapshot.flags = NS_NETWORK_CONFIG_CONFIGURED
                           | NS_NETWORK_CONFIG_HAS_DNS
                           | NS_NETWORK_CONFIG_SOURCE_DHCP;
    network_snapshot.dns_server[0] = 192;
    network_snapshot.dns_server[1] = 0;
    network_snapshot.dns_server[2] = 2;
    network_snapshot.dns_server[3] = 3;

    address[0] = address[1] = address[2] = address[3] = 0x5a;
    opened_before = open_count;
    network_snapshot.flags = 0;
    result = ns_dns_resolve_a(valid_name, address);
    if (result != -6 || open_count != opened_before || close_count != 0
            || memcmp(address, (uint8_t[]){0x5a, 0x5a, 0x5a, 0x5a}, 4) != 0) {
        return fail("unconfigured_dns_returns_before_socket_open");
    }
    network_snapshot.flags = NS_NETWORK_CONFIG_CONFIGURED
                           | NS_NETWORK_CONFIG_SOURCE_DHCP;
    result = ns_dns_resolve_a(valid_name, address);
    if (result != -6 || open_count != opened_before || close_count != 0) {
        return fail("dhcp_lease_without_dns_returns_before_socket_open");
    }
    network_snapshot.flags = NS_NETWORK_CONFIG_CONFIGURED
                           | NS_NETWORK_CONFIG_HAS_DNS
                           | NS_NETWORK_CONFIG_SOURCE_DHCP;
    network_snapshot.lease_seconds_remaining = 0;
    network_snapshot.dhcp_state = NS_DHCP_STATE_EXPIRED;
    result = ns_dns_resolve_a(valid_name, address);
    if (result != -6 || open_count != opened_before || close_count != 0) {
        return fail("expired_lease_returns_before_socket_open");
    }
    network_snapshot.lease_seconds_remaining = 3600;
    network_snapshot.dhcp_state = NS_DHCP_STATE_BOUND;

    address[0] = 0xaa;
    address[1] = 0xbb;
    address[2] = 0xcc;
    address[3] = 0xdd;
    close_result = -77;
    result = ns_dns_resolve_a(valid_name, address);
    if (result != close_result || memcmp(address, (uint8_t[]){0xaa, 0xbb, 0xcc, 0xdd}, 4) != 0
            || open_count != 1 || close_count != 1) {
        return fail("close_error_overrides_and_output_untouched");
    }

    address[0] = address[1] = address[2] = address[3] = 0;
    close_result = 0;
    result = ns_dns_resolve_a(valid_name, address);
    if (result != 0 || memcmp(address, expected_address, sizeof(address)) != 0
            || open_count != 2 || close_count != 2) {
        return fail("successful_resolve_and_close");
    }

    memset(long_name, 'a', sizeof(long_name));
    long_name[sizeof(long_name) - 1] = '\0';
    opened_before = open_count;
    address[0] = address[1] = address[2] = address[3] = 0x5a;
    result = ns_dns_resolve_a(long_name, address);
    if (result != -22 || open_count != opened_before
            || memcmp(address, (uint8_t[]){0x5a, 0x5a, 0x5a, 0x5a}, 4) != 0) {
        return fail("hostname_bound_rejects_before_socket_open");
    }

    printf("NORTHSTAR_USER_DNS_RESOLVER_HOST_OK no_config_no_socket=1 no_dns_no_socket=1 expired_lease_no_socket=1 close_error_visible=1 output_untouched=1 success=1 hostname_bound=1\n");
    return 0;
}
