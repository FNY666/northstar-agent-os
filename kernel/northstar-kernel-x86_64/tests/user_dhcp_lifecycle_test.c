#include "../src/user_udp_syscalls.h"

#define ERROR_NETWORK_UNREACHABLE (-101L)
#define TEST_UDP_PORT 9001u

static volatile uint32_t lifecycle_test_anchor = 0x4e53444c;

static void print_literal(const char *text, size_t length) {
    (void)ns_tty_write(text, length);
}

#define PRINT(text) print_literal((text), sizeof(text) - 1)

static void print_signed(const char *prefix, size_t prefix_length, long value) {
    char digits[24];
    size_t count = 0;
    unsigned long magnitude;
    ns_tty_write(prefix, prefix_length);
    if (value < 0) {
        print_literal("-", 1);
        magnitude = (unsigned long)(-(value + 1)) + 1;
    } else {
        magnitude = (unsigned long)value;
    }
    do {
        digits[count++] = (char)('0' + magnitude % 10);
        magnitude /= 10;
    } while (magnitude != 0);
    while (count != 0) {
        --count;
        ns_tty_write(&digits[count], 1);
    }
    PRINT("\r\n");
}

static int bytes_equal(const uint8_t *left, const uint8_t *right, size_t length) {
    size_t index;
    for (index = 0; index < length; ++index) {
        if (left[index] != right[index]) {
            return 0;
        }
    }
    return 1;
}

static int snapshot(ns_network_config_snapshot *value) {
    return ns_network_config_get(value, sizeof(*value)) == 0
        && value->version == NS_NETWORK_CONFIG_VERSION
        && value->size_bytes == sizeof(*value);
}

static long open_event_socket(void) {
    long handle = ns_udp_open();
    if (handle < 0 || ns_udp_bind((uint64_t)handle, 0, TEST_UDP_PORT) != 0) {
        return -1;
    }
    return handle;
}

#if !defined(NORTHSTAR_DHCP_LIFECYCLE_IDLE)
static long wait_for_state(long handle, uint32_t expected, unsigned int limit,
                           ns_network_config_snapshot *value) {
    unsigned int round;
    (void)handle;
    for (round = 0; round < limit; ++round) {
        if (!snapshot(value)) {
            return -2;
        }
        if (value->dhcp_state == expected) {
            return 0;
        }
        if (value->dhcp_state == NS_DHCP_STATE_EXPIRED
                && expected != NS_DHCP_STATE_EXPIRED) {
            return -3;
        }
        {
            long sleep_result = ns_sleep_ticks(1);
            if (sleep_result != 0) {
                print_signed("NORTHSTAR_DHCP_LIFECYCLE_SLEEP_RC=", 34, sleep_result);
                return -5;
            }
        }
    }
    return -4;
}
#endif

#if defined(NORTHSTAR_DHCP_LIFECYCLE_ACK_NAK)
static long wait_for_renewal_snapshot(long handle,
                                      ns_network_config_snapshot *value) {
    unsigned int round;
    (void)handle;
    static const uint8_t new_gateway[4] = {10, 55, 0, 2};
    static const uint8_t new_dns[4] = {10, 55, 0, 2};
    for (round = 0; round < 20000; ++round) {
        if (!snapshot(value)) {
            return -2;
        }
        if (value->lease_seconds == 600
                && value->dhcp_state == NS_DHCP_STATE_BOUND
                && bytes_equal(value->default_gateway, new_gateway, 4)
                && bytes_equal(value->dns_server, new_dns, 4)) {
            return 0;
        }
        if (value->dhcp_state == NS_DHCP_STATE_EXPIRED) {
            return -3;
        }
        {
            long sleep_result = ns_sleep_ticks(1);
            if (sleep_result != 0) {
                print_signed("NORTHSTAR_DHCP_LIFECYCLE_SLEEP_RC=", 34, sleep_result);
                return -5;
            }
        }
    }
    return -4;
}
#endif

#if !defined(NORTHSTAR_DHCP_LIFECYCLE_IDLE)
static int expired_snapshot_is_empty(const ns_network_config_snapshot *value) {
    static const uint8_t zero[4] = {0, 0, 0, 0};
    return value->flags == 0
        && value->lease_seconds_remaining == 0
        && value->dhcp_state == NS_DHCP_STATE_EXPIRED
        && bytes_equal(value->ipv4_address, zero, 4)
        && bytes_equal(value->default_gateway, zero, 4)
        && bytes_equal(value->dns_server, zero, 4)
        && bytes_equal(value->dhcp_server, zero, 4);
}

static int verify_old_dns_route_is_gone(long handle) {
    static const uint8_t probe = 0x5a;
    return ns_udp_sendto((uint64_t)handle, 0x0a370002u, 53, &probe, 1)
        == ERROR_NETWORK_UNREACHABLE;
}
#endif

__attribute__((section(".text.entry"), noreturn))
void user_entry(void) {
    ns_network_config_snapshot value;
    long handle;
#if !defined(NORTHSTAR_DHCP_LIFECYCLE_IDLE)
    long result;
#endif

    if (lifecycle_test_anchor != 0x4e53444c) {
        PRINT("NORTHSTAR_DHCP_LIFECYCLE_TEST_FAIL data_segment\r\n");
        ns_exit(89);
    }
    PRINT("NORTHSTAR_DHCP_LIFECYCLE_TEST_START cpl3=1\r\n");
    if (ns_syscall0(25) != 0 || !snapshot(&value)
            || value.dhcp_state != NS_DHCP_STATE_BOUND
            || (value.flags & (NS_NETWORK_CONFIG_CONFIGURED
                               | NS_NETWORK_CONFIG_SOURCE_DHCP))
                != (NS_NETWORK_CONFIG_CONFIGURED | NS_NETWORK_CONFIG_SOURCE_DHCP)) {
        PRINT("NORTHSTAR_DHCP_LIFECYCLE_TEST_FAIL initial_lease\r\n");
        ns_exit(90);
    }
    handle = open_event_socket();
    if (handle < 0) {
        PRINT("NORTHSTAR_DHCP_LIFECYCLE_TEST_FAIL udp_socket\r\n");
        ns_exit(91);
    }

#if defined(NORTHSTAR_DHCP_LIFECYCLE_ACK_NAK)
    if (wait_for_state(handle, NS_DHCP_STATE_RENEWING, 20000, &value) != 0) {
        PRINT("NORTHSTAR_DHCP_LIFECYCLE_TEST_FAIL t1_state\r\n");
        ns_exit(92);
    }
    PRINT("NORTHSTAR_DHCP_LIFECYCLE_T1_STATE_OK\r\n");
    if (wait_for_renewal_snapshot(handle, &value) != 0
            || !bytes_equal(value.ipv4_address, (const uint8_t[]){10, 55, 0, 100}, 4)
            || value.lease_seconds_remaining == 0) {
        PRINT("NORTHSTAR_DHCP_LIFECYCLE_TEST_FAIL renewal_snapshot\r\n");
        ns_exit(93);
    }
    PRINT("NORTHSTAR_DHCP_LIFECYCLE_ACK_SNAPSHOT_OK same_address=1 refreshed_lease=600 gateway_dns=10.55.0.2\r\n");

    if (wait_for_state(handle, NS_DHCP_STATE_REBINDING, 40000, &value) != 0) {
        PRINT("NORTHSTAR_DHCP_LIFECYCLE_TEST_FAIL t2_state\r\n");
        ns_exit(94);
    }
    PRINT("NORTHSTAR_DHCP_LIFECYCLE_T2_STATE_OK\r\n");
    result = wait_for_state(handle, NS_DHCP_STATE_EXPIRED, 40000, &value);
    if (result != 0 || !expired_snapshot_is_empty(&value)
            || !verify_old_dns_route_is_gone(handle)) {
        PRINT("NORTHSTAR_DHCP_LIFECYCLE_TEST_FAIL nak_revoke\r\n");
        ns_exit(95);
    }
    PRINT("NORTHSTAR_DHCP_LIFECYCLE_NAK_REVOKE_OK snapshot_empty=1 old_dns_route=unreachable\r\n");
#elif defined(NORTHSTAR_DHCP_LIFECYCLE_IDLE)
    PRINT("NORTHSTAR_DHCP_LIFECYCLE_IDLE_SLEEP_START ticks=250\r\n");
    {
        long sleep_result = ns_sleep_ticks(250);
        if (sleep_result != 0) {
            print_signed("NORTHSTAR_DHCP_LIFECYCLE_SLEEP_RC=", 34, sleep_result);
            PRINT("NORTHSTAR_DHCP_LIFECYCLE_TEST_FAIL idle_sleep\r\n");
            ns_exit(99);
        }
    }
    PRINT("NORTHSTAR_DHCP_LIFECYCLE_IDLE_SLEEP_RESUMED\r\n");
    if (!snapshot(&value) || value.dhcp_state != NS_DHCP_STATE_BOUND
            || value.lease_seconds != 600 || value.lease_seconds_remaining == 0
            || !bytes_equal(value.ipv4_address, (const uint8_t[]){10, 55, 0, 100}, 4)
            || !bytes_equal(value.default_gateway, (const uint8_t[]){10, 55, 0, 2}, 4)
            || !bytes_equal(value.dns_server, (const uint8_t[]){10, 55, 0, 2}, 4)) {
        PRINT("NORTHSTAR_DHCP_LIFECYCLE_TEST_FAIL idle_renewal_ack\r\n");
        ns_exit(100);
    }
    PRINT("NORTHSTAR_DHCP_LIFECYCLE_IDLE_RENEWAL_OK blocked=1 same_address=1 refreshed_lease=600\r\n");
#elif defined(NORTHSTAR_DHCP_LIFECYCLE_SILENT_EXPIRY)
    result = wait_for_state(handle, NS_DHCP_STATE_EXPIRED, 40000, &value);
    if (result != 0 || !expired_snapshot_is_empty(&value)
            || !verify_old_dns_route_is_gone(handle)) {
        PRINT("NORTHSTAR_DHCP_LIFECYCLE_TEST_FAIL silent_expiry\r\n");
        ns_exit(96);
    }
    PRINT("NORTHSTAR_DHCP_LIFECYCLE_EXPIRY_OK snapshot_empty=1 old_dns_route=unreachable\r\n");
#else
    PRINT("NORTHSTAR_DHCP_LIFECYCLE_TEST_FAIL missing_scenario\r\n");
    ns_exit(97);
#endif

    if (ns_udp_close((uint64_t)handle) != 0 || ns_syscall0(25) != 0
            || !snapshot(&value) || value.dhcp_state != NS_DHCP_STATE_BOUND
            || value.lease_seconds_remaining == 0) {
        PRINT("NORTHSTAR_DHCP_LIFECYCLE_TEST_FAIL server_recovery\r\n");
        ns_exit(98);
    }
    PRINT("NORTHSTAR_DHCP_LIFECYCLE_RECOVERY_OK dora=1 state=bound\r\n");
    PRINT("NORTHSTAR_DHCP_LIFECYCLE_TEST_OK\r\n");
    ns_exit(0);
}
