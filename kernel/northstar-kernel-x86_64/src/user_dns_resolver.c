#include "user_dns_resolver.h"
#include "user_dns_wire.h"
#include "user_udp_syscalls.h"

#ifndef NS_DNS_UDP_OPEN
#define NS_DNS_UDP_OPEN ns_udp_open
#define NS_DNS_UDP_BIND ns_udp_bind
#define NS_DNS_UDP_SENDTO ns_udp_sendto
#define NS_DNS_UDP_RECVFROM ns_udp_recvfrom
#define NS_DNS_UDP_CLOSE ns_udp_close
#endif

#ifndef NS_DNS_NETWORK_CONFIG_GET
#define NS_DNS_NETWORK_CONFIG_GET ns_network_config_get
#endif
#define DNS_SERVER_PORT 53u
#define DNS_LOCAL_PORT_BASE 53000u
#define ERROR_PROTOCOL (-71L)
#define ERROR_NAME_NOT_FOUND (-68L)
#define ERROR_TIMEOUT (-110L)
#define ERROR_DNS_NO_SERVER (-6L)
#define ERROR_BAD_DESCRIPTOR (-9L)
#define ERROR_INVALID_ARGUMENT (-22L)

static uint16_t transaction_sequence = 0x4e53u;

#ifndef NORTHSTAR_DNS_RESOLVER_LIBRARY_ONLY
static size_t text_length(const char *text) {
    size_t length = 0;
    while (text[length] != '\0') {
        ++length;
    }
    return length;
}
#endif

static size_t bounded_hostname_length(const char *text) {
    size_t length = 0;
    while (length <= NS_DNS_MAX_NAME_BYTES && text[length] != '\0') {
        ++length;
    }
    return length;
}

#ifndef NORTHSTAR_DNS_RESOLVER_LIBRARY_ONLY
static int bytes_equal(const uint8_t *left, const uint8_t *right, size_t length) {
    size_t index;
    for (index = 0; index < length; ++index) {
        if (left[index] != right[index]) {
            return 0;
        }
    }
    return 1;
}

static void print_literal(const char *text) {
    (void)ns_tty_write(text, text_length(text));
}
#endif

#ifndef NORTHSTAR_DNS_RESOLVER_LIBRARY_ONLY
static int test_config_unconfigured_and_bounds(void) {
    ns_network_config_snapshot snapshot;
    uint8_t *bytes = (uint8_t *)&snapshot;
    size_t index;

    for (index = 0; index < sizeof(snapshot); ++index) {
        bytes[index] = 0xa5;
    }
    if (ns_network_config_get(&snapshot, sizeof(snapshot) - 1) != ERROR_INVALID_ARGUMENT) {
        return 0;
    }
    for (index = 0; index < sizeof(snapshot); ++index) {
        if (bytes[index] != 0xa5) {
            return 0;
        }
    }
    if (ns_network_config_get((ns_network_config_snapshot *)(uintptr_t)0x1000000000000000ULL,
                              sizeof(snapshot)) != -14) {
        return 0;
    }
    if (ns_network_config_get(&snapshot, sizeof(snapshot)) != 0
            || snapshot.version != NS_NETWORK_CONFIG_VERSION
            || snapshot.size_bytes != sizeof(snapshot)
            || snapshot.flags != 0 || snapshot.ipv4_address[0] != 0
            || snapshot.subnet_mask[0] != 0 || snapshot.prefix_length != 0
            || snapshot.default_gateway[0] != 0 || snapshot.dns_server[0] != 0
            || snapshot.dhcp_server[0] != 0 || snapshot.lease_seconds != 0
            || snapshot.lease_seconds_remaining != 0
            || snapshot.dhcp_state != NS_DHCP_STATE_UNCONFIGURED) {
        return 0;
    }
    return 1;
}

#ifndef NORTHSTAR_DNS_NO_SERVER_TEST
static int test_dhcp_snapshot(void) {
    static const uint8_t expected_address[4] = {192, 0, 2, 100};
    static const uint8_t expected_mask[4] = {255, 255, 255, 0};
    static const uint8_t expected_gateway[4] = {192, 0, 2, 4};
    static const uint8_t expected_dns[4] = {192, 0, 2, 3};
    static const uint8_t expected_server[4] = {192, 0, 2, 4};
    ns_network_config_snapshot snapshot;

    if (ns_network_config_get(&snapshot, sizeof(snapshot)) != 0
            || snapshot.version != NS_NETWORK_CONFIG_VERSION
            || snapshot.size_bytes != sizeof(snapshot)
            || snapshot.flags != (NS_NETWORK_CONFIG_CONFIGURED
                                  | NS_NETWORK_CONFIG_HAS_GATEWAY
                                  | NS_NETWORK_CONFIG_HAS_DNS
                                  | NS_NETWORK_CONFIG_SOURCE_DHCP)
            || !bytes_equal(snapshot.ipv4_address, expected_address, 4)
            || !bytes_equal(snapshot.subnet_mask, expected_mask, 4)
            || snapshot.prefix_length != 24
            || !bytes_equal(snapshot.default_gateway, expected_gateway, 4)
            || !bytes_equal(snapshot.dns_server, expected_dns, 4)
            || !bytes_equal(snapshot.dhcp_server, expected_server, 4)
            || snapshot.lease_seconds != 3600
            || snapshot.lease_seconds_remaining == 0
            || snapshot.dhcp_state != NS_DHCP_STATE_BOUND
            || snapshot.reserved[0] != 0 || snapshot.reserved[1] != 0
            || snapshot.reserved[2] != 0) {
        return 0;
    }
    return 1;
}
#endif
#endif

long ns_dns_resolve_a(const char *name, uint8_t address_out[4]) {
    uint8_t query[NS_DNS_MAX_PACKET_BYTES];
    uint8_t response[NS_DNS_MAX_PACKET_BYTES];
    uint8_t parsed_address[4] = {0, 0, 0, 0};
    ns_network_config_snapshot config;
    uint32_t dns_server_ipv4;
    uint32_t source_ipv4 = 0;
    uint16_t source_port = 0;
    size_t query_length = 0;
    size_t name_length;
    uint16_t transaction_id;
    long result;
    long close_result;
    long handle;

    if (name == NULL || address_out == NULL) {
        return ERROR_INVALID_ARGUMENT;
    }
    name_length = bounded_hostname_length(name);
    if (name_length == 0 || name_length > NS_DNS_MAX_NAME_BYTES) {
        return ERROR_INVALID_ARGUMENT;
    }
    result = NS_DNS_NETWORK_CONFIG_GET(&config, sizeof(config));
    if (result < 0) {
        return result;
    }
    if (config.version != NS_NETWORK_CONFIG_VERSION
            || config.size_bytes != sizeof(config)
            || (config.flags & (NS_NETWORK_CONFIG_CONFIGURED | NS_NETWORK_CONFIG_SOURCE_DHCP))
                != (NS_NETWORK_CONFIG_CONFIGURED | NS_NETWORK_CONFIG_SOURCE_DHCP)
            || config.lease_seconds_remaining == 0
            || (config.dhcp_state != NS_DHCP_STATE_BOUND
                && config.dhcp_state != NS_DHCP_STATE_RENEWING
                && config.dhcp_state != NS_DHCP_STATE_REBINDING)) {
        return ERROR_DNS_NO_SERVER;
    }
    if ((config.flags & NS_NETWORK_CONFIG_HAS_DNS) == 0) {
        return ERROR_DNS_NO_SERVER;
    }
    dns_server_ipv4 = ((uint32_t)config.dns_server[0] << 24)
                    | ((uint32_t)config.dns_server[1] << 16)
                    | ((uint32_t)config.dns_server[2] << 8)
                    | (uint32_t)config.dns_server[3];
    transaction_id = ++transaction_sequence;
    handle = NS_DNS_UDP_OPEN();
    if (handle < 0) {
        return handle;
    }
    result = NS_DNS_UDP_BIND((uint64_t)handle, 0,
                             (uint16_t)(DNS_LOCAL_PORT_BASE + (transaction_id % 1000u)));
    if (result < 0) {
        goto close_socket;
    }
    if (ns_dns_build_query(query, sizeof(query), transaction_id, name,
                           name_length, &query_length) != NS_DNS_OK) {
        result = ERROR_PROTOCOL;
        goto close_socket;
    }
    result = NS_DNS_UDP_SENDTO((uint64_t)handle, dns_server_ipv4, DNS_SERVER_PORT,
                               query, query_length);
    if (result < 0) {
        goto close_socket;
    }
    if ((size_t)result != query_length) {
        result = ERROR_PROTOCOL;
        goto close_socket;
    }
    result = NS_DNS_UDP_RECVFROM((uint64_t)handle, response, sizeof(response),
                                 &source_ipv4, &source_port);
    if (result < 0) {
        goto close_socket;
    }
    if ((size_t)result > sizeof(response)
            || source_ipv4 != dns_server_ipv4 || source_port != DNS_SERVER_PORT) {
        result = ERROR_PROTOCOL;
        goto close_socket;
    }
    switch (ns_dns_parse_response(response, (size_t)result, transaction_id,
                                  name, name_length, parsed_address)) {
    case NS_DNS_OK:
        result = 0;
        break;
    case NS_DNS_NAME_NOT_FOUND:
        result = ERROR_NAME_NOT_FOUND;
        break;
    default:
        result = ERROR_PROTOCOL;
        break;
    }

close_socket:
    close_result = NS_DNS_UDP_CLOSE((uint64_t)handle);
    if (close_result < 0) {
        return close_result;
    }
    if (result == 0) {
        address_out[0] = parsed_address[0];
        address_out[1] = parsed_address[1];
        address_out[2] = parsed_address[2];
        address_out[3] = parsed_address[3];
    }
    return result;
}

#ifndef NORTHSTAR_DNS_RESOLVER_LIBRARY_ONLY
static int test_nonroot_and_bad_handle(void) {
    static const char child_path[] = "UDPCHILD.ELF";
    static const char hex[] = "0123456789abcdef";
    char handle_argument[16];
    long handle;
    long child_task;
    long wait_result;
    long close_result;
    size_t index;

    if (ns_udp_close(0xdeadbeefUL) != ERROR_BAD_DESCRIPTOR) {
        return 0;
    }
    handle = ns_udp_open();
    if (handle < 0) {
        return 0;
    }
    for (index = 0; index < sizeof(handle_argument); ++index) {
        unsigned int shift = (unsigned int)((sizeof(handle_argument) - index - 1) * 4);
        handle_argument[index] = hex[((uint64_t)handle >> shift) & 0x0fu];
    }
    child_task = ns_syscall3(13, (long)child_path, (long)handle_argument,
                             (long)sizeof(handle_argument));
    if (child_task <= 0) {
        (void)ns_udp_close((uint64_t)handle);
        return 0;
    }
    wait_result = ns_syscall1(14, child_task);
    close_result = ns_udp_close((uint64_t)handle);
    return wait_result == 0 && close_result == 0;
}

__attribute__((section(".text.entry"), noreturn))
void user_entry(void) {
    static const char valid_name[] = "northstar.test";
#ifndef NORTHSTAR_DNS_NO_SERVER_TEST
    static const char nxdomain_name[] = "missing.northstar.test";
    static const char xid_name[] = "bad-xid.northstar.test";
    static const char question_name[] = "bad-question.northstar.test";
    static const char compression_name[] = "bad-compress.northstar.test";
    static const char record_name[] = "bad-record.northstar.test";
    static const char timeout_name[] = "timeout.northstar.test";
    static const uint8_t expected_address[4] = {10, 55, 0, 42};
#endif
    uint8_t address[4] = {0, 0, 0, 0};
    long result;

    print_literal("NORTHSTAR_CPL3_DNS_BOOTSTRAP_START\r\n");
    if (!test_config_unconfigured_and_bounds()) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL config_unset_or_bounds\r\n");
        ns_exit(90);
    }
    address[0] = address[1] = address[2] = address[3] = 0x5a;
    result = ns_dns_resolve_a(valid_name, address);
    if (result != ERROR_DNS_NO_SERVER
            || !bytes_equal(address, (const uint8_t[]){0x5a, 0x5a, 0x5a, 0x5a}, 4)) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL missing_dhcp_config\r\n");
        ns_exit(90);
    }
    print_literal("NORTHSTAR_CPL3_DNS_NO_SERVER reason=no_dhcp_lease socket_open=0\r\n");

#ifdef NORTHSTAR_DNS_QEMU_TEST
    /* The integration fixture exercises the existing OS_ROOT DHCP syscall;
       the resolver API itself only reads the configuration snapshot. */
    if (ns_syscall0(25) != 0) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL dhcp_setup\r\n");
        ns_exit(90);
    }
#endif

#ifdef NORTHSTAR_DNS_NO_SERVER_TEST
    {
        static const uint8_t expected_address[4] = {192, 0, 2, 100};
        static const uint8_t expected_mask[4] = {255, 255, 255, 0};
        static const uint8_t expected_gateway[4] = {192, 0, 2, 4};
        static const uint8_t expected_server[4] = {192, 0, 2, 4};
        ns_network_config_snapshot snapshot;
        static const uint8_t zero_address[4] = {0, 0, 0, 0};
        if (ns_network_config_get(&snapshot, sizeof(snapshot)) != 0
                || snapshot.version != NS_NETWORK_CONFIG_VERSION
                || snapshot.size_bytes != sizeof(snapshot)
                || (snapshot.flags & (NS_NETWORK_CONFIG_CONFIGURED
                                      | NS_NETWORK_CONFIG_HAS_GATEWAY
                                      | NS_NETWORK_CONFIG_SOURCE_DHCP))
                    != (NS_NETWORK_CONFIG_CONFIGURED
                        | NS_NETWORK_CONFIG_HAS_GATEWAY
                        | NS_NETWORK_CONFIG_SOURCE_DHCP)
                || (snapshot.flags & NS_NETWORK_CONFIG_HAS_DNS) != 0
                || !bytes_equal(snapshot.ipv4_address, expected_address, 4)
                || !bytes_equal(snapshot.subnet_mask, expected_mask, 4)
                || snapshot.prefix_length != 24
                || !bytes_equal(snapshot.default_gateway, expected_gateway, 4)
                || !bytes_equal(snapshot.dns_server, zero_address, 4)
                || !bytes_equal(snapshot.dhcp_server, expected_server, 4)
                || snapshot.lease_seconds != 3600
                || snapshot.lease_seconds_remaining == 0
                || snapshot.dhcp_state != NS_DHCP_STATE_BOUND
                || snapshot.reserved[0] != 0 || snapshot.reserved[1] != 0
                || snapshot.reserved[2] != 0) {
            print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL dhcp_snapshot_without_dns\r\n");
            ns_exit(90);
        }
    }
    address[0] = address[1] = address[2] = address[3] = 0x5a;
    result = ns_dns_resolve_a(valid_name, address);
    if (result != ERROR_DNS_NO_SERVER
            || !bytes_equal(address, (const uint8_t[]){0x5a, 0x5a, 0x5a, 0x5a}, 4)) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL missing_dhcp_dns_option\r\n");
        ns_exit(90);
    }
    print_literal("NORTHSTAR_CPL3_DNS_NO_SERVER reason=no_dhcp_dns_option socket_open=0\r\n");
    if (!test_nonroot_and_bad_handle()) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL nonroot_or_bad_handle\r\n");
        ns_exit(91);
    }
    print_literal("NORTHSTAR_CPL3_DNS_BOUNDARY_OK invalid_handle=1 nonroot_denied=1\r\n");
    print_literal("NORTHSTAR_CPL3_DNS_NO_SERVER_TEST_OK dhcp_snapshot=1 no_dns_option=1 no_udp_query=1\r\n");
    ns_exit(0);
#else
    if (!test_dhcp_snapshot()) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL dhcp_snapshot\r\n");
        ns_exit(90);
    }
    print_literal("NORTHSTAR_CPL3_DNS_CONFIG_OK snapshot_v2=1 address_mask_gateway_dns_server=1 prefix24=1 lease_remaining=1 state=bound\r\n");
    print_literal("NORTHSTAR_CPL3_DNS_LAUNCHER_DHCP_OK source=kernel_syscall_25 resolver_starts_after_lease=1\r\n");
    print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_START\r\n");
    if (!test_nonroot_and_bad_handle()) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL nonroot_or_bad_handle\r\n");
        ns_exit(91);
    }
    print_literal("NORTHSTAR_CPL3_DNS_BOUNDARY_OK invalid_handle=1 nonroot_denied=1\r\n");

    result = ns_dns_resolve_a(valid_name, address);
    if (result != 0 || !bytes_equal(address, expected_address, sizeof(address))) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL direct_A\r\n");
        ns_exit(92);
    }
    print_literal("NORTHSTAR_CPL3_DNS_CASE_OK direct_A=10.55.0.42\r\n");

    result = ns_dns_resolve_a(nxdomain_name, address);
    if (result != ERROR_NAME_NOT_FOUND) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL NXDOMAIN\r\n");
        ns_exit(93);
    }
    print_literal("NORTHSTAR_CPL3_DNS_CASE_OK NXDOMAIN=error_-68\r\n");

    result = ns_dns_resolve_a(xid_name, address);
    if (result != ERROR_PROTOCOL) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL xid_mismatch\r\n");
        ns_exit(94);
    }
    print_literal("NORTHSTAR_CPL3_DNS_CASE_OK xid_mismatch=rejected\r\n");

    result = ns_dns_resolve_a(question_name, address);
    if (result != ERROR_PROTOCOL) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL question_mismatch\r\n");
        ns_exit(95);
    }
    print_literal("NORTHSTAR_CPL3_DNS_CASE_OK question_mismatch=rejected\r\n");

    result = ns_dns_resolve_a(compression_name, address);
    if (result != ERROR_PROTOCOL) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL malformed_compression\r\n");
        ns_exit(96);
    }
    print_literal("NORTHSTAR_CPL3_DNS_CASE_OK malformed_compression=rejected\r\n");

    result = ns_dns_resolve_a(record_name, address);
    if (result != ERROR_PROTOCOL) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL malformed_record\r\n");
        ns_exit(97);
    }
    print_literal("NORTHSTAR_CPL3_DNS_CASE_OK malformed_record=rejected\r\n");

    result = ns_dns_resolve_a(timeout_name, address);
    if (result != ERROR_TIMEOUT) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL timeout\r\n");
        ns_exit(98);
    }
    print_literal("NORTHSTAR_CPL3_DNS_CASE_OK timeout=finite\r\n");
    print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_SUCCESS cpl3=1 udp_api=38-42 parser_userland=1 exact_xid_question=1 direct_A=1 NXDOMAIN=1 malformed=2 timeout=1 sockets_closed=7\r\n");
    ns_exit(0);
#endif
}
#endif
