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

#define DNS_SERVER_IPV4 0xc0000202u /* Configured per this test; DHCP resolver is not in user ABI. */
#define DNS_SERVER_PORT 53u
#define DNS_LOCAL_PORT_BASE 53000u
#define ERROR_PROTOCOL (-71L)
#define ERROR_NAME_NOT_FOUND (-68L)
#define ERROR_TIMEOUT (-110L)
#define ERROR_BAD_DESCRIPTOR (-9L)
#define ERROR_INVALID_ARGUMENT (-22L)

static uint16_t transaction_sequence = 0x4e53u;

static size_t text_length(const char *text) {
    size_t length = 0;
    while (text[length] != '\0') {
        ++length;
    }
    return length;
}

static size_t bounded_hostname_length(const char *text) {
    size_t length = 0;
    while (length <= NS_DNS_MAX_NAME_BYTES && text[length] != '\0') {
        ++length;
    }
    return length;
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

static void print_literal(const char *text) {
    (void)ns_tty_write(text, text_length(text));
}

long ns_dns_resolve_a(uint32_t dns_server_ipv4, const char *name,
                      uint8_t address_out[4]) {
    uint8_t query[NS_DNS_MAX_PACKET_BYTES];
    uint8_t response[NS_DNS_MAX_PACKET_BYTES];
    uint8_t parsed_address[4] = {0, 0, 0, 0};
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
    static const char nxdomain_name[] = "missing.northstar.test";
    static const char xid_name[] = "bad-xid.northstar.test";
    static const char question_name[] = "bad-question.northstar.test";
    static const char compression_name[] = "bad-compress.northstar.test";
    static const char record_name[] = "bad-record.northstar.test";
    static const char timeout_name[] = "timeout.northstar.test";
    static const uint8_t expected_address[4] = {10, 55, 0, 42};
    uint8_t address[4] = {0, 0, 0, 0};
    long result;

    print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_START\r\n");
    if (!test_nonroot_and_bad_handle()) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL nonroot_or_bad_handle\r\n");
        ns_exit(91);
    }
    print_literal("NORTHSTAR_CPL3_DNS_BOUNDARY_OK invalid_handle=1 nonroot_denied=1\r\n");

    result = ns_dns_resolve_a(DNS_SERVER_IPV4, valid_name, address);
    if (result != 0 || !bytes_equal(address, expected_address, sizeof(address))) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL direct_A\r\n");
        ns_exit(92);
    }
    print_literal("NORTHSTAR_CPL3_DNS_CASE_OK direct_A=10.55.0.42\r\n");

    result = ns_dns_resolve_a(DNS_SERVER_IPV4, nxdomain_name, address);
    if (result != ERROR_NAME_NOT_FOUND) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL NXDOMAIN\r\n");
        ns_exit(93);
    }
    print_literal("NORTHSTAR_CPL3_DNS_CASE_OK NXDOMAIN=error_-68\r\n");

    result = ns_dns_resolve_a(DNS_SERVER_IPV4, xid_name, address);
    if (result != ERROR_PROTOCOL) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL xid_mismatch\r\n");
        ns_exit(94);
    }
    print_literal("NORTHSTAR_CPL3_DNS_CASE_OK xid_mismatch=rejected\r\n");

    result = ns_dns_resolve_a(DNS_SERVER_IPV4, question_name, address);
    if (result != ERROR_PROTOCOL) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL question_mismatch\r\n");
        ns_exit(95);
    }
    print_literal("NORTHSTAR_CPL3_DNS_CASE_OK question_mismatch=rejected\r\n");

    result = ns_dns_resolve_a(DNS_SERVER_IPV4, compression_name, address);
    if (result != ERROR_PROTOCOL) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL malformed_compression\r\n");
        ns_exit(96);
    }
    print_literal("NORTHSTAR_CPL3_DNS_CASE_OK malformed_compression=rejected\r\n");

    result = ns_dns_resolve_a(DNS_SERVER_IPV4, record_name, address);
    if (result != ERROR_PROTOCOL) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL malformed_record\r\n");
        ns_exit(97);
    }
    print_literal("NORTHSTAR_CPL3_DNS_CASE_OK malformed_record=rejected\r\n");

    result = ns_dns_resolve_a(DNS_SERVER_IPV4, timeout_name, address);
    if (result != ERROR_TIMEOUT) {
        print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_FAIL timeout\r\n");
        ns_exit(98);
    }
    print_literal("NORTHSTAR_CPL3_DNS_CASE_OK timeout=finite\r\n");
    print_literal("NORTHSTAR_CPL3_DNS_RESOLVER_SUCCESS cpl3=1 udp_api=38-42 parser_userland=1 exact_xid_question=1 direct_A=1 NXDOMAIN=1 malformed=2 timeout=1 sockets_closed=7\r\n");
    ns_exit(0);
}
