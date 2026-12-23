#include "user_dns_wire.h"
#include "user_udp_syscalls.h"
#define DNS_PORT 53u
#define EXPECTED_CLIENT_IPV4 0xc0000264u
#ifndef NORTHSTAR_HTTP_DNS_MAX_QUERIES
#define NORTHSTAR_HTTP_DNS_MAX_QUERIES 1u
#endif
#if NORTHSTAR_HTTP_DNS_MAX_QUERIES < 1 || NORTHSTAR_HTTP_DNS_MAX_QUERIES > 8
#error "NORTHSTAR_HTTP_DNS_MAX_QUERIES must be between 1 and 8"
#endif
#ifdef NORTHSTAR_HTTP_DNS_NXDOMAIN_TEST
static const char expected_name[] = "missing.northstar.test";
#else
static const char expected_name[] = "northstar.test";
#endif
static uint64_t dns_handle = 0;
static size_t text_length(const char *text) {
    size_t length = 0;
    while (text[length] != '\0') {
        ++length;
    }
    return length;
}
static void write_text(const char *text) {
    (void)ns_tty_write(text, text_length(text));
}
static int text_equal(const char *left, size_t left_length,
                      const char *right, size_t right_length) {
    size_t index;
    if (left_length != right_length) {
        return 0;
    }
    for (index = 0; index < left_length; ++index) {
        if (left[index] != right[index]) {
            return 0;
        }
    }
    return 1;
}
static void write_be16(uint8_t *output, uint16_t value) {
    output[0] = (uint8_t)(value >> 8);
    output[1] = (uint8_t)value;
}
static __attribute__((noreturn)) void fail(const char *reason, int status) {
    if (dns_handle != 0) {
        (void)ns_udp_close(dns_handle);
        dns_handle = 0;
    }
    write_text("NORTHSTAR_HTTP_DNS_RESPONDER_FAIL reason=");
    write_text(reason);
    write_text("\r\n");
    ns_exit(status);
}
__attribute__((section(".text.entry"), noreturn))
void user_entry(void) {
    uint8_t query[NS_DNS_MAX_PACKET_BYTES];
    uint8_t response[NS_DNS_MAX_PACKET_BYTES];
    char query_name[NS_DNS_MAX_NAME_BYTES + 1u];
    uint32_t source_ipv4 = 0;
    uint16_t source_port = 0;
    uint16_t transaction_id = 0;
    size_t query_name_length = 0;
    size_t question_end = 0;
    size_t response_length;
    long received;
    long sent;
    size_t index;
    long opened;
    unsigned query_count = 0u;
    write_text("NORTHSTAR_HTTP_DNS_RESPONDER_START\r\n");
    opened = ns_udp_open();
    if (opened < 0) {
        fail("open", 80);
    }
    dns_handle = (uint64_t)opened;
    if (ns_udp_bind(dns_handle, 0, DNS_PORT) < 0) {
        fail("bind", 81);
    }
    write_text("NORTHSTAR_HTTP_DNS_RESPONDER_READY port=53 address=192.0.2.3 cpl3=1\r\n");
    while (query_count < NORTHSTAR_HTTP_DNS_MAX_QUERIES) {
        source_ipv4 = 0;
        source_port = 0;
        transaction_id = 0;
        query_name_length = 0;
        question_end = 0;
        received = ns_udp_recvfrom(dns_handle, query, sizeof(query),
                                   &source_ipv4, &source_port);
        if (received <= 0 || (size_t)received > sizeof(query)
                || source_ipv4 != EXPECTED_CLIENT_IPV4 || source_port == 0) {
            fail("receive_or_source", 82);
        }
        if (ns_dns_read_query(query, (size_t)received, &transaction_id,
                              query_name, sizeof(query_name), &query_name_length,
                              &question_end) != NS_DNS_OK
                || question_end != (size_t)received
                || !text_equal(query_name, query_name_length, expected_name,
                               text_length(expected_name))) {
            fail("query_name", 83);
        }
        for (index = 0; index < sizeof(response); ++index) {
            response[index] = 0;
        }
        response[0] = (uint8_t)(transaction_id >> 8);
        response[1] = (uint8_t)transaction_id;
#ifdef NORTHSTAR_HTTP_DNS_NXDOMAIN_TEST
        response[2] = 0x81;
        response[3] = 0x83;
        write_be16(response + 4, 1);
        write_be16(response + 6, 0);
#else
        response[2] = 0x81;
        response[3] = 0x80;
        write_be16(response + 4, 1);
        write_be16(response + 6, 1);
#endif
        for (index = 0; index < question_end - NS_DNS_HEADER_BYTES; ++index) {
            response[NS_DNS_HEADER_BYTES + index] = query[NS_DNS_HEADER_BYTES + index];
        }
        response_length = question_end;
#ifndef NORTHSTAR_HTTP_DNS_NXDOMAIN_TEST
        response[response_length++] = 0xc0;
        response[response_length++] = 0x0c;
        write_be16(response + response_length, 1);
        response_length += 2;
        write_be16(response + response_length, 1);
        response_length += 2;
        response[response_length++] = 0;
        response[response_length++] = 0;
        response[response_length++] = 0;
        response[response_length++] = 60;
        write_be16(response + response_length, 4);
        response_length += 2;
        response[response_length++] = 192;
        response[response_length++] = 0;
        response[response_length++] = 2;
        response[response_length++] = 2;
#endif
        sent = ns_udp_sendto(dns_handle, source_ipv4, source_port,
                             response, response_length);
        if (sent != (long)response_length) {
            fail("send", 84);
        }
        ++query_count;
#ifdef NORTHSTAR_HTTP_DNS_NXDOMAIN_TEST
        write_text("NORTHSTAR_HTTP_DNS_RESPONDER_SUCCESS query=missing.northstar.test response=NXDOMAIN cpl3=1\r\n");
#else
        write_text("NORTHSTAR_HTTP_DNS_RESPONDER_SUCCESS query=northstar.test A=192.0.2.2 cpl3=1\r\n");
#endif
    }
    if (ns_udp_close(dns_handle) < 0) {
        dns_handle = 0;
        fail("close", 85);
    }
    dns_handle = 0;
    write_text("NORTHSTAR_HTTP_DNS_RESPONDER_STOP max_queries_reached=1\r\n");
    ns_exit(0);
}
