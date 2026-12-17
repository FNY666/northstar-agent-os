#include "user_dns_wire.h"
#include "user_udp_syscalls.h"

#define SERVER_IPV4 0xc0000202u
#define EXPECTED_CLIENT_IPV4 0xc0000201u
#define SERVER_PORT 53u
#define ERROR_PROTOCOL (-71L)

enum response_kind {
    RESPONSE_A,
    RESPONSE_NXDOMAIN,
    RESPONSE_BAD_XID,
    RESPONSE_BAD_QUESTION,
    RESPONSE_BAD_COMPRESSION,
    RESPONSE_BAD_RECORD,
    RESPONSE_TIMEOUT
};

struct expected_case {
    const char *name;
    enum response_kind kind;
};

static const struct expected_case cases[] = {
    {"northstar.test", RESPONSE_A},
    {"missing.northstar.test", RESPONSE_NXDOMAIN},
    {"bad-xid.northstar.test", RESPONSE_BAD_XID},
    {"bad-question.northstar.test", RESPONSE_BAD_QUESTION},
    {"bad-compress.northstar.test", RESPONSE_BAD_COMPRESSION},
    {"bad-record.northstar.test", RESPONSE_BAD_RECORD},
    {"timeout.northstar.test", RESPONSE_TIMEOUT}
};

/* Keep a real writable PT_LOAD; the ELF loader validates even empty segments. */
static volatile uint8_t data_segment_anchor = 0x5a;

static size_t text_length(const char *text) {
    size_t length = 0;
    while (text[length] != '\0') {
        ++length;
    }
    return length;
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

static void print_literal(const char *text) {
    (void)ns_tty_write(text, text_length(text));
}

static long send_response(uint64_t handle, uint32_t client_ipv4, uint16_t client_port,
                          const uint8_t *query, size_t query_length,
                          uint16_t transaction_id, enum response_kind kind) {
    uint8_t response[NS_DNS_MAX_PACKET_BYTES];
    uint8_t replacement_question[NS_DNS_MAX_PACKET_BYTES];
    const uint8_t *question = query + NS_DNS_HEADER_BYTES;
    size_t question_length = query_length - NS_DNS_HEADER_BYTES;
    size_t cursor = NS_DNS_HEADER_BYTES + question_length;
    size_t replacement_length = 0;
    uint16_t flags = kind == RESPONSE_NXDOMAIN ? 0x8183u : 0x8180u;
    int include_answer = kind == RESPONSE_A || kind == RESPONSE_BAD_COMPRESSION
                      || kind == RESPONSE_BAD_RECORD;
    size_t index;

    if (kind == RESPONSE_BAD_QUESTION) {
        if (ns_dns_build_query(replacement_question, sizeof(replacement_question),
                               transaction_id, "wrong.test", 10,
                               &replacement_length) != NS_DNS_OK) {
            return ERROR_PROTOCOL;
        }
        question = replacement_question + NS_DNS_HEADER_BYTES;
        question_length = replacement_length - NS_DNS_HEADER_BYTES;
        cursor = NS_DNS_HEADER_BYTES + question_length;
    }
    for (index = 0; index < NS_DNS_HEADER_BYTES; ++index) {
        response[index] = 0;
    }
    write_be16(response, kind == RESPONSE_BAD_XID
                         ? (uint16_t)(transaction_id ^ 0x0001u) : transaction_id);
    write_be16(response + 2, flags);
    write_be16(response + 4, 1);
    write_be16(response + 6, include_answer ? 1 : 0);
    write_be16(response + 8, 0);
    write_be16(response + 10, 0);
    if (cursor > sizeof(response)) {
        return ERROR_PROTOCOL;
    }
    for (index = 0; index < question_length; ++index) {
        response[NS_DNS_HEADER_BYTES + index] = question[index];
    }
    if (include_answer) {
        if (cursor + 16 > sizeof(response)) {
            return ERROR_PROTOCOL;
        }
        if (kind == RESPONSE_BAD_COMPRESSION) {
            response[cursor++] = 0xc1;
            response[cursor++] = 0xff; /* OOB compression target, rejected in CPL3. */
        } else {
            response[cursor++] = 0xc0;
            response[cursor++] = 0x0c;
        }
        write_be16(response + cursor, 1); cursor += 2;
        write_be16(response + cursor, 1); cursor += 2;
        response[cursor++] = 0;
        response[cursor++] = 0;
        response[cursor++] = 0;
        response[cursor++] = 60;
        write_be16(response + cursor, kind == RESPONSE_BAD_RECORD ? 3 : 4);
        cursor += 2;
        response[cursor++] = 10;
        response[cursor++] = 55;
        response[cursor++] = 0;
        if (kind != RESPONSE_BAD_RECORD) {
            response[cursor++] = 42;
        }
    }
    return ns_udp_sendto(handle, client_ipv4, client_port, response, cursor);
}

__attribute__((section(".text.entry"), noreturn))
void user_entry(void) {
    uint8_t query[NS_DNS_MAX_PACKET_BYTES];
    char query_name[NS_DNS_MAX_NAME_BYTES + 1];
    uint64_t handle;
    long opened;
    size_t case_index;

    if (data_segment_anchor != 0x5a) {
        print_literal("NORTHSTAR_CPL3_DNS_RESPONDER_FAIL data_segment\r\n");
        ns_exit(80);
    }
    print_literal("NORTHSTAR_CPL3_DNS_RESPONDER_START\r\n");
    opened = ns_udp_open();
    if (opened < 0) {
        print_literal("NORTHSTAR_CPL3_DNS_RESPONDER_FAIL open\r\n");
        ns_exit(81);
    }
    handle = (uint64_t)opened;
    if (ns_udp_bind(handle, 0, SERVER_PORT) < 0) {
        print_literal("NORTHSTAR_CPL3_DNS_RESPONDER_FAIL bind\r\n");
        ns_exit(82);
    }
    print_literal("NORTHSTAR_CPL3_DNS_RESPONDER_READY port=53 kernel_udp=1\r\n");

    for (case_index = 0; case_index < sizeof(cases) / sizeof(cases[0]); ++case_index) {
        uint32_t source_ipv4 = 0;
        uint16_t source_port = 0;
        size_t name_length = 0;
        size_t question_end = 0;
        uint16_t transaction_id = 0;
        long received = ns_udp_recvfrom(handle, query, sizeof(query),
                                        &source_ipv4, &source_port);
        enum ns_dns_error parse_error;
        if (received < 0 || (size_t)received > sizeof(query)
                || source_ipv4 != EXPECTED_CLIENT_IPV4 || source_port == 0) {
            print_literal("NORTHSTAR_CPL3_DNS_RESPONDER_FAIL receive_or_source\r\n");
            ns_exit(83);
        }
        parse_error = ns_dns_read_query(query, (size_t)received, &transaction_id,
                                        query_name, sizeof(query_name), &name_length,
                                        &question_end);
        if (parse_error != NS_DNS_OK || question_end != (size_t)received
                || !text_equal(query_name, name_length, cases[case_index].name,
                               text_length(cases[case_index].name))) {
            print_literal("NORTHSTAR_CPL3_DNS_RESPONDER_FAIL query_mismatch\r\n");
            ns_exit(84);
        }
        if (cases[case_index].kind != RESPONSE_TIMEOUT) {
            long sent = send_response(handle, source_ipv4, source_port, query,
                                      (size_t)received, transaction_id,
                                      cases[case_index].kind);
            if (sent < 0) {
                print_literal("NORTHSTAR_CPL3_DNS_RESPONDER_FAIL send\r\n");
                ns_exit(85);
            }
        }
    }
    if (ns_udp_close(handle) < 0) {
        print_literal("NORTHSTAR_CPL3_DNS_RESPONDER_FAIL close\r\n");
        ns_exit(86);
    }
    print_literal("NORTHSTAR_CPL3_DNS_RESPONDER_SUCCESS cpl3=1 port=53 seven_queries=1 nxdomain=1 bad_xid=1 bad_question=1 bad_compression=1 bad_record=1 timeout_drop=1 kernel_udp_only=1\r\n");
    ns_exit(0);
}
