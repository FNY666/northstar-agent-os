#include "../src/user_dns_wire.h"

#include <stdio.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static void put16(uint8_t *output, uint16_t value) {
    output[0] = (uint8_t)(value >> 8);
    output[1] = (uint8_t)value;
}

static uint16_t get16(const uint8_t *input) {
    return (uint16_t)(((uint16_t)input[0] << 8) | input[1]);
}

static size_t make_response(uint8_t *output, const char *name, uint16_t xid,
                            uint16_t flags, int include_answer,
                            const uint8_t address[4]) {
    size_t query_length = 0;
    size_t cursor;
    if (ns_dns_build_query(output, NS_DNS_MAX_PACKET_BYTES, xid, name,
                           strlen(name), &query_length) != NS_DNS_OK) {
        return 0;
    }
    put16(output + 2, flags);
    put16(output + 4, 1);
    put16(output + 6, include_answer ? 1 : 0);
    put16(output + 8, 0);
    put16(output + 10, 0);
    cursor = query_length;
    if (include_answer) {
        output[cursor++] = 0xc0;
        output[cursor++] = 0x0c;
        put16(output + cursor, 1); cursor += 2;
        put16(output + cursor, 1); cursor += 2;
        output[cursor++] = 0;
        output[cursor++] = 0;
        output[cursor++] = 0;
        output[cursor++] = 60;
        put16(output + cursor, 4); cursor += 2;
        output[cursor++] = address[0];
        output[cursor++] = address[1];
        output[cursor++] = address[2];
        output[cursor++] = address[3];
    }
    return cursor;
}

static size_t make_compression_chain_response(uint8_t *output, size_t answer_count,
                                              const uint8_t address[4]) {
    size_t query_length = 0;
    size_t cursor;
    size_t previous_owner = 0;
    size_t index;
    if (answer_count == 0 || answer_count > NS_DNS_MAX_RECORDS
            || ns_dns_build_query(output, NS_DNS_MAX_PACKET_BYTES, 0x4e53,
                                  "northstar.test", 14, &query_length) != NS_DNS_OK) {
        return 0;
    }
    put16(output + 2, 0x8180);
    put16(output + 6, (uint16_t)answer_count);
    cursor = query_length;
    for (index = 0; index < answer_count; ++index) {
        size_t owner_offset = cursor;
        size_t target = index == 0 ? NS_DNS_HEADER_BYTES : previous_owner;
        int last = index + 1 == answer_count;
        output[cursor++] = (uint8_t)(0xc0u | (uint8_t)(target >> 8));
        output[cursor++] = (uint8_t)target;
        put16(output + cursor, last ? 1 : 16); cursor += 2;
        put16(output + cursor, 1); cursor += 2;
        output[cursor++] = 0;
        output[cursor++] = 0;
        output[cursor++] = 0;
        output[cursor++] = 0;
        put16(output + cursor, last ? 4 : 0); cursor += 2;
        if (last) {
            size_t byte_index;
            for (byte_index = 0; byte_index < 4; ++byte_index) {
                output[cursor++] = address[byte_index];
            }
        }
        previous_owner = owner_offset;
    }
    return cursor;
}

static size_t make_data_pointer_response(uint8_t *output,
                                         const uint8_t address[4]) {
    size_t query_length = 0;
    size_t question_name_length;
    size_t cursor;
    size_t data_offset;
    if (ns_dns_build_query(output, NS_DNS_MAX_PACKET_BYTES, 0x4e53,
                           "northstar.test", 14, &query_length) != NS_DNS_OK) {
        return 0;
    }
    question_name_length = query_length - NS_DNS_HEADER_BYTES - 4;
    put16(output + 2, 0x8180);
    put16(output + 6, 2);
    cursor = query_length;
    output[cursor++] = 0xc0; output[cursor++] = 0x0c;
    put16(output + cursor, 16); cursor += 2;
    put16(output + cursor, 1); cursor += 2;
    output[cursor++] = 0;
    output[cursor++] = 0;
    output[cursor++] = 0;
    output[cursor++] = 0;
    put16(output + cursor, (uint16_t)question_name_length); cursor += 2;
    data_offset = cursor;
    memcpy(output + cursor, output + NS_DNS_HEADER_BYTES, question_name_length);
    cursor += question_name_length;
    output[cursor++] = (uint8_t)(0xc0u | (uint8_t)(data_offset >> 8));
    output[cursor++] = (uint8_t)data_offset;
    put16(output + cursor, 1); cursor += 2;
    put16(output + cursor, 1); cursor += 2;
    output[cursor++] = 0;
    output[cursor++] = 0;
    output[cursor++] = 0;
    output[cursor++] = 0;
    put16(output + cursor, 4); cursor += 2;
    memcpy(output + cursor, address, 4);
    return cursor + 4;
}

static size_t make_512_byte_response(uint8_t *output,
                                     const uint8_t address[4]) {
    size_t cursor = make_response(output, "northstar.test", 0x4e53,
                                  0x8180, 1, address);
    size_t index;
    size_t byte_index;
    if (cursor == 0) {
        return 0;
    }
    put16(output + 6, NS_DNS_MAX_RECORDS);
    for (index = 0; index < NS_DNS_MAX_RECORDS - 1; ++index) {
        output[cursor++] = 0xc0; output[cursor++] = 0x0c;
        put16(output + cursor, 16); cursor += 2;
        put16(output + cursor, 1); cursor += 2;
        output[cursor++] = 0;
        output[cursor++] = 0;
        output[cursor++] = 0;
        output[cursor++] = 0;
        put16(output + cursor, index == 0 ? 92 : 0); cursor += 2;
        if (index == 0) {
            for (byte_index = 0; byte_index < 92; ++byte_index) {
                output[cursor++] = (uint8_t)'x';
            }
        }
    }
    return cursor;
}

int main(void) {
    uint8_t packet[NS_DNS_MAX_PACKET_BYTES + 1];
    uint8_t address[4] = {10, 55, 0, 42};
    uint8_t output_address[4] = {0, 0, 0, 0};
    uint8_t query[NS_DNS_MAX_PACKET_BYTES];
    size_t packet_length;
    size_t query_length = 0;
    size_t question_end = 0;
    size_t parsed_name_length = 0;
    uint16_t parsed_xid = 0;
    char parsed_name[NS_DNS_MAX_NAME_BYTES + 1];
    enum ns_dns_error error;

    error = ns_dns_build_query(query, sizeof(query), 0x4e53, "northstar.test", 14,
                               &query_length);
    CHECK(error == NS_DNS_OK);
    CHECK(query_length == 32);
    CHECK(get16(query) == 0x4e53);
    CHECK(get16(query + 2) == 0x0100);
    CHECK(get16(query + 4) == 1);
    CHECK(ns_dns_read_query(query, query_length, &parsed_xid, parsed_name,
                            sizeof(parsed_name), &parsed_name_length,
                            &question_end) == NS_DNS_OK);
    CHECK(parsed_xid == 0x4e53);
    CHECK(parsed_name_length == 14);
    CHECK(memcmp(parsed_name, "northstar.test", 14) == 0);
    CHECK(question_end == query_length);

    CHECK(ns_dns_build_query(query, 11, 1, "northstar.test", 14, &query_length)
          == NS_DNS_BUFFER_TOO_SMALL);
    CHECK(ns_dns_build_query(query, sizeof(query), 1, "", 0, &query_length)
          == NS_DNS_INVALID_NAME);
    CHECK(ns_dns_build_query(query, sizeof(query), 1, ".example", 8, &query_length)
          == NS_DNS_INVALID_NAME);
    CHECK(ns_dns_build_query(query, sizeof(query), 1, "example.", 8, &query_length)
          == NS_DNS_INVALID_NAME);
    CHECK(ns_dns_build_query(query, sizeof(query), 1, "a..b", 4, &query_length)
          == NS_DNS_INVALID_NAME);
    CHECK(ns_dns_build_query(query, sizeof(query), 1, "-bad.test", 9, &query_length)
          == NS_DNS_INVALID_NAME);
    CHECK(ns_dns_build_query(query, sizeof(query), 1, "bad-.test", 9, &query_length)
          == NS_DNS_INVALID_NAME);
    CHECK(ns_dns_build_query(query, sizeof(query), 1, "bad_name.test", 13, &query_length)
          == NS_DNS_INVALID_NAME);

    packet_length = make_response(packet, "Northstar.Test", 0x4e53,
                                  0x8180, 1, address);
    CHECK(packet_length != 0);
    CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                "northstar.test", 14, output_address) == NS_DNS_OK);
    CHECK(memcmp(output_address, address, sizeof(address)) == 0);

    CHECK(ns_dns_parse_response(packet, packet_length, 1,
                                "northstar.test", 14, output_address)
          == NS_DNS_TRANSACTION_MISMATCH);
    CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                "other.test", 10, output_address)
          == NS_DNS_QUESTION_MISMATCH);

    packet_length = make_response(packet, "northstar.test", 0x4e53,
                                  0x8183, 0, address);
    CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                "northstar.test", 14, output_address)
          == NS_DNS_NAME_NOT_FOUND);
    packet[3] = 0x82;
    CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                "northstar.test", 14, output_address)
          == NS_DNS_SERVER_FAILURE);
    packet[3] = 0x81;
    CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                "northstar.test", 14, output_address)
          == NS_DNS_UNSUPPORTED_RESPONSE_CODE);

    packet_length = make_response(packet, "northstar.test", 0x4e53,
                                  0x8180, 1, address);
    {
        size_t owner = packet_length - 16;
        packet[owner] = 0xc0;
        packet[owner + 1] = 0xff;
        CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                    "northstar.test", 14, output_address)
              == NS_DNS_INVALID_COMPRESSION);
        packet[owner + 1] = (uint8_t)owner;
        CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                    "northstar.test", 14, output_address)
              == NS_DNS_INVALID_COMPRESSION);
    }

    packet_length = make_data_pointer_response(packet, address);
    CHECK(packet_length != 0);
    CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                "northstar.test", 14, output_address)
          == NS_DNS_INVALID_COMPRESSION);

    packet_length = make_compression_chain_response(packet, 16, address);
    CHECK(packet_length != 0);
    CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                "northstar.test", 14, output_address) == NS_DNS_OK);
    CHECK(memcmp(output_address, address, sizeof(address)) == 0);
    packet_length = make_compression_chain_response(packet, 17, address);
    CHECK(packet_length != 0);
    CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                "northstar.test", 14, output_address)
          == NS_DNS_INVALID_COMPRESSION);

    packet_length = make_response(packet, "northstar.test", 0x4e53,
                                  0x8180, 1, address);
    {
        size_t owner = packet_length - 16;
        put16(packet + owner + 10, 3);
        CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                    "northstar.test", 14, output_address)
              == NS_DNS_INVALID_A_RECORD_LENGTH);
        put16(packet + owner + 10, 4);
        CHECK(ns_dns_parse_response(packet, packet_length - 1, 0x4e53,
                                    "northstar.test", 14, output_address)
              == NS_DNS_TRUNCATED_RECORD);
        packet[6] = 0;
        packet[7] = 33;
        CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                    "northstar.test", 14, output_address)
              == NS_DNS_TOO_MANY_RECORDS);
    }

    {
        size_t base_length = make_response(packet, "northstar.test", 0x4e53,
                                           0x8180, 1, address);
        size_t first_extra_record = base_length;
        packet_length = make_512_byte_response(packet, address);
        CHECK(packet_length == NS_DNS_MAX_PACKET_BYTES);
        CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                    "northstar.test", 14, output_address) == NS_DNS_OK);
        CHECK(memcmp(output_address, address, sizeof(address)) == 0);
        memmove(packet + first_extra_record + 12 + 93,
                packet + first_extra_record + 12 + 92,
                packet_length - (first_extra_record + 12 + 92));
        packet[first_extra_record + 12 + 92] = (uint8_t)'x';
        put16(packet + first_extra_record + 10, 93);
        ++packet_length;
        CHECK(packet_length == NS_DNS_MAX_PACKET_BYTES + 1);
        CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                    "northstar.test", 14, output_address)
              == NS_DNS_PACKET_TOO_LARGE);
    }

    packet_length = make_response(packet, "northstar.test", 0x4e53,
                                  0x8180, 1, address);
    packet[2] &= 0x7f;
    CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                "northstar.test", 14, output_address)
          == NS_DNS_NOT_RESPONSE);
    packet[2] |= 0x80;
    packet[2] |= 0x08;
    CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                "northstar.test", 14, output_address)
          == NS_DNS_UNSUPPORTED_OPCODE);
    packet[2] &= (uint8_t)~0x08;
    packet[2] |= 0x02;
    CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                "northstar.test", 14, output_address)
          == NS_DNS_TRUNCATED_RESPONSE);
    packet[2] &= (uint8_t)~0x02;
    packet[3] |= 0x40;
    CHECK(ns_dns_parse_response(packet, packet_length, 0x4e53,
                                "northstar.test", 14, output_address)
          == NS_DNS_INVALID_FLAGS);
    CHECK(ns_dns_parse_response(packet, 11, 0x4e53,
                                "northstar.test", 14, output_address)
          == NS_DNS_PACKET_TOO_SHORT);
    CHECK(ns_dns_parse_response(packet, 513, 0x4e53,
                                "northstar.test", 14, output_address)
          == NS_DNS_PACKET_TOO_LARGE);

    printf("NORTHSTAR_USER_DNS_WIRE_HOST_OK query=1 direct_A=1 nxdomain=1 xid=1 question=1 compression_name_boundary=1 compression_hops_16_17=1 record_bounds_32_33=1 flags=1 packet_512_accept=1 packet_513_reject=1\n");
    return 0;
}
