#ifndef NORTHSTAR_USER_DNS_WIRE_H
#define NORTHSTAR_USER_DNS_WIRE_H

#include <stddef.h>
#include <stdint.h>

#define NS_DNS_HEADER_BYTES 12u
#define NS_DNS_MAX_PACKET_BYTES 512u
#define NS_DNS_MAX_NAME_BYTES 253u
#define NS_DNS_MAX_WIRE_NAME_BYTES 255u
#define NS_DNS_MAX_RECORDS 32u

enum ns_dns_error {
    NS_DNS_OK = 0,
    NS_DNS_INVALID_NAME,
    NS_DNS_BUFFER_TOO_SMALL,
    NS_DNS_PACKET_TOO_SHORT,
    NS_DNS_PACKET_TOO_LARGE,
    NS_DNS_TRANSACTION_MISMATCH,
    NS_DNS_NOT_RESPONSE,
    NS_DNS_UNSUPPORTED_OPCODE,
    NS_DNS_TRUNCATED_RESPONSE,
    NS_DNS_INVALID_FLAGS,
    NS_DNS_INVALID_QUESTION_COUNT,
    NS_DNS_QUESTION_MISMATCH,
    NS_DNS_UNSUPPORTED_QUESTION,
    NS_DNS_NAME_NOT_FOUND,
    NS_DNS_SERVER_FAILURE,
    NS_DNS_UNSUPPORTED_RESPONSE_CODE,
    NS_DNS_TOO_MANY_RECORDS,
    NS_DNS_INVALID_COMPRESSION,
    NS_DNS_TRUNCATED_NAME,
    NS_DNS_TRUNCATED_RECORD,
    NS_DNS_INVALID_A_RECORD_LENGTH,
    NS_DNS_NO_A_RECORD,
    NS_DNS_TRAILING_DATA
};

/* Names are ASCII LDH labels separated by dots; no final root dot. */
enum ns_dns_error ns_dns_build_query(uint8_t *output, size_t capacity,
                                     uint16_t transaction_id,
                                     const char *name, size_t name_length,
                                     size_t *output_length);

enum ns_dns_error ns_dns_parse_response(const uint8_t *packet, size_t packet_length,
                                        uint16_t expected_transaction_id,
                                        const char *expected_name,
                                        size_t expected_name_length,
                                        uint8_t address_out[4]);

/* Strictly parse one uncompressed A/IN query; used by the in-guest test responder. */
enum ns_dns_error ns_dns_read_query(const uint8_t *packet, size_t packet_length,
                                    uint16_t *transaction_id_out,
                                    char *name_out, size_t name_capacity,
                                    size_t *name_length_out,
                                    size_t *question_end_out);

#endif
