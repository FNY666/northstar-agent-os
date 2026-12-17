#include "user_dns_wire.h"

#define DNS_TYPE_A 1u
#define DNS_CLASS_IN 1u
#define DNS_POINTER_HOP_LIMIT 16u
#define DNS_NO_RESUME ((size_t)-1)

static uint16_t read_be16(const uint8_t *bytes) {
    return (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
}

static void write_be16(uint8_t *bytes, uint16_t value) {
    bytes[0] = (uint8_t)(value >> 8);
    bytes[1] = (uint8_t)value;
}

static uint8_t lower_ascii(uint8_t value) {
    if (value >= (uint8_t)'A' && value <= (uint8_t)'Z') {
        return (uint8_t)(value + ((uint8_t)'a' - (uint8_t)'A'));
    }
    return value;
}

static int same_name(const uint8_t *left, size_t left_length,
                     const uint8_t *right, size_t right_length) {
    size_t index;
    if (left_length != right_length) {
        return 0;
    }
    for (index = 0; index < left_length; ++index) {
        if (lower_ascii(left[index]) != lower_ascii(right[index])) {
            return 0;
        }
    }
    return 1;
}

static int valid_label_byte(uint8_t value) {
    return (value >= (uint8_t)'a' && value <= (uint8_t)'z')
        || (value >= (uint8_t)'A' && value <= (uint8_t)'Z')
        || (value >= (uint8_t)'0' && value <= (uint8_t)'9')
        || value == (uint8_t)'-';
}

static enum ns_dns_error encode_name(const char *name, size_t name_length,
                                     uint8_t output[NS_DNS_MAX_WIRE_NAME_BYTES],
                                     size_t *output_length) {
    size_t input_index;
    size_t label_start = 0;
    size_t output_cursor = 0;

    if (name == NULL || output == NULL || output_length == NULL
            || name_length == 0 || name_length > NS_DNS_MAX_NAME_BYTES
            || name[0] == '.' || name[name_length - 1] == '.') {
        return NS_DNS_INVALID_NAME;
    }
    for (input_index = 0; input_index <= name_length; ++input_index) {
        if (input_index != name_length && name[input_index] != '.') {
            if (!valid_label_byte((uint8_t)name[input_index])) {
                return NS_DNS_INVALID_NAME;
            }
            continue;
        }
        {
            size_t label_length = input_index - label_start;
            size_t label_index;
            if (label_length == 0 || label_length > 63
                    || name[label_start] == '-' || name[input_index - 1] == '-') {
                return NS_DNS_INVALID_NAME;
            }
            if (output_cursor + 1 + label_length + 1 > NS_DNS_MAX_WIRE_NAME_BYTES) {
                return NS_DNS_INVALID_NAME;
            }
            output[output_cursor++] = (uint8_t)label_length;
            for (label_index = 0; label_index < label_length; ++label_index) {
                output[output_cursor++] = (uint8_t)name[label_start + label_index];
            }
            label_start = input_index + 1;
        }
    }
    output[output_cursor++] = 0;
    *output_length = output_cursor;
    return NS_DNS_OK;
}

enum ns_dns_error ns_dns_build_query(uint8_t *output, size_t capacity,
                                     uint16_t transaction_id,
                                     const char *name, size_t name_length,
                                     size_t *output_length) {
    uint8_t wire_name[NS_DNS_MAX_WIRE_NAME_BYTES];
    size_t wire_length = 0;
    size_t total_length;
    enum ns_dns_error error;

    if (output == NULL || output_length == NULL) {
        return NS_DNS_BUFFER_TOO_SMALL;
    }
    if (capacity < NS_DNS_HEADER_BYTES) {
        return NS_DNS_BUFFER_TOO_SMALL;
    }
    error = encode_name(name, name_length, wire_name, &wire_length);
    if (error != NS_DNS_OK) {
        return error;
    }
    total_length = NS_DNS_HEADER_BYTES + wire_length + 4;
    if (total_length > capacity || total_length > NS_DNS_MAX_PACKET_BYTES) {
        return NS_DNS_BUFFER_TOO_SMALL;
    }
    {
        size_t index;
        for (index = 0; index < NS_DNS_HEADER_BYTES; ++index) {
            output[index] = 0;
        }
    }
    write_be16(output, transaction_id);
    write_be16(output + 2, 0x0100u); /* Standard query, RD=1. */
    write_be16(output + 4, 1);
    {
        size_t index;
        for (index = 0; index < wire_length; ++index) {
            output[NS_DNS_HEADER_BYTES + index] = wire_name[index];
        }
    }
    write_be16(output + NS_DNS_HEADER_BYTES + wire_length, DNS_TYPE_A);
    write_be16(output + NS_DNS_HEADER_BYTES + wire_length + 2, DNS_CLASS_IN);
    *output_length = total_length;
    return NS_DNS_OK;
}

/* Expand one possibly compressed DNS name, with strict bounds and backward pointers. */
static enum ns_dns_error decode_name(const uint8_t *packet, size_t packet_length,
                                     size_t *cursor,
                                     uint8_t output[NS_DNS_MAX_WIRE_NAME_BYTES],
                                     size_t *output_length,
                                     uint8_t name_offsets[NS_DNS_MAX_PACKET_BYTES]) {
    size_t position;
    size_t resume = DNS_NO_RESUME;
    size_t written = 0;
    size_t pointer_hops = 0;
    size_t steps = 0;

    if (packet == NULL || cursor == NULL || output == NULL || output_length == NULL
            || name_offsets == NULL) {
        return NS_DNS_TRUNCATED_NAME;
    }
    position = *cursor;
    while (steps++ <= packet_length) {
        uint8_t label_length;
        if (position >= packet_length) {
            return NS_DNS_TRUNCATED_NAME;
        }
        name_offsets[position] = 1;
        label_length = packet[position];
        if ((label_length & 0xc0u) == 0xc0u) {
            size_t target;
            if (position + 1 >= packet_length) {
                return NS_DNS_TRUNCATED_NAME;
            }
            target = ((size_t)(label_length & 0x3fu) << 8) | packet[position + 1];
            if (target >= position || target >= packet_length || !name_offsets[target]) {
                return NS_DNS_INVALID_COMPRESSION;
            }
            if (resume == DNS_NO_RESUME) {
                resume = position + 2;
            }
            if (++pointer_hops > DNS_POINTER_HOP_LIMIT) {
                return NS_DNS_INVALID_COMPRESSION;
            }
            position = target;
            continue;
        }
        if ((label_length & 0xc0u) != 0) {
            return NS_DNS_INVALID_COMPRESSION;
        }
        ++position;
        if (label_length == 0) {
            if (written >= NS_DNS_MAX_WIRE_NAME_BYTES) {
                return NS_DNS_TRUNCATED_NAME;
            }
            output[written++] = 0;
            *cursor = resume == DNS_NO_RESUME ? position : resume;
            *output_length = written;
            return NS_DNS_OK;
        }
        {
            size_t label_end = position + (size_t)label_length;
            size_t output_end = written + 1 + (size_t)label_length;
            size_t index;
            if (label_end < position || label_end > packet_length) {
                return NS_DNS_TRUNCATED_NAME;
            }
            if (output_end >= NS_DNS_MAX_WIRE_NAME_BYTES) {
                return NS_DNS_TRUNCATED_NAME;
            }
            output[written++] = label_length;
            for (index = 0; index < label_length; ++index) {
                output[written++] = packet[position + index];
            }
            position = label_end;
        }
    }
    return NS_DNS_INVALID_COMPRESSION;
}

enum ns_dns_error ns_dns_parse_response(const uint8_t *packet, size_t packet_length,
                                        uint16_t expected_transaction_id,
                                        const char *expected_name,
                                        size_t expected_name_length,
                                        uint8_t address_out[4]) {
    uint16_t flags;
    size_t answer_count;
    size_t authority_count;
    size_t additional_count;
    size_t total_records;
    size_t cursor = NS_DNS_HEADER_BYTES;
    uint8_t expected_wire[NS_DNS_MAX_WIRE_NAME_BYTES];
    uint8_t question_wire[NS_DNS_MAX_WIRE_NAME_BYTES];
    uint8_t name_offsets[NS_DNS_MAX_PACKET_BYTES] = {0};
    size_t expected_wire_length = 0;
    size_t question_wire_length = 0;
    enum ns_dns_error error;
    int found_address = 0;
    uint8_t selected_address[4] = {0, 0, 0, 0};

    if (packet == NULL || address_out == NULL) {
        return NS_DNS_PACKET_TOO_SHORT;
    }
    if (packet_length < NS_DNS_HEADER_BYTES) {
        return NS_DNS_PACKET_TOO_SHORT;
    }
    if (packet_length > NS_DNS_MAX_PACKET_BYTES) {
        return NS_DNS_PACKET_TOO_LARGE;
    }
    if (read_be16(packet) != expected_transaction_id) {
        return NS_DNS_TRANSACTION_MISMATCH;
    }
    flags = read_be16(packet + 2);
    if ((flags & 0x8000u) == 0) {
        return NS_DNS_NOT_RESPONSE;
    }
    if (((flags >> 11) & 0x0fu) != 0) {
        return NS_DNS_UNSUPPORTED_OPCODE;
    }
    if ((flags & 0x0200u) != 0) {
        return NS_DNS_TRUNCATED_RESPONSE;
    }
    if ((flags & 0x0040u) != 0) {
        return NS_DNS_INVALID_FLAGS;
    }
    if (read_be16(packet + 4) != 1) {
        return NS_DNS_INVALID_QUESTION_COUNT;
    }
    answer_count = read_be16(packet + 6);
    authority_count = read_be16(packet + 8);
    additional_count = read_be16(packet + 10);
    if (answer_count > NS_DNS_MAX_RECORDS
            || authority_count > NS_DNS_MAX_RECORDS - answer_count
            || additional_count > NS_DNS_MAX_RECORDS - answer_count - authority_count) {
        return NS_DNS_TOO_MANY_RECORDS;
    }
    total_records = answer_count + authority_count + additional_count;
    error = encode_name(expected_name, expected_name_length, expected_wire,
                        &expected_wire_length);
    if (error != NS_DNS_OK) {
        return error;
    }
    error = decode_name(packet, packet_length, &cursor, question_wire,
                        &question_wire_length, name_offsets);
    if (error != NS_DNS_OK) {
        return error;
    }
    if (!same_name(question_wire, question_wire_length,
                   expected_wire, expected_wire_length)) {
        return NS_DNS_QUESTION_MISMATCH;
    }
    if (cursor > packet_length || packet_length - cursor < 4) {
        return NS_DNS_TRUNCATED_RECORD;
    }
    if (read_be16(packet + cursor) != DNS_TYPE_A
            || read_be16(packet + cursor + 2) != DNS_CLASS_IN) {
        return NS_DNS_UNSUPPORTED_QUESTION;
    }
    cursor += 4;

    {
        size_t record_index;
        for (record_index = 0; record_index < total_records; ++record_index) {
            uint8_t owner[NS_DNS_MAX_WIRE_NAME_BYTES];
            size_t owner_length = 0;
            uint16_t record_type;
            uint16_t record_class;
            size_t data_length;
            size_t data_start;
            size_t data_end;
            error = decode_name(packet, packet_length, &cursor, owner, &owner_length,
                                name_offsets);
            if (error != NS_DNS_OK) {
                return error;
            }
            if (cursor > packet_length || packet_length - cursor < 10) {
                return NS_DNS_TRUNCATED_RECORD;
            }
            record_type = read_be16(packet + cursor);
            record_class = read_be16(packet + cursor + 2);
            data_length = read_be16(packet + cursor + 8);
            cursor += 10; /* TYPE, CLASS, TTL and RDLENGTH. */
            data_start = cursor;
            if (data_length > packet_length - data_start) {
                return NS_DNS_TRUNCATED_RECORD;
            }
            data_end = data_start + data_length;
            if (record_index < answer_count
                    && record_type == DNS_TYPE_A && record_class == DNS_CLASS_IN) {
                if (data_length != 4) {
                    return NS_DNS_INVALID_A_RECORD_LENGTH;
                }
                if (!found_address
                        && same_name(owner, owner_length,
                                     expected_wire, expected_wire_length)) {
                    size_t index;
                    for (index = 0; index < 4; ++index) {
                        selected_address[index] = packet[data_start + index];
                    }
                    found_address = 1;
                }
            }
            cursor = data_end;
        }
    }
    if (cursor != packet_length) {
        return NS_DNS_TRAILING_DATA;
    }
    switch (flags & 0x000fu) {
    case 0:
        if (!found_address) {
            return NS_DNS_NO_A_RECORD;
        }
        address_out[0] = selected_address[0];
        address_out[1] = selected_address[1];
        address_out[2] = selected_address[2];
        address_out[3] = selected_address[3];
        return NS_DNS_OK;
    case 2:
        return NS_DNS_SERVER_FAILURE;
    case 3:
        return NS_DNS_NAME_NOT_FOUND;
    default:
        return NS_DNS_UNSUPPORTED_RESPONSE_CODE;
    }
}

enum ns_dns_error ns_dns_read_query(const uint8_t *packet, size_t packet_length,
                                    uint16_t *transaction_id_out,
                                    char *name_out, size_t name_capacity,
                                    size_t *name_length_out,
                                    size_t *question_end_out) {
    size_t cursor = NS_DNS_HEADER_BYTES;
    size_t name_length = 0;
    size_t steps = 0;
    uint16_t flags;
    uint16_t qname_wire_length = 0;
    size_t qname_start = NS_DNS_HEADER_BYTES;

    if (packet == NULL || transaction_id_out == NULL || name_out == NULL
            || name_length_out == NULL || question_end_out == NULL
            || name_capacity < NS_DNS_MAX_NAME_BYTES + 1) {
        return NS_DNS_PACKET_TOO_SHORT;
    }
    if (packet_length < NS_DNS_HEADER_BYTES) {
        return NS_DNS_PACKET_TOO_SHORT;
    }
    if (packet_length > NS_DNS_MAX_PACKET_BYTES) {
        return NS_DNS_PACKET_TOO_LARGE;
    }
    flags = read_be16(packet + 2);
    if (flags != 0x0100u) {
        return NS_DNS_INVALID_FLAGS;
    }
    if (read_be16(packet + 4) != 1 || read_be16(packet + 6) != 0
            || read_be16(packet + 8) != 0 || read_be16(packet + 10) != 0) {
        return NS_DNS_INVALID_QUESTION_COUNT;
    }
    /* Queries sent by this library are uncompressed; reject pointer/reserved labels. */
    while (steps++ <= NS_DNS_MAX_WIRE_NAME_BYTES) {
        uint8_t label_length;
        size_t label_index;
        if (cursor >= packet_length) {
            return NS_DNS_TRUNCATED_NAME;
        }
        label_length = packet[cursor++];
        if ((label_length & 0xc0u) != 0) {
            return NS_DNS_INVALID_COMPRESSION;
        }
        if (label_length == 0) {
            if (name_length == 0 || name_length > NS_DNS_MAX_NAME_BYTES
                    || cursor > packet_length || packet_length - cursor < 4) {
                return NS_DNS_TRUNCATED_NAME;
            }
            break;
        }
        if (label_length > 63 || cursor > packet_length
                || (size_t)label_length > packet_length - cursor) {
            return NS_DNS_TRUNCATED_NAME;
        }
        if (name_length != 0) {
            if (name_length + 1 >= name_capacity) {
                return NS_DNS_INVALID_NAME;
            }
            name_out[name_length++] = '.';
        }
        if ((size_t)label_length > name_capacity - name_length - 1
                || name_length + (size_t)label_length > NS_DNS_MAX_NAME_BYTES) {
            return NS_DNS_INVALID_NAME;
        }
        for (label_index = 0; label_index < label_length; ++label_index) {
            uint8_t value = packet[cursor + label_index];
            if (!valid_label_byte(value)) {
                return NS_DNS_INVALID_NAME;
            }
            name_out[name_length++] = (char)value;
        }
        if (packet[cursor] == '-' || packet[cursor + label_length - 1] == '-') {
            return NS_DNS_INVALID_NAME;
        }
        cursor += label_length;
        qname_wire_length = (uint16_t)(cursor - qname_start);
    }
    if (steps > NS_DNS_MAX_WIRE_NAME_BYTES + 1 || qname_wire_length == 0) {
        return NS_DNS_INVALID_NAME;
    }
    if (cursor > packet_length || packet_length - cursor != 4
            || read_be16(packet + cursor) != DNS_TYPE_A
            || read_be16(packet + cursor + 2) != DNS_CLASS_IN) {
        return NS_DNS_UNSUPPORTED_QUESTION;
    }
    *transaction_id_out = read_be16(packet);
    *name_length_out = name_length;
    *question_end_out = packet_length;
    return NS_DNS_OK;
}
