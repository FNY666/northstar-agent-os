#include "user_http_response.h"

#define NS_SIZE_MAX ((size_t)-1)

static int byte_equal_ci(uint8_t byte, char expected) {
    if (byte >= (uint8_t)'A' && byte <= (uint8_t)'Z') {
        byte = (uint8_t)(byte + ((uint8_t)'a' - (uint8_t)'A'));
    }
    if (expected >= 'A' && expected <= 'Z') {
        expected = (char)(expected + ('a' - 'A'));
    }
    return byte == (uint8_t)expected;
}

static int span_equal_ci(const uint8_t *bytes, size_t length, const char *text) {
    size_t index = 0;
    while (text[index] != '\0') {
        if (index >= length || !byte_equal_ci(bytes[index], text[index])) {
            return 0;
        }
        ++index;
    }
    return index == length;
}

static int span_equal(const uint8_t *bytes, size_t length, const char *text) {
    size_t index = 0;
    while (text[index] != '\0') {
        if (index >= length || bytes[index] != (uint8_t)text[index]) {
            return 0;
        }
        ++index;
    }
    return index == length;
}

static size_t find_crlf(const uint8_t *bytes, size_t start, size_t limit) {
    size_t index;
    for (index = start; index + 1 < limit; ++index) {
        if (bytes[index] == '\r' && bytes[index + 1] == '\n') {
            return index;
        }
    }
    return NS_SIZE_MAX;
}

static int is_token_byte(uint8_t byte) {
    if ((byte >= (uint8_t)'a' && byte <= (uint8_t)'z') ||
        (byte >= (uint8_t)'A' && byte <= (uint8_t)'Z') ||
        (byte >= (uint8_t)'0' && byte <= (uint8_t)'9')) {
        return 1;
    }
    switch (byte) {
    case '!': case '#': case '$': case '%': case '&': case '\'': case '*':
    case '+': case '-': case '.': case '^': case '_': case '`': case '|':
    case '~':
        return 1;
    default:
        return 0;
    }
}

static int parse_decimal(const uint8_t *bytes, size_t length, size_t *value) {
    size_t index;
    size_t parsed = 0;
    if (length == 0) {
        return 0;
    }
    for (index = 0; index < length; ++index) {
        size_t digit;
        if (bytes[index] < (uint8_t)'0' || bytes[index] > (uint8_t)'9') {
            return 0;
        }
        digit = (size_t)(bytes[index] - (uint8_t)'0');
        if (parsed > (NS_SIZE_MAX - digit) / 10u) {
            return 0;
        }
        parsed = parsed * 10u + digit;
        if (parsed > NS_HTTP_MAX_BODY_BYTES) {
            return -1;
        }
    }
    *value = parsed;
    return 1;
}

int ns_http_parse_response(const uint8_t *bytes, size_t length,
                           struct ns_http_response *response) {
    static const uint8_t delimiter[4] = {'\r', '\n', '\r', '\n'};
    size_t header_end = NS_SIZE_MAX;
    size_t search_end;
    size_t index;
    size_t status_line_end;
    size_t cursor;
    size_t content_length = 0;
    int saw_content_length = 0;
    int saw_transfer_encoding = 0;
    unsigned status_code;

    if (bytes == NULL || response == NULL) {
        return NS_HTTP_PARSE_BAD_HEADERS;
    }
    if (length > NS_HTTP_MAX_RESPONSE_BYTES) {
        return NS_HTTP_PARSE_RESPONSE_TOO_LARGE;
    }

    search_end = length < NS_HTTP_MAX_HEADER_BYTES ? length : NS_HTTP_MAX_HEADER_BYTES;
    if (search_end >= sizeof(delimiter)) {
        for (index = 0; index + sizeof(delimiter) <= search_end; ++index) {
            if (bytes[index] == delimiter[0] && bytes[index + 1] == delimiter[1] &&
                bytes[index + 2] == delimiter[2] && bytes[index + 3] == delimiter[3]) {
                header_end = index + sizeof(delimiter);
                break;
            }
        }
    }
    if (header_end == NS_SIZE_MAX) {
        return length >= NS_HTTP_MAX_HEADER_BYTES ? NS_HTTP_PARSE_HEADER_TOO_LARGE
                                                   : NS_HTTP_PARSE_BAD_HEADERS;
    }

    status_line_end = find_crlf(bytes, 0, header_end - 2u);
    if (status_line_end == NS_SIZE_MAX || status_line_end < 12u ||
        !span_equal(bytes, 8u, "HTTP/1.0") || bytes[8] != (uint8_t)' ' ||
        bytes[9] < (uint8_t)'0' || bytes[9] > (uint8_t)'9' ||
        bytes[10] < (uint8_t)'0' || bytes[10] > (uint8_t)'9' ||
        bytes[11] < (uint8_t)'0' || bytes[11] > (uint8_t)'9' ||
        (status_line_end > 12u && bytes[12] != (uint8_t)' ')) {
        return NS_HTTP_PARSE_BAD_STATUS;
    }
    for (index = 0; index < status_line_end; ++index) {
        if (bytes[index] < 0x20u || bytes[index] == 0x7fu) {
            return NS_HTTP_PARSE_BAD_STATUS;
        }
    }
    status_code = (unsigned)(bytes[9] - (uint8_t)'0') * 100u +
                  (unsigned)(bytes[10] - (uint8_t)'0') * 10u +
                  (unsigned)(bytes[11] - (uint8_t)'0');
    if (status_code < 100u || status_code > 599u) {
        return NS_HTTP_PARSE_BAD_STATUS;
    }

    cursor = status_line_end + 2u;
    while (cursor < header_end - 2u) {
        size_t line_end = find_crlf(bytes, cursor, header_end - 2u);
        size_t colon = NS_SIZE_MAX;
        size_t value_start;
        size_t value_end;
        size_t name_length;

        if (line_end == NS_SIZE_MAX || line_end == cursor) {
            return NS_HTTP_PARSE_BAD_HEADERS;
        }
        for (index = cursor; index < line_end; ++index) {
            if (bytes[index] == (uint8_t)':') {
                colon = index;
                break;
            }
            if (!is_token_byte(bytes[index])) {
                return NS_HTTP_PARSE_BAD_HEADERS;
            }
        }
        if (colon == NS_SIZE_MAX || colon == cursor) {
            return NS_HTTP_PARSE_BAD_HEADERS;
        }
        name_length = colon - cursor;
        value_start = colon + 1u;
        value_end = line_end;
        while (value_start < value_end &&
               (bytes[value_start] == (uint8_t)' ' || bytes[value_start] == (uint8_t)'\t')) {
            ++value_start;
        }
        while (value_end > value_start &&
               (bytes[value_end - 1u] == (uint8_t)' ' || bytes[value_end - 1u] == (uint8_t)'\t')) {
            --value_end;
        }
        for (index = value_start; index < value_end; ++index) {
            if ((bytes[index] < 0x20u && bytes[index] != (uint8_t)'\t') ||
                bytes[index] == 0x7fu) {
                return NS_HTTP_PARSE_BAD_HEADERS;
            }
        }
        if (span_equal_ci(bytes + cursor, name_length, "Content-Length")) {
            int parsed;
            if (saw_content_length) {
                return NS_HTTP_PARSE_DUPLICATE_CONTENT_LENGTH;
            }
            saw_content_length = 1;
            parsed = parse_decimal(bytes + value_start, value_end - value_start,
                                   &content_length);
            if (parsed == 0) {
                return NS_HTTP_PARSE_INVALID_CONTENT_LENGTH;
            }
            if (parsed < 0) {
                return NS_HTTP_PARSE_BODY_TOO_LARGE;
            }
        } else if (span_equal_ci(bytes + cursor, name_length, "Transfer-Encoding")) {
            saw_transfer_encoding = 1;
        }
        cursor = line_end + 2u;
    }

    if (saw_transfer_encoding) {
        return NS_HTTP_PARSE_TRANSFER_ENCODING;
    }
    if (!saw_content_length) {
        return NS_HTTP_PARSE_MISSING_CONTENT_LENGTH;
    }
    if (content_length > length - header_end) {
        return NS_HTTP_PARSE_TRUNCATED_BODY;
    }
    if (content_length < length - header_end) {
        return NS_HTTP_PARSE_EXTRA_BODY;
    }

    response->status_code = status_code;
    response->header_bytes = header_end;
    response->body_offset = header_end;
    response->body_length = content_length;
    return NS_HTTP_PARSE_OK;
}
