#ifndef NORTHSTAR_USER_HTTP_RESPONSE_H
#define NORTHSTAR_USER_HTTP_RESPONSE_H

#include <stddef.h>
#include <stdint.h>

#define NS_HTTP_MAX_RESPONSE_BYTES 4352u
#define NS_HTTP_MAX_HEADER_BYTES 256u
#define NS_HTTP_MAX_BODY_BYTES 4096u

enum ns_http_parse_result {
    NS_HTTP_PARSE_OK = 0,
    NS_HTTP_PARSE_BAD_STATUS = -1,
    NS_HTTP_PARSE_BAD_HEADERS = -2,
    NS_HTTP_PARSE_MISSING_CONTENT_LENGTH = -3,
    NS_HTTP_PARSE_DUPLICATE_CONTENT_LENGTH = -4,
    NS_HTTP_PARSE_INVALID_CONTENT_LENGTH = -5,
    NS_HTTP_PARSE_HEADER_TOO_LARGE = -6,
    NS_HTTP_PARSE_BODY_TOO_LARGE = -7,
    NS_HTTP_PARSE_TRUNCATED_BODY = -8,
    NS_HTTP_PARSE_EXTRA_BODY = -9,
    NS_HTTP_PARSE_TRANSFER_ENCODING = -10,
    NS_HTTP_PARSE_RESPONSE_TOO_LARGE = -11,
};

struct ns_http_response {
    unsigned status_code;
    size_t header_bytes;
    size_t body_offset;
    size_t body_length;
};

/* Parses one complete HTTP/1.0 response, framed by exactly one Content-Length. */
int ns_http_parse_response(const uint8_t *bytes, size_t length,
                           struct ns_http_response *response);

#endif
