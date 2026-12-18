#include "user_http_response.h"

#include <stdio.h>
#include <string.h>

static unsigned cases_run;
static const uint8_t oversized_header_prefix[] = "HTTP/1.0 200 OK\r\nX-Fill: ";
static const uint8_t oversized_body_prefix[] =
    "HTTP/1.0 200 OK\r\nContent-Length: 4097\r\n\r\n";

static int expect_error(const char *name, const uint8_t *input, size_t length, int expected) {
    struct ns_http_response parsed = {0};
    int actual = ns_http_parse_response(input, length, &parsed);
    ++cases_run;
    if (actual != expected) {
        fprintf(stderr, "FAIL %s: expected %d, got %d\n", name, expected, actual);
        return 1;
    }
    return 0;
}

static int expect_success(const char *name, const uint8_t *input, size_t length,
                          unsigned status, const char *body, size_t body_length) {
    struct ns_http_response parsed = {0};
    int actual = ns_http_parse_response(input, length, &parsed);
    ++cases_run;
    if (actual != NS_HTTP_PARSE_OK || parsed.status_code != status ||
        parsed.body_length != body_length ||
        memcmp(input + parsed.body_offset, body, body_length) != 0) {
        fprintf(stderr, "FAIL %s: result=%d status=%u body_length=%zu\n",
                name, actual, parsed.status_code, parsed.body_length);
        return 1;
    }
    return 0;
}

int main(void) {
    static const uint8_t valid[] =
        "HTTP/1.0 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello";
    static const uint8_t not_found[] =
        "HTTP/1.0 404 Missing\r\nContent-Length: 0\r\n\r\n";
    static const uint8_t bad_version[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    static const uint8_t lowercase_version[] =
        "http/1.0 200 OK\r\nContent-Length: 0\r\n\r\n";
    static const uint8_t bad_status[] =
        "HTTP/1.0 20x OK\r\nContent-Length: 0\r\n\r\n";
    static const uint8_t bad_header[] =
        "HTTP/1.0 200 OK\r\nContent-Length 5\r\n\r\nhello";
    static const uint8_t missing_length[] =
        "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nhello";
    static const uint8_t duplicate_length[] =
        "HTTP/1.0 200 OK\r\nContent-Length: 5\r\ncontent-length: 5\r\n\r\nhello";
    static const uint8_t invalid_length[] =
        "HTTP/1.0 200 OK\r\nContent-Length: five\r\n\r\nhello";
    static const uint8_t transfer_encoding[] =
        "HTTP/1.0 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n";
    static const uint8_t truncated[] =
        "HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhell";
    static const uint8_t extra_body[] =
        "HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhellox";
    static const uint8_t lf_only[] =
        "HTTP/1.0 200 OK\nContent-Length: 0\n\n";
    uint8_t oversized_header[400];
    uint8_t oversized_body[sizeof(oversized_body_prefix) - 1u + NS_HTTP_MAX_BODY_BYTES + 1u];
    uint8_t oversized_response[NS_HTTP_MAX_RESPONSE_BYTES + 1u];
    uint8_t boundary_response[NS_HTTP_MAX_RESPONSE_BYTES];
    uint8_t boundary_body[NS_HTTP_MAX_BODY_BYTES];
    static const uint8_t boundary_status[] = "HTTP/1.0 200 OK\r\n";
    static const uint8_t boundary_length[] = "Content-Length: 4096\r\n";
    static const uint8_t boundary_fill[] = "X-Fill: ";
    static const uint8_t crlf[] = "\r\n";
    size_t length;
    size_t header_length;
    size_t index;
    int failures = 0;

    failures += expect_success("valid 200", valid, sizeof(valid) - 1u, 200u,
                               "hello", 5u);
    failures += expect_success("valid non-200 is parsed", not_found,
                               sizeof(not_found) - 1u, 404u, "", 0u);
    failures += expect_error("HTTP/1.1 rejected", bad_version,
                             sizeof(bad_version) - 1u, NS_HTTP_PARSE_BAD_STATUS);
    failures += expect_error("HTTP version case rejected", lowercase_version,
                             sizeof(lowercase_version) - 1u, NS_HTTP_PARSE_BAD_STATUS);
    failures += expect_error("malformed status rejected", bad_status,
                             sizeof(bad_status) - 1u, NS_HTTP_PARSE_BAD_STATUS);
    failures += expect_error("malformed header rejected", bad_header,
                             sizeof(bad_header) - 1u, NS_HTTP_PARSE_BAD_HEADERS);
    failures += expect_error("missing Content-Length rejected", missing_length,
                             sizeof(missing_length) - 1u,
                             NS_HTTP_PARSE_MISSING_CONTENT_LENGTH);
    failures += expect_error("duplicate Content-Length rejected", duplicate_length,
                             sizeof(duplicate_length) - 1u,
                             NS_HTTP_PARSE_DUPLICATE_CONTENT_LENGTH);
    failures += expect_error("non-decimal Content-Length rejected", invalid_length,
                             sizeof(invalid_length) - 1u,
                             NS_HTTP_PARSE_INVALID_CONTENT_LENGTH);
    failures += expect_error("Transfer-Encoding rejected", transfer_encoding,
                             sizeof(transfer_encoding) - 1u,
                             NS_HTTP_PARSE_TRANSFER_ENCODING);
    failures += expect_error("truncated body rejected", truncated,
                             sizeof(truncated) - 1u, NS_HTTP_PARSE_TRUNCATED_BODY);
    failures += expect_error("extra body bytes rejected", extra_body,
                             sizeof(extra_body) - 1u, NS_HTTP_PARSE_EXTRA_BODY);
    failures += expect_error("bare LF rejected", lf_only, sizeof(lf_only) - 1u,
                             NS_HTTP_PARSE_BAD_HEADERS);

    memcpy(oversized_header, oversized_header_prefix,
           sizeof(oversized_header_prefix) - 1u);
    length = sizeof(oversized_header_prefix) - 1u;
    while (length < 300u) {
        oversized_header[length++] = (uint8_t)'a';
    }
    failures += expect_error("oversized header rejected", oversized_header, length,
                             NS_HTTP_PARSE_HEADER_TOO_LARGE);

    length = 0;
    memcpy(oversized_body + length, oversized_body_prefix,
           sizeof(oversized_body_prefix) - 1u);
    length += sizeof(oversized_body_prefix) - 1u;
    memset(oversized_body + length, 'b', NS_HTTP_MAX_BODY_BYTES + 1u);
    length += NS_HTTP_MAX_BODY_BYTES + 1u;
    failures += expect_error("oversized body rejected", oversized_body, length,
                             NS_HTTP_PARSE_BODY_TOO_LARGE);

    header_length = 0;
    memcpy(boundary_response + header_length, boundary_status,
           sizeof(boundary_status) - 1u);
    header_length += sizeof(boundary_status) - 1u;
    memcpy(boundary_response + header_length, boundary_length,
           sizeof(boundary_length) - 1u);
    header_length += sizeof(boundary_length) - 1u;
    memcpy(boundary_response + header_length, boundary_fill,
           sizeof(boundary_fill) - 1u);
    header_length += sizeof(boundary_fill) - 1u;
    memset(boundary_response + header_length, 'a',
           NS_HTTP_MAX_HEADER_BYTES - header_length - 4u);
    header_length = NS_HTTP_MAX_HEADER_BYTES - 4u;
    memcpy(boundary_response + header_length, crlf, sizeof(crlf) - 1u);
    header_length += sizeof(crlf) - 1u;
    memcpy(boundary_response + header_length, crlf, sizeof(crlf) - 1u);
    header_length += sizeof(crlf) - 1u;
    for (index = 0; index < sizeof(boundary_body); ++index) {
        boundary_body[index] = (uint8_t)index;
    }
    memcpy(boundary_response + header_length, boundary_body, sizeof(boundary_body));
    length = header_length + sizeof(boundary_body);
    failures += expect_success("maximum header, body and response boundaries",
                               boundary_response, length, 200u,
                               (const char *)boundary_body, sizeof(boundary_body));

    memset(oversized_response, 'x', sizeof(oversized_response));
    failures += expect_error("oversized response rejected", oversized_response,
                             sizeof(oversized_response),
                             NS_HTTP_PARSE_RESPONSE_TOO_LARGE);

    if (failures != 0) {
        return 1;
    }
    printf("NORTHSTAR_HTTP_PARSE_TESTS_OK cases=%u\n", cases_run);
    return 0;
}
