#include "user_http_response.h"
#include "user_http_url.h"
#include "user_dns_resolver.h"
#include "user_tcp_syscalls.h"
#if defined(NORTHSTAR_HTTP_LITERAL_TEST)
static const char target[] = "http://192.0.2.2:8088/INDEX.HTM";
#elif defined(NORTHSTAR_HTTP_NXDOMAIN_TEST)
static const char target[] = "http://missing.northstar.test:8088/INDEX.HTM";
#elif defined(NORTHSTAR_HTTP_INVALID_TARGET_TEST)
static const char target[] = "http://bad..northstar.test:8088/INDEX.HTM";
#elif defined(NORTHSTAR_HTTP_TEST_404)
static const char target[] = "http://northstar.test:8088/MISSING.TXT";
#elif defined(NORTHSTAR_HTTP_TEST_EXTENSIONLESS)
static const char target[] = "http://northstar.test:8088/README";
#elif defined(NORTHSTAR_HTTP_TEST_NESTED)
static const char target[] = "http://northstar.test:8088/WEB/ASSETS/NOTE.TXT";
#elif defined(NORTHSTAR_HTTP_TEST_TRAVERSAL)
static const char target[] = "http://northstar.test:8088/WEB/../INDEX.HTM";
#elif defined(NORTHSTAR_HTTP_TEST_INVALID_83)
static const char target[] = "http://northstar.test:8088/TOOLONG99.TXT";
#elif defined(NORTHSTAR_HTTP_TEST_TOO_LARGE)
static const char target[] = "http://northstar.test:8088/LARGE.BIN";
#elif defined(NORTHSTAR_HTTP_TEST_BOUNDARY)
static const char target[] = "http://northstar.test:8088/BOUNDARY.BIN";
#else
static const char target[] = "http://northstar.test:8088/INDEX.HTM";
#endif
#if defined(NORTHSTAR_HTTP_TEST_404)
static const uint8_t expected_body[] = "Not Found\n";
#define EXPECTED_STATUS 404u
#elif defined(NORTHSTAR_HTTP_TEST_EXTENSIONLESS)
static const uint8_t expected_body[] = "Extensionless FAT16 root file.\n";
#define EXPECTED_STATUS 200u
#elif defined(NORTHSTAR_HTTP_TEST_NESTED)
static const uint8_t expected_body[] = "Nested file bytes from FAT16 WEB/ASSETS, not fallback.\n";
#define EXPECTED_STATUS 200u
#elif defined(NORTHSTAR_HTTP_TEST_TRAVERSAL) || defined(NORTHSTAR_HTTP_TEST_INVALID_83)
static const uint8_t expected_body[] = "Bad Request\n";
#define EXPECTED_STATUS 400u
#elif defined(NORTHSTAR_HTTP_TEST_TOO_LARGE)
static const uint8_t expected_body[] = "Payload Too Large\n";
#define EXPECTED_STATUS 413u
#elif defined(NORTHSTAR_HTTP_TEST_BOUNDARY)
#define EXPECTED_STATUS 200u
#elif !defined(NORTHSTAR_HTTP_TEST_BOUNDARY)
static const uint8_t expected_body[] = "FAT16 file bytes from disk, not fallback.\n";
#define EXPECTED_STATUS 200u
#endif
static uint8_t response_bytes[NS_HTTP_MAX_RESPONSE_BYTES];
static size_t text_length(const char *text) {
    size_t length = 0;
    while (text[length] != '\0') {
        ++length;
    }
    return length;
}
#if !defined(NORTHSTAR_HTTP_TEST_BOUNDARY)
static int bytes_equal(const uint8_t *left, const uint8_t *right, size_t length) {
    size_t index;
    for (index = 0; index < length; ++index) {
        if (left[index] != right[index]) {
            return 0;
        }
    }
    return 1;
}
#endif
static void write_text(const char *text) {
    (void)ns_tty_write(text, text_length(text));
}
static void write_u16(size_t value) {
    char digits[5];
    size_t count = 0;
    do {
        digits[count++] = (char)('0' + (value % 10u));
        value /= 10u;
    } while (value != 0u && count < sizeof(digits));
    while (count > 0u) {
        char digit = digits[--count];
        (void)ns_tty_write(&digit, 1u);
    }
}
static void write_u8(uint8_t value) {
    write_u16(value);
}
static void write_ipv4(const uint8_t address[4]) {
    size_t index;
    for (index = 0; index < 4u; ++index) {
        if (index != 0u) {
            write_text(".");
        }
        write_u8(address[index]);
    }
}
static __attribute__((noreturn)) void fail(const char *reason, long handle) {
    if (handle > 0) {
        (void)ns_tcp_close(handle);
    }
    write_text("NORTHSTAR_HTTP_GET_FAIL reason=");
    write_text(reason);
    write_text("\r\n");
    ns_process_exit(1);
}
static long receive_complete_response(long handle) {
    size_t length = 0;
    for (;;) {
        uint8_t overflow_byte;
        size_t remaining = sizeof(response_bytes) - length;
        long result;
        if (remaining == 0u) {
            result = ns_tcp_receive(handle, &overflow_byte, 1u);
            if (result < 0) {
                return result;
            }
            return result == 0 ? (long)length : NS_HTTP_PARSE_RESPONSE_TOO_LARGE;
        }
        {
            size_t capacity = remaining < 128u ? remaining : 128u;
            result = ns_tcp_receive(handle, response_bytes + length, capacity);
            if (result < 0 || (size_t)result > capacity) {
                return result < 0 ? result : NS_HTTP_PARSE_RESPONSE_TOO_LARGE;
            }
        }
        if (result < 0) {
            return result;
        }
        if (result == 0) {
            return (long)length;
        }
        length += (size_t)result;
    }
}
#if defined(NORTHSTAR_HTTP_NO_DNS_TEST) \
    || defined(NORTHSTAR_HTTP_NXDOMAIN_TEST) \
    || defined(NORTHSTAR_HTTP_INVALID_TARGET_TEST)
static __attribute__((noreturn)) void expected_failure(const char *reason,
                                                        const char *cleanup) {
    write_text("NORTHSTAR_HTTP_GET_EXPECTED_FAILURE reason=");
    write_text(reason);
    write_text(" ");
    write_text(cleanup);
    write_text("\r\n");
    ns_process_exit(0);
}
#endif
static int response_body_matches(const struct ns_http_response *parsed) {
#if defined(NORTHSTAR_HTTP_TEST_BOUNDARY)
    size_t index;
    if (parsed->body_length != NS_HTTP_MAX_BODY_BYTES) {
        return 0;
    }
    for (index = 0; index < parsed->body_length; ++index) {
        if (response_bytes[parsed->body_offset + index] != (uint8_t)index) {
            return 0;
        }
    }
    return 1;
#else
    return parsed->body_length == sizeof(expected_body) - 1u
        && bytes_equal(response_bytes + parsed->body_offset, expected_body,
                       sizeof(expected_body) - 1u);
#endif
}
__attribute__((section(".text.entry"), noreturn))
void user_entry(void) {
    struct ns_http_url url;
    struct ns_http_response parsed;
    uint8_t address[4] = {0, 0, 0, 0};
    uint8_t request[NS_HTTP_MAX_REQUEST_BYTES];
    long socket_handle = -1;
    long request_length;
    long result;
    write_text("NORTHSTAR_HTTP_GET_START url=");
    write_text(target);
    write_text("\r\n");
    result = ns_http_parse_url(target, &url);
    if (result < 0) {
#if defined(NORTHSTAR_HTTP_INVALID_TARGET_TEST)
        expected_failure("invalid_target", "dns_open=0 tcp_open=0");
#else
        fail("url", -1);
#endif
    }
    if (url.is_ipv4_literal) {
        address[0] = (uint8_t)(url.ipv4_address >> 24);
        address[1] = (uint8_t)(url.ipv4_address >> 16);
        address[2] = (uint8_t)(url.ipv4_address >> 8);
        address[3] = (uint8_t)url.ipv4_address;
    } else {
        result = ns_tcp_syscall0(25);
        if (result != 0) {
            fail("dhcp", -1);
        }
        write_text("NORTHSTAR_HTTP_GET_DHCP_OK syscall=25 lease_snapshot=ready\r\n");
        result = ns_dns_resolve_a(url.host, address);
        if (result < 0) {
#if defined(NORTHSTAR_HTTP_NO_DNS_TEST)
            if (result == -6) {
                expected_failure("dns_no_server", "udp_open=0 tcp_open=0");
            }
#elif defined(NORTHSTAR_HTTP_NXDOMAIN_TEST)
            if (result == -68) {
                expected_failure("nxdomain", "udp_closed=1 tcp_open=0");
            }
#endif
            fail("dns", -1);
        }
        write_text("NORTHSTAR_HTTP_GET_RESOLVED host=");
        write_text(url.host);
        write_text(" address=");
        write_ipv4(address);
        write_text(" source=dhcp_dns_snapshot\r\n");
    }
    request_length = ns_http_build_get_request(&url, request, sizeof(request));
    if (request_length <= 0) {
        fail("request", -1);
    }
    write_text("NORTHSTAR_HTTP_GET_REQUEST bytes=");
    write_u8((uint8_t)request_length);
    write_text(" host=");
    write_text(url.host);
    write_text(" path=");
    write_text(url.path);
    write_text("\r\n");
    socket_handle = ns_tcp_connect(((uint32_t)address[0] << 24)
                                 | ((uint32_t)address[1] << 16)
                                 | ((uint32_t)address[2] << 8)
                                 | (uint32_t)address[3], url.port);
    if (socket_handle <= 0) {
        fail("connect", -1);
    }
    result = ns_tcp_send(socket_handle, request, (size_t)request_length);
    if (result != request_length) {
        fail("send", socket_handle);
    }
    result = receive_complete_response(socket_handle);
    if (result <= 0) {
        fail("receive", socket_handle);
    }
    if (ns_tcp_close(socket_handle) != 0) {
        fail("close", -1);
    }
    socket_handle = -1;
    if (ns_http_parse_response(response_bytes, (size_t)result, &parsed) != NS_HTTP_PARSE_OK) {
        fail("response", socket_handle);
    }
    if (parsed.status_code != EXPECTED_STATUS || !response_body_matches(&parsed)) {
        fail("status_or_body", socket_handle);
    }
#if defined(NORTHSTAR_HTTP_TEST_404) || defined(NORTHSTAR_HTTP_TEST_TRAVERSAL) \
    || defined(NORTHSTAR_HTTP_TEST_INVALID_83) || defined(NORTHSTAR_HTTP_TEST_TOO_LARGE) \
    || defined(NORTHSTAR_HTTP_TEST_BOUNDARY) || defined(NORTHSTAR_HTTP_TEST_EXTENSIONLESS) \
    || defined(NORTHSTAR_HTTP_TEST_NESTED)
    write_text("NORTHSTAR_HTTP_GET_RESPONSE_CHECK status=");
    write_u16(parsed.status_code);
    write_text(" content_length=");
    write_u16(parsed.body_length);
    write_text(" body_exact=1\r\n");
#else
    write_text("NORTHSTAR_HTTP_GET_SUCCESS status=200 content_length=");
    write_u16(parsed.body_length);
    write_text(" body=");
    (void)ns_tty_write(response_bytes + parsed.body_offset, parsed.body_length);
    write_text("\r\n");
#endif
    ns_process_exit(0);
}
