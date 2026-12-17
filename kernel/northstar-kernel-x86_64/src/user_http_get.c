#include "user_http_response.h"
#include "user_http_url.h"
#include "user_dns_resolver.h"
#include "user_tcp_syscalls.h"
#if defined(NORTHSTAR_HTTP_LITERAL_TEST)
static const char target[] = "http://192.0.2.2:8088/northstar";
#elif defined(NORTHSTAR_HTTP_NXDOMAIN_TEST)
static const char target[] = "http://missing.northstar.test:8088/northstar";
#elif defined(NORTHSTAR_HTTP_INVALID_TARGET_TEST)
static const char target[] = "http://bad..northstar.test:8088/northstar";
#else
static const char target[] = "http://northstar.test:8088/northstar";
#endif
static const uint8_t expected_body[] = "Northstar says hello.\n";
static uint8_t response_bytes[NS_HTTP_MAX_RESPONSE_BYTES];
static size_t text_length(const char *text) {
    size_t length = 0;
    while (text[length] != '\0') {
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
static void write_text(const char *text) {
    (void)ns_tty_write(text, text_length(text));
}
static void write_u8(uint8_t value) {
    char digits[3];
    size_t count = 0;
    do {
        digits[count++] = (char)('0' + (value % 10u));
        value = (uint8_t)(value / 10u);
    } while (value != 0u && count < sizeof(digits));
    while (count > 0u) {
        char digit = digits[--count];
        (void)ns_tty_write(&digit, 1u);
    }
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
    result = ns_tcp_receive(socket_handle, response_bytes, sizeof(response_bytes));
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
    if (parsed.status_code != 200u) {
        fail("status", socket_handle);
    }
    if (parsed.body_length != sizeof(expected_body) - 1u
            || !bytes_equal(response_bytes + parsed.body_offset, expected_body,
                            sizeof(expected_body) - 1u)) {
        fail("body", socket_handle);
    }
    write_text("NORTHSTAR_HTTP_GET_SUCCESS status=200 content_length=22 body=");
    (void)ns_tty_write(response_bytes + parsed.body_offset, parsed.body_length);
    write_text("\r\n");
    ns_process_exit(0);
}
