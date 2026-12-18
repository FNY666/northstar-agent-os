#include "user_http_response.h"
#include "user_http_url.h"
#include "user_dns_resolver.h"
#include "user_tcp_syscalls.h"

#define NS_HTTP_COMMAND_MAX_URL_BYTES 128u

static uint8_t response_bytes[NS_HTTP_MAX_RESPONSE_BYTES];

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

static void write_decimal(size_t value) {
    char digits[10];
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

static void write_ipv4(const uint8_t address[4]) {
    size_t index;
    for (index = 0; index < 4u; ++index) {
        if (index != 0u) {
            write_text(".");
        }
        write_decimal(address[index]);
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

__attribute__((section(".text.entry"), noreturn))
void user_entry(const char *arguments, size_t argument_length) {
    char target[NS_HTTP_COMMAND_MAX_URL_BYTES + 1u];
    struct ns_http_url url;
    struct ns_http_response parsed;
    uint8_t address[4] = {0, 0, 0, 0};
    uint8_t request[NS_HTTP_MAX_REQUEST_BYTES];
    long socket_handle = -1;
    long request_length;
    long result;
    size_t index;

    if (arguments == NULL || argument_length == 0u
        || argument_length > NS_HTTP_COMMAND_MAX_URL_BYTES) {
        fail("usage", -1);
    }
    for (index = 0; index < argument_length; ++index) {
        unsigned char byte = (unsigned char)arguments[index];
        if (byte < 0x21u || byte > 0x7eu) {
            fail("url", -1);
        }
        target[index] = (char)byte;
    }
    target[argument_length] = '\0';

    write_text("NORTHSTAR_HTTP_GET_START url=");
    write_text(target);
    write_text("\r\n");
    result = ns_http_parse_url(target, &url);
    if (result < 0) {
        fail("url", -1);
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
    write_decimal((size_t)request_length);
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
        fail("response", -1);
    }

    write_text("HTTP status=");
    write_decimal(parsed.status_code);
    write_text(" content-length=");
    write_decimal(parsed.body_length);
    write_text("\r\n");
    if (parsed.body_length != 0u) {
        (void)ns_tty_write(response_bytes + parsed.body_offset, parsed.body_length);
    }
    write_text("\r\n");
    write_text("NORTHSTAR_HTTP_GET_SUCCESS status=");
    write_decimal(parsed.status_code);
    write_text(" content_length=");
    write_decimal(parsed.body_length);
    write_text("\r\n");
    ns_process_exit(0);
}
