#include "user_http_response.h"
#include "user_tcp_syscalls.h"

static const char request[] =
    "GET /northstar HTTP/1.0\r\n"
    "Host: 192.0.2.2\r\n"
    "Connection: close\r\n"
    "\r\n";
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
void user_entry(void) {
    struct ns_http_response parsed;
    long socket_handle;
    long result;

    write_text("NORTHSTAR_HTTP_GET_START host=192.0.2.2 port=8088 path=/northstar\r\n");
    socket_handle = ns_tcp_connect(0xc0000202u, 8088u);
    if (socket_handle <= 0) {
        fail("connect", -1);
    }

    result = ns_tcp_send(socket_handle, request, sizeof(request) - 1u);
    if (result != (long)(sizeof(request) - 1u)) {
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
    if (parsed.body_length != sizeof(expected_body) - 1u ||
        !bytes_equal(response_bytes + parsed.body_offset, expected_body,
                     sizeof(expected_body) - 1u)) {
        fail("body", socket_handle);
    }

    write_text("NORTHSTAR_HTTP_GET_SUCCESS status=200 content_length=22 body=");
    (void)ns_tty_write(response_bytes + parsed.body_offset, parsed.body_length);
    write_text("\r\n");
    ns_process_exit(0);
}
