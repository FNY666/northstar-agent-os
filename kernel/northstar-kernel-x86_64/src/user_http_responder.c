#include "user_tcp_syscalls.h"

#define HTTP_PORT 8088u

static const uint8_t expected_request[] =
    "GET /northstar HTTP/1.0\r\n"
#ifdef NORTHSTAR_HTTP_LITERAL_TEST
    "Host: 192.0.2.2:8088\r\n"
#else
    "Host: northstar.test:8088\r\n"
#endif
    "Connection: close\r\n"
    "\r\n";
static const uint8_t response[] =
    "HTTP/1.0 200 OK\r\n"
    "Content-Length: 22\r\n"
    "Content-Type: text/plain\r\n"
    "Connection: close\r\n"
    "\r\n"
    "Northstar says hello.\n";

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

static int bytes_equal(const uint8_t *left, const uint8_t *right, size_t length) {
    size_t index;
    for (index = 0; index < length; ++index) {
        if (left[index] != right[index]) {
            return 0;
        }
    }
    return 1;
}

static long listener_handle = -1;
static long socket_handle = -1;

static __attribute__((noreturn)) void fail(const char *reason) {
    if (socket_handle > 0) {
        (void)ns_tcp_close(socket_handle);
    }
    if (listener_handle > 0) {
        (void)ns_tcp_close_listener(listener_handle);
    }
    write_text("NORTHSTAR_HTTP_SERVER_FAIL reason=");
    write_text(reason);
    write_text("\r\n");
    ns_process_exit(1);
}

__attribute__((section(".text.entry"), noreturn))
void user_entry(void) {
    uint8_t request[256];
    long result;

    write_text("NORTHSTAR_HTTP_SERVER_START port=8088\r\n");
    listener_handle = ns_tcp_bind(0u, HTTP_PORT);
    if (listener_handle <= 0) {
        fail("bind");
    }
    if (ns_tcp_listen(listener_handle, 1u) != 0) {
        fail("listen");
    }
    write_text("NORTHSTAR_HTTP_SERVER_READY port=8088\r\n");

    socket_handle = ns_tcp_accept(listener_handle);
    if (socket_handle <= 0) {
        fail("accept");
    }
    result = ns_tcp_receive(socket_handle, request, sizeof(request));
    if (result != (long)(sizeof(expected_request) - 1u) ||
        !bytes_equal(request, expected_request, sizeof(expected_request) - 1u)) {
        fail("request");
    }
    if (ns_tcp_send(socket_handle, response, sizeof(response) - 1u) !=
        (long)(sizeof(response) - 1u)) {
        fail("send");
    }
    if (ns_tcp_close(socket_handle) != 0) {
        socket_handle = -1;
        fail("socket_close");
    }
    socket_handle = -1;
    if (ns_tcp_close_listener(listener_handle) != 0) {
        listener_handle = -1;
        fail("listener_close");
    }
    listener_handle = -1;

    write_text("NORTHSTAR_HTTP_SERVER_SUCCESS cpl3_os_root=1 get_request_verified=1 response_status=200 content_length=22 close=1\r\n");
    ns_process_exit(0);
}
