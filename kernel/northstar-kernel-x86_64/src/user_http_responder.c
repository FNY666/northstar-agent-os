#include "user_http_response.h"
#include "user_tcp_syscalls.h"

#define HTTP_PORT 8088u
#define REQUEST_CAPACITY 256u
#define FAT16_MAX_PATH_BYTES 51u
#define FAT16_MAX_PATH_COMPONENTS 4u
#ifndef NORTHSTAR_HTTP_MAX_REQUESTS
#define NORTHSTAR_HTTP_MAX_REQUESTS 5u
#endif
#if NORTHSTAR_HTTP_MAX_REQUESTS < 1 || NORTHSTAR_HTTP_MAX_REQUESTS > 5
#error "NORTHSTAR_HTTP_MAX_REQUESTS must be between 1 and 5"
#endif

#ifdef NORTHSTAR_HTTP_LITERAL_TEST
static const uint8_t expected_host[] = "Host: 192.0.2.2:8088\r\n";
#else
static const uint8_t expected_host[] = "Host: northstar.test:8088\r\n";
#endif
static const uint8_t request_tail[] = "Connection: close\r\n\r\n";
static const uint8_t body_not_found[] = "Not Found\n";
static const uint8_t body_bad_request[] = "Bad Request\n";
static const uint8_t body_too_large[] = "Payload Too Large\n";
static const uint8_t body_server_error[] = "Server Error\n";
static uint8_t file_bytes[NS_HTTP_MAX_BODY_BYTES];
static uint8_t response[NS_HTTP_MAX_RESPONSE_BYTES];

static size_t text_length(const char *text) {
    size_t length = 0;
    while (text[length] != '\0') {
        ++length;
    }
    return length;
}

static int path_is_nested(const char *path) {
    size_t index;
    for (index = 0; path[index] != '\0'; ++index) {
        if (path[index] == '/') {
            return 1;
        }
    }
    return 0;
}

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

static int bytes_equal(const uint8_t *left, const uint8_t *right, size_t length) {
    size_t index;
    for (index = 0; index < length; ++index) {
        if (left[index] != right[index]) {
            return 0;
        }
    }
    return 1;
}

static int starts_with(const uint8_t *bytes, size_t length,
                       const uint8_t *prefix, size_t prefix_length) {
    return length >= prefix_length && bytes_equal(bytes, prefix, prefix_length);
}

static int short_name_char(uint8_t value) {
    return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z')
        || (value >= '0' && value <= '9') || value == '_' || value == '-';
}

static int valid_short_component(const uint8_t *component, size_t length) {
    size_t index;
    size_t base_length = 0;
    size_t extension_length = 0;
    int after_dot = 0;
    int saw_dot = 0;
    if (length == 0u || length > 12u) {
        return 0;
    }
    for (index = 0; index < length; ++index) {
        uint8_t value = component[index];
        if (value == '.' && !saw_dot) {
            if (base_length == 0u) {
                return 0;
            }
            saw_dot = 1;
            after_dot = 1;
            continue;
        }
        if (!short_name_char(value)) {
            return 0;
        }
        if (after_dot) {
            if (++extension_length > 3u) {
                return 0;
            }
        } else if (++base_length > 8u) {
            return 0;
        }
    }
    if (base_length == 0u || (saw_dot && extension_length == 0u)) {
        return 0;
    }
    return 1;
}

/* Strip the URL slash and accept at most four non-empty ASCII 8.3 components. */
static int path_to_fat16_name(const uint8_t *path, size_t length,
                              char output[FAT16_MAX_PATH_BYTES + 1u]) {
    size_t index;
    size_t component_start = 1u;
    size_t output_length = 0u;
    size_t component_count = 0u;
    if (length < 2u || length > FAT16_MAX_PATH_BYTES + 1u || path[0] != '/') {
        return 0;
    }
    for (index = 1u; index <= length; ++index) {
        if (index == length || path[index] == '/') {
            size_t component_length = index - component_start;
            size_t component_index;
            if (component_count == FAT16_MAX_PATH_COMPONENTS
                || !valid_short_component(path + component_start, component_length)) {
                return 0;
            }
            if (component_count != 0u) {
                output[output_length++] = '/';
            }
            for (component_index = 0; component_index < component_length;
                 ++component_index) {
                output[output_length++] = (char)path[component_start + component_index];
            }
            ++component_count;
            component_start = index + 1u;
        } else if (path[index] != '.' && !short_name_char(path[index])) {
            return 0;
        }
    }
    output[output_length] = '\0';
    return component_count != 0u;
}

static int parse_request_path(const uint8_t *request, size_t length,
                              char file_name[FAT16_MAX_PATH_BYTES + 1u]) {
    static const uint8_t method[] = "GET ";
    static const uint8_t version[] = " HTTP/1.0\r\n";
    size_t line_end = 0;
    size_t path_start = sizeof(method) - 1u;
    size_t path_end;
    size_t host_start;
    size_t expected_host_length = sizeof(expected_host) - 1u;
    size_t tail_length = sizeof(request_tail) - 1u;
    size_t index;
    if (!starts_with(request, length, method, sizeof(method) - 1u)) {
        return 0;
    }
    while (line_end + 1u < length
           && !(request[line_end] == '\r' && request[line_end + 1u] == '\n')) {
        ++line_end;
    }
    if (line_end + 1u >= length || line_end < path_start + 1u) {
        return 0;
    }
    path_end = path_start;
    while (path_end < line_end && request[path_end] != ' ') {
        ++path_end;
    }
    if (path_end == line_end || path_end + sizeof(version) - 1u != line_end + 2u
        || !bytes_equal(request + path_end, version, sizeof(version) - 1u)) {
        return 0;
    }
    host_start = line_end + 2u;
    if (length < host_start + expected_host_length + tail_length
        || !bytes_equal(request + host_start, expected_host, expected_host_length)) {
        return 0;
    }
    host_start += expected_host_length;
    if (length - host_start != tail_length
        || !bytes_equal(request + host_start, request_tail, tail_length)) {
        return 0;
    }
    if (!starts_with(request + path_start, path_end - path_start,
                     (const uint8_t *)"/", 1u)) {
        return 0;
    }
    for (index = path_start; index < path_end; ++index) {
        if (request[index] == '\\' || request[index] == '%') {
            return 0;
        }
    }
    return path_to_fat16_name(request + path_start, path_end - path_start,
                              file_name);
}

static int append_bytes(uint8_t *output, size_t capacity, size_t *length,
                        const uint8_t *input, size_t input_length) {
    size_t index;
    if (*length > capacity || input_length > capacity - *length) {
        return 0;
    }
    for (index = 0; index < input_length; ++index) {
        output[(*length)++] = input[index];
    }
    return 1;
}

static int append_literal(uint8_t *output, size_t capacity, size_t *length,
                          const char *text) {
    return append_bytes(output, capacity, length, (const uint8_t *)text,
                        text_length(text));
}

static int append_decimal(uint8_t *output, size_t capacity, size_t *length,
                          size_t value) {
    uint8_t digits[5];
    size_t count = 0;
    size_t index;
    do {
        digits[count++] = (uint8_t)('0' + (value % 10u));
        value /= 10u;
    } while (value != 0u && count < sizeof(digits));
    if (*length > capacity || count > capacity - *length) {
        return 0;
    }
    for (index = 0; index < count; ++index) {
        output[(*length)++] = digits[count - index - 1u];
    }
    return 1;
}

static int build_response(unsigned status, const uint8_t *body, size_t body_length,
                          uint8_t output[NS_HTTP_MAX_RESPONSE_BYTES],
                          size_t *output_length) {
    size_t length = 0;
    size_t header_length;
    const char *status_line;
    if (status == 200u) {
        status_line = "HTTP/1.0 200 OK\r\n";
    } else if (status == 400u) {
        status_line = "HTTP/1.0 400 Bad Request\r\n";
    } else if (status == 404u) {
        status_line = "HTTP/1.0 404 Not Found\r\n";
    } else if (status == 413u) {
        status_line = "HTTP/1.0 413 Payload Too Large\r\n";
    } else {
        status_line = "HTTP/1.0 500 Internal Server Error\r\n";
    }
    if (body_length > NS_HTTP_MAX_BODY_BYTES
        || !append_literal(output, NS_HTTP_MAX_RESPONSE_BYTES, &length, status_line)
        || !append_literal(output, NS_HTTP_MAX_RESPONSE_BYTES, &length, "Content-Length: ")
        || !append_decimal(output, NS_HTTP_MAX_RESPONSE_BYTES, &length, body_length)
        || !append_literal(output, NS_HTTP_MAX_RESPONSE_BYTES, &length,
                           "\r\nContent-Type: application/octet-stream\r\n"
                           "Connection: close\r\n\r\n")) {
        return 0;
    }
    header_length = length;
    if (header_length > NS_HTTP_MAX_HEADER_BYTES
        || !append_bytes(output, NS_HTTP_MAX_RESPONSE_BYTES, &length, body, body_length)) {
        return 0;
    }
    *output_length = length;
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
    uint8_t request[REQUEST_CAPACITY];
    uint8_t request_chunk[128];
    uint8_t probe_byte;
    char file_name[FAT16_MAX_PATH_BYTES + 1u] = {0};
    size_t response_length = 0;
    size_t body_length = 0;
    size_t request_length = 0;
    unsigned status = 200u;
    unsigned request_count = 0u;
    long file_handle = -1;
    long result;

    write_text("NORTHSTAR_HTTP_SERVER_START port=8088 limit=");
    write_u16(NORTHSTAR_HTTP_MAX_REQUESTS);
    write_text("\r\n");
    listener_handle = ns_tcp_bind(0u, HTTP_PORT);
    if (listener_handle <= 0) {
        fail("bind");
    }
    if (ns_tcp_listen(listener_handle, 1u) != 0) {
        fail("listen");
    }
    write_text("NORTHSTAR_HTTP_SERVER_READY port=8088 limit=");
    write_u16(NORTHSTAR_HTTP_MAX_REQUESTS);
    write_text("\r\n");

    while (request_count < NORTHSTAR_HTTP_MAX_REQUESTS) {
        response_length = 0u;
        body_length = 0u;
        request_length = 0u;
        status = 200u;
        file_handle = -1;
        file_name[0] = '\0';
        result = ns_tcp_accept(listener_handle);
        if (result == NS_TCP_ERROR_TIMEOUT) {
            break;
        }
        if (result <= 0) {
            fail("accept");
        }
        socket_handle = result;
        ++request_count;
        while (request_length < sizeof(request)
               && (request_length < 4u
                   || request[request_length - 4u] != '\r'
                   || request[request_length - 3u] != '\n'
                   || request[request_length - 2u] != '\r'
                   || request[request_length - 1u] != '\n')) {
            size_t remaining = sizeof(request) - request_length;
            size_t chunk_capacity = remaining < sizeof(request_chunk)
                ? remaining : sizeof(request_chunk);
            size_t chunk_index;
            result = ns_tcp_receive(socket_handle, request_chunk, chunk_capacity);
            if (result < 0 || (size_t)result > chunk_capacity) {
                fail("request_read");
            }
            if (result == 0) {
                break;
            }
            for (chunk_index = 0; chunk_index < (size_t)result; ++chunk_index) {
                request[request_length + chunk_index] = request_chunk[chunk_index];
            }
            request_length += (size_t)result;
        }
        if (!parse_request_path(request, request_length, file_name)) {
            status = 400u;
            file_bytes[0] = 'B'; file_bytes[1] = 'a'; file_bytes[2] = 'd';
            file_bytes[3] = ' '; file_bytes[4] = 'R'; file_bytes[5] = 'e';
            file_bytes[6] = 'q'; file_bytes[7] = 'u'; file_bytes[8] = 'e';
            file_bytes[9] = 's'; file_bytes[10] = 't'; file_bytes[11] = '\n';
            body_length = 12u;
            write_text("NORTHSTAR_HTTP_SERVER_PATH_REJECTED reason=invalid_or_traversal\r\n");
        } else {
            file_handle = ns_fat16_open(file_name);
            if (file_handle == -2) {
                status = 404u;
                for (body_length = 0; body_length < sizeof(body_not_found) - 1u; ++body_length) {
                    file_bytes[body_length] = body_not_found[body_length];
                }
            } else if (file_handle == -22) {
                status = 400u;
                for (body_length = 0; body_length < sizeof(body_bad_request) - 1u; ++body_length) {
                    file_bytes[body_length] = body_bad_request[body_length];
                }
            } else if (file_handle <= 0) {
                status = 500u;
                for (body_length = 0; body_length < sizeof(body_server_error) - 1u; ++body_length) {
                    file_bytes[body_length] = body_server_error[body_length];
                }
            } else {
                result = ns_fat16_read(file_handle, file_bytes, sizeof(file_bytes));
                if (result < 0) {
                    status = 500u;
                    for (body_length = 0; body_length < sizeof(body_server_error) - 1u; ++body_length) {
                        file_bytes[body_length] = body_server_error[body_length];
                    }
                } else if ((size_t)result == NS_HTTP_MAX_BODY_BYTES) {
                    long probe_result = ns_fat16_read(file_handle, &probe_byte, 1u);
                    if (probe_result < 0) {
                        status = 500u;
                        for (body_length = 0; body_length < sizeof(body_server_error) - 1u; ++body_length) {
                            file_bytes[body_length] = body_server_error[body_length];
                        }
                    } else if (probe_result > 0) {
                        status = 413u;
                        for (body_length = 0; body_length < sizeof(body_too_large) - 1u; ++body_length) {
                            file_bytes[body_length] = body_too_large[body_length];
                        }
                        write_text("NORTHSTAR_HTTP_SERVER_FILE_REJECTED reason=body_limit file=");
                        write_text(file_name);
                        write_text(" limit=4096 probed=4097\r\n");
                    } else {
                        body_length = (size_t)result;
                        write_text("NORTHSTAR_HTTP_SERVER_FILE_READ_OK file=");
                        write_text(file_name);
                        write_text(" bytes=");
                        write_u16(body_length);
                        write_text(" source=fat16_");
                        write_text(path_is_nested(file_name) ? "subdirectory" : "root");
                        write_text("\r\n");
                    }
                } else {
                    body_length = (size_t)result;
                    write_text("NORTHSTAR_HTTP_SERVER_FILE_READ_OK file=");
                    write_text(file_name);
                    write_text(" bytes=");
                    write_u16(body_length);
                    write_text(" source=fat16_");
                    write_text(path_is_nested(file_name) ? "subdirectory" : "root");
                    write_text("\r\n");
                }
                if (ns_fat16_close(file_handle) != 0) {
                    file_handle = -1;
                    fail("file_close");
                }
                file_handle = -1;
            }
        }
        if (status == 404u) {
            body_length = sizeof(body_not_found) - 1u;
            write_text("NORTHSTAR_HTTP_SERVER_FILE_MISSING file=");
            write_text(file_name);
            write_text(" status=404\r\n");
        } else if (status == 400u && body_length == 0u) {
            body_length = sizeof(body_bad_request) - 1u;
        } else if (status == 413u) {
            body_length = sizeof(body_too_large) - 1u;
        } else if (status == 500u) {
            body_length = sizeof(body_server_error) - 1u;
        }
        if (!build_response(status, file_bytes, body_length, response, &response_length)) {
            fail("response_bounds");
        }
        if (ns_tcp_send(socket_handle, response, response_length) != (long)response_length) {
            fail("send");
        }
        if (ns_tcp_close(socket_handle) != 0) {
            socket_handle = -1;
            fail("socket_close");
        }
        socket_handle = -1;

        write_text("NORTHSTAR_HTTP_SERVER_SUCCESS status=");
        write_u16(status);
        write_text(" content_length=");
        write_u16(body_length);
        if (status == 200u) {
            write_text(" file=");
            write_text(file_name);
        }
        write_text(" response_bytes=");
        write_u16(response_length);
        write_text(" fat16=1 bounded=1 close=1\r\n");
        write_text("NORTHSTAR_HTTP_SERVER_REQUEST_COMPLETE count=");
        write_u16(request_count);
        write_text(" status=");
        write_u16(status);
        write_text("\r\n");
    }

    if (ns_tcp_close_listener(listener_handle) != 0) {
        listener_handle = -1;
        fail("listener_close");
    }
    listener_handle = -1;
    write_text("NORTHSTAR_HTTP_SERVER_STOP requests=");
    write_u16(request_count);
    write_text(" limit=");
    write_u16(NORTHSTAR_HTTP_MAX_REQUESTS);
    write_text(" reason=");
    write_text(request_count == NORTHSTAR_HTTP_MAX_REQUESTS
                   ? "request_limit" : "accept_timeout");
    write_text(" listener_closed=1\r\n");
    ns_process_exit(0);
}
