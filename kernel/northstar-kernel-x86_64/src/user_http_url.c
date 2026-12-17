#include "user_http_url.h"
#define ERROR_INVALID_ARGUMENT (-22L)
#define ERROR_NAME_TOO_LONG (-36L)
static size_t bounded_length(const char *text, size_t maximum) {
    size_t length = 0;
    while (length < maximum && text[length] != '\0') {
        ++length;
    }
    return length;
}
static int is_digit(char value) {
    return value >= '0' && value <= '9';
}
static int is_alpha(char value) {
    return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z');
}
static int is_hex(char value) {
    return is_digit(value) || (value >= 'a' && value <= 'f')
        || (value >= 'A' && value <= 'F');
}
static int is_path_character(unsigned char value) {
    return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z')
        || (value >= '0' && value <= '9') || value == '-' || value == '.'
        || value == '_' || value == '~' || value == '!' || value == '$'
        || value == '&' || value == '\'' || value == '(' || value == ')'
        || value == '*' || value == '+' || value == ',' || value == ';'
        || value == '=' || value == ':' || value == '@' || value == '/'
        || value == '?';
}
static int valid_hostname(const char *host, size_t length) {
    size_t label_start = 0;
    size_t index;
    if (length == 0 || length > NS_HTTP_MAX_HOST_BYTES) {
        return 0;
    }
    for (index = 0; index <= length; ++index) {
        if (index == length || host[index] == '.') {
            size_t label_length = index - label_start;
            if (label_length == 0 || label_length > 63
                    || host[label_start] == '-'
                    || host[index - 1u] == '-') {
                return 0;
            }
            label_start = index + 1u;
        } else if (!is_alpha(host[index]) && !is_digit(host[index])
                   && host[index] != '-') {
            return 0;
        }
    }
    return 1;
}
/* 1 = valid numeric IPv4, 0 = not an all-numeric dotted candidate, -1 = malformed. */
static int parse_ipv4_literal(const char *host, size_t length, uint32_t *address) {
    uint8_t octets[4] = {0, 0, 0, 0};
    size_t index = 0;
    size_t part;
    int numeric_candidate = 1;
    for (part = 0; part < length; ++part) {
        if (!is_digit(host[part]) && host[part] != '.') {
            numeric_candidate = 0;
            break;
        }
    }
    if (!numeric_candidate) {
        return 0;
    }
    for (part = 0; part < 4; ++part) {
        size_t start = index;
        unsigned int value = 0;
        while (index < length && is_digit(host[index])) {
            if (index - start >= 3u) {
                return -1;
            }
            value = value * 10u + (unsigned int)(host[index] - '0');
            if (value > 255u) {
                return -1;
            }
            ++index;
        }
        if (index == start || (index - start > 1u && host[start] == '0')) {
            return -1;
        }
        octets[part] = (uint8_t)value;
        if (part != 3u) {
            if (index >= length || host[index] != '.') {
                return -1;
            }
            ++index;
        }
    }
    if (index != length) {
        return -1;
    }
    *address = ((uint32_t)octets[0] << 24)
             | ((uint32_t)octets[1] << 16)
             | ((uint32_t)octets[2] << 8)
             | (uint32_t)octets[3];
    return 1;
}
static int valid_path(const char *path, size_t length) {
    size_t index;
    if (length == 0 || length > NS_HTTP_MAX_PATH_BYTES || path[0] != '/') {
        return 0;
    }
    for (index = 0; index < length; ++index) {
        unsigned char value = (unsigned char)path[index];
        if (value == '%') {
            if (index + 2u >= length || !is_hex(path[index + 1u])
                    || !is_hex(path[index + 2u])) {
                return 0;
            }
            index += 2u;
        } else if (!is_path_character(value)) {
            return 0;
        }
    }
    return 1;
}
static int starts_with(const char *text, const char *prefix, size_t count) {
    size_t index;
    for (index = 0; index < count; ++index) {
        if (text[index] != prefix[index]) {
            return 0;
        }
    }
    return 1;
}
long ns_http_parse_url(const char *text, struct ns_http_url *output) {
    static const char prefix[] = "http://";
    size_t length;
    size_t authority_start = sizeof(prefix) - 1u;
    size_t path_start;
    size_t authority_end;
    size_t host_end;
    size_t host_length;
    size_t path_length;
    uint32_t ipv4 = 0;
    int ipv4_result;
    unsigned int port = 80u;
    if (text == NULL || output == NULL) {
        return ERROR_INVALID_ARGUMENT;
    }
    length = bounded_length(text, NS_HTTP_MAX_URL_BYTES + 1u);
    if (length == 0 || length > NS_HTTP_MAX_URL_BYTES) {
        return ERROR_NAME_TOO_LONG;
    }
    if (length < authority_start || !starts_with(text, prefix, authority_start)) {
        return ERROR_INVALID_ARGUMENT;
    }
    path_start = authority_start;
    while (path_start < length && text[path_start] != '/') {
        ++path_start;
    }
    if (path_start == length) {
        return ERROR_INVALID_ARGUMENT;
    }
    authority_end = path_start;
    if (authority_end <= authority_start) {
        return ERROR_INVALID_ARGUMENT;
    }
    host_end = authority_end;
    {
        size_t index;
        for (index = authority_start; index < authority_end; ++index) {
            if (text[index] == ':') {
                if (host_end != authority_end) {
                    return ERROR_INVALID_ARGUMENT;
                }
                host_end = index;
            }
        }
    }
    host_length = host_end - authority_start;
    if (host_length == 0 || host_length > NS_HTTP_MAX_HOST_BYTES) {
        return host_length > NS_HTTP_MAX_HOST_BYTES
            ? ERROR_NAME_TOO_LONG : ERROR_INVALID_ARGUMENT;
    }
    if (host_end < authority_end) {
        size_t index = host_end + 1u;
        if (index == authority_end || authority_end - index > 5u) {
            return ERROR_INVALID_ARGUMENT;
        }
        port = 0;
        for (; index < authority_end; ++index) {
            if (!is_digit(text[index])) {
                return ERROR_INVALID_ARGUMENT;
            }
            port = port * 10u + (unsigned int)(text[index] - '0');
            if (port > 65535u) {
                return ERROR_INVALID_ARGUMENT;
            }
        }
        if (port == 0 || port > 65535u) {
            return ERROR_INVALID_ARGUMENT;
        }
    }
    ipv4_result = parse_ipv4_literal(text + authority_start, host_length, &ipv4);
    if (ipv4_result < 0 || (ipv4_result == 0
            && !valid_hostname(text + authority_start, host_length))) {
        return ERROR_INVALID_ARGUMENT;
    }
    path_length = length - path_start;
    if (path_length > NS_HTTP_MAX_PATH_BYTES) {
        return ERROR_NAME_TOO_LONG;
    }
    if (!valid_path(text + path_start, path_length)) {
        return ERROR_INVALID_ARGUMENT;
    }
    {
        size_t index;
        for (index = 0; index < host_length; ++index) {
            output->host[index] = text[authority_start + index];
        }
        output->host[host_length] = '\0';
        for (index = 0; index < path_length; ++index) {
            output->path[index] = text[path_start + index];
        }
        output->path[path_length] = '\0';
    }
    output->port = (uint16_t)port;
    output->is_ipv4_literal = (uint8_t)(ipv4_result == 1);
    output->ipv4_address = ipv4;
    return 0;
}
static int append_bytes(uint8_t *output, size_t capacity, size_t *length,
                        const char *input, size_t input_length) {
    size_t index;
    if (input_length > capacity - *length) {
        return 0;
    }
    for (index = 0; index < input_length; ++index) {
        output[(*length)++] = (uint8_t)input[index];
    }
    return 1;
}
static int append_port(uint8_t *output, size_t capacity, size_t *length,
                       uint16_t port) {
    char digits[5];
    size_t count = 0;
    size_t index;
    unsigned int value = port;
    do {
        digits[count++] = (char)('0' + (value % 10u));
        value /= 10u;
    } while (value != 0u && count < sizeof(digits));
    if (!append_bytes(output, capacity, length, ":", 1u)) {
        return 0;
    }
    for (index = 0; index < count; ++index) {
        char digit = digits[count - index - 1u];
        if (!append_bytes(output, capacity, length, &digit, 1u)) {
            return 0;
        }
    }
    return 1;
}
long ns_http_build_get_request(const struct ns_http_url *url, uint8_t *output,
                               size_t capacity) {
    static const char first[] = "GET ";
    static const char version[] = " HTTP/1.0\r\nHost: ";
    static const char connection[] = "\r\nConnection: close\r\n\r\n";
    size_t host_length;
    size_t path_length;
    size_t length = 0;
    uint32_t ignored_address = 0;
    int ipv4_result;
    if (url == NULL || output == NULL || capacity == 0 || url->port == 0) {
        return ERROR_INVALID_ARGUMENT;
    }
    host_length = bounded_length(url->host, NS_HTTP_MAX_HOST_BYTES + 1u);
    path_length = bounded_length(url->path, NS_HTTP_MAX_PATH_BYTES + 1u);
    if (host_length == 0 || host_length > NS_HTTP_MAX_HOST_BYTES
            || path_length == 0 || path_length > NS_HTTP_MAX_PATH_BYTES
            || !valid_path(url->path, path_length)) {
        return ERROR_INVALID_ARGUMENT;
    }
    ipv4_result = parse_ipv4_literal(url->host, host_length, &ignored_address);
    if (ipv4_result < 0 || (ipv4_result == 0 && !valid_hostname(url->host, host_length))) {
        return ERROR_INVALID_ARGUMENT;
    }
    if (!append_bytes(output, capacity, &length, first, sizeof(first) - 1u)
            || !append_bytes(output, capacity, &length, url->path, path_length)
            || !append_bytes(output, capacity, &length, version, sizeof(version) - 1u)
            || !append_bytes(output, capacity, &length, url->host, host_length)) {
        return ERROR_NAME_TOO_LONG;
    }
    if (url->port != 80u && !append_port(output, capacity, &length, url->port)) {
        return ERROR_NAME_TOO_LONG;
    }
    if (!append_bytes(output, capacity, &length, connection, sizeof(connection) - 1u)) {
        return ERROR_NAME_TOO_LONG;
    }
    if (length > NS_HTTP_MAX_REQUEST_BYTES) {
        return ERROR_NAME_TOO_LONG;
    }
    return (long)length;
}
