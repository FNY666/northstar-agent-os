#include "user_http_url.h"
#include <stdio.h>
static int check(int condition, const char *name) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", name);
        return 0;
    }
    return 1;
}
static size_t text_length(const char *text) {
    size_t length = 0;
    while (text[length] != '\0') {
        ++length;
    }
    return length;
}
static int text_equal(const char *left, const char *right) {
    size_t left_length = text_length(left);
    size_t index;
    if (left_length != text_length(right)) {
        return 0;
    }
    for (index = 0; index < left_length; ++index) {
        if (left[index] != right[index]) {
            return 0;
        }
    }
    return 1;
}
static int bytes_equal(const uint8_t *left, const char *right, size_t length) {
    size_t index;
    for (index = 0; index < length; ++index) {
        if (left[index] != (uint8_t)right[index]) {
            return 0;
        }
    }
    return right[length] == '\0';
}
int main(void) {
    struct ns_http_url url;
    uint8_t request[NS_HTTP_MAX_REQUEST_BYTES];
    long request_length;
    char overlong_url[NS_HTTP_MAX_URL_BYTES + 2u];
    char overlong_path[NS_HTTP_MAX_PATH_BYTES + 32u];
    char overlong_path_url[NS_HTTP_MAX_PATH_BYTES + 64u];
    size_t index;
    static const char exact_request[] =
        "GET /northstar HTTP/1.0\r\n"
        "Host: northstar.test:8088\r\n"
        "Connection: close\r\n"
        "\r\n";
    if (!check(ns_http_parse_url("http://northstar.test:8088/northstar", &url) == 0,
               "hostname URL parses")
            || !check(text_equal(url.host, "northstar.test") && url.port == 8088u
                      && !url.is_ipv4_literal, "hostname and nondefault port preserved")
            || !check(text_equal(url.path, "/northstar"), "path preserved")) {
        return 1;
    }
    request_length = ns_http_build_get_request(&url, request, sizeof(request));
    if (!check(request_length == (long)(sizeof(exact_request) - 1u),
               "request length is exact")
            || !check(bytes_equal(request, exact_request, (size_t)request_length),
                      "HTTP/1.0 GET request and Host header are exact")) {
        return 1;
    }
    if (!check(ns_http_parse_url("http://192.0.2.2:8088/a%20b?q=1", &url) == 0
               && url.is_ipv4_literal && url.ipv4_address == 0xc0000202u
               && url.port == 8088u && text_equal(url.path, "/a%20b?q=1"),
               "IPv4 literal URL and escaped query parse")) {
        return 1;
    }
    if (!check(ns_http_parse_url("http://northstar.test/", &url) == 0
               && url.port == 80u, "HTTP default port parses")
            || !check(ns_http_build_get_request(&url, request, sizeof(request))
                          == (long)(sizeof("GET / HTTP/1.0\r\nHost: northstar.test\r\n"
                                         "Connection: close\r\n\r\n") - 1u)
                      && bytes_equal(request,
                          "GET / HTTP/1.0\r\nHost: northstar.test\r\n"
                          "Connection: close\r\n\r\n",
                          sizeof("GET / HTTP/1.0\r\nHost: northstar.test\r\n"
                                 "Connection: close\r\n\r\n") - 1u),
                      "default port is omitted from Host header")) {
        return 1;
    }
    if (!check(ns_http_parse_url("https://northstar.test/", &url) < 0,
               "HTTPS is rejected")
            || !check(ns_http_parse_url("http://bad..host/", &url) < 0,
                      "empty hostname label is rejected")
            || !check(ns_http_parse_url("http://-bad.test/", &url) < 0,
                      "hostname leading hyphen is rejected")
            || !check(ns_http_parse_url("http://256.1.1.1/", &url) < 0,
                      "malformed numeric IPv4 is rejected")
            || !check(ns_http_parse_url("http://northstar.test:0/", &url) < 0,
                      "zero port is rejected")
            || !check(ns_http_parse_url("http://northstar.test:65536/", &url) < 0,
                      "oversize port is rejected")
            || !check(ns_http_parse_url("http://northstar.test/x%0d%0aInjected:yes", &url) == 0,
                      "percent-escaped octets remain valid request-target data")
            || !check(ns_http_parse_url("http://northstar.test/x%0", &url) < 0,
                      "truncated percent escape is rejected")
            || !check(ns_http_parse_url("http://northstar.test/x#fragment", &url) < 0,
                      "fragment is rejected")
            || !check(ns_http_parse_url("http://northstar.test/x\r\nHost:bad", &url) < 0,
                      "CRLF path injection is rejected")) {
        return 1;
    }
    for (index = 0; index < sizeof(overlong_url) - 1u; ++index) {
        overlong_url[index] = 'a';
    }
    overlong_url[0] = 'h';
    overlong_url[1] = 't';
    overlong_url[2] = 't';
    overlong_url[3] = 'p';
    overlong_url[4] = ':';
    overlong_url[5] = '/';
    overlong_url[6] = '/';
    overlong_url[sizeof(overlong_url) - 1u] = '\0';
    if (!check(ns_http_parse_url(overlong_url, &url) < 0,
               "URL beyond the bounded input size is rejected")) {
        return 1;
    }
    {
        char host_url[NS_HTTP_MAX_HOST_BYTES + 32u];
        static const char start[] = "http://";
        size_t offset = sizeof(start) - 1u;
        for (index = 0; index < offset; ++index) {
            host_url[index] = start[index];
        }
        for (index = 0; index < NS_HTTP_MAX_HOST_BYTES + 1u; ++index) {
            host_url[offset + index] = 'a';
        }
        host_url[offset + NS_HTTP_MAX_HOST_BYTES + 1u] = '/';
        host_url[offset + NS_HTTP_MAX_HOST_BYTES + 2u] = '\0';
        if (!check(ns_http_parse_url(host_url, &url) < 0,
                   "hostname over 253 bytes is rejected")) {
            return 1;
        }
    }
    if (!check(ns_http_parse_url("http://northstar.test/", &url) == 0,
               "valid URL for builder bounds")
            || !check(ns_http_build_get_request(&url, request, 4u) < 0,
                      "request builder respects output capacity")
            || !check(ns_http_parse_url("http://northstar.test/", &url) == 0,
                      "restore valid URL before path test")) {
        return 1;
    }
    {
        static const char prefix[] = "http://northstar.test";
        size_t offset = sizeof(prefix) - 1u;
        for (index = 0; index < offset; ++index) {
            overlong_path_url[index] = prefix[index];
        }
        overlong_path[0] = '/';
        for (index = 1; index < sizeof(overlong_path) - 1u; ++index) {
            overlong_path[index] = 'a';
        }
        overlong_path[sizeof(overlong_path) - 1u] = '\0';
        for (index = 0; index < sizeof(overlong_path); ++index) {
            overlong_path_url[offset + index] = overlong_path[index];
        }
        if (!check(ns_http_parse_url(overlong_path_url, &url) < 0,
                   "path over 128 bytes is rejected")) {
            return 1;
        }
    }
    puts("PASS: bounded HTTP URL and request builder cases");
    return 0;
}
