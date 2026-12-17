#ifndef NORTHSTAR_USER_HTTP_URL_H
#define NORTHSTAR_USER_HTTP_URL_H
#include <stddef.h>
#include <stdint.h>
#define NS_HTTP_MAX_HOST_BYTES 253u
#define NS_HTTP_MAX_PATH_BYTES 128u
#define NS_HTTP_MAX_URL_BYTES 512u
#define NS_HTTP_MAX_REQUEST_BYTES 512u
struct ns_http_url {
    char host[NS_HTTP_MAX_HOST_BYTES + 1u];
    char path[NS_HTTP_MAX_PATH_BYTES + 1u];
    uint16_t port;
    uint8_t is_ipv4_literal;
    uint32_t ipv4_address;
};
/* Accepts one bounded http:// URL with an ASCII hostname or dotted IPv4 host. */
long ns_http_parse_url(const char *text, struct ns_http_url *output);
/* Builds one bounded HTTP/1.0 GET request; returns its byte count or a negative error. */
long ns_http_build_get_request(const struct ns_http_url *url, uint8_t *output,
                               size_t capacity);
#endif
