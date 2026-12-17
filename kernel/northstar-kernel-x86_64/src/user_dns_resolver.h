#ifndef NORTHSTAR_USER_DNS_RESOLVER_H
#define NORTHSTAR_USER_DNS_RESOLVER_H

#include <stdint.h>

/*
 * Resolve one NUL-terminated ASCII hostname (at most 253 bytes) to its first
 * direct A/IN answer. Callers must supply a readable string through its NUL.
 * dns_server_ipv4 is the numeric big-endian IPv4 value used by UDP syscall 40.
 * The current CPL3 ABI has no DHCP DNS-configuration getter, so callers provide
 * the server explicitly. No socket handles or user buffers are retained.
 *
 * Returns 0 on success; -68 for NXDOMAIN; -71 for a malformed, mismatched or
 * unsupported DNS response; -110 on the bounded UDP receive timeout; otherwise
 * a negative UDP syscall error. If socket close fails, that error overrides
 * the query result so cleanup failure is observable. address_out is written
 * only on success.
 */
long ns_dns_resolve_a(uint32_t dns_server_ipv4, const char *name,
                      uint8_t address_out[4]);

#endif
