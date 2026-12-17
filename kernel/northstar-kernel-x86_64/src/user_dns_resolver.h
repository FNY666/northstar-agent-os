#ifndef NORTHSTAR_USER_DNS_RESOLVER_H
#define NORTHSTAR_USER_DNS_RESOLVER_H

#include <stdint.h>

/*
 * Resolve one NUL-terminated ASCII hostname (at most 253 bytes) to its first
 * direct A/IN answer. Callers must supply a readable string through its NUL.
 * The resolver reads the DNS server from the versioned kernel DHCP snapshot
 * (syscall 43); no caller-supplied test address is needed. No socket handles
 * or user buffers are retained.
 *
 * Returns 0 on success; -68 for NXDOMAIN; -6 when no DHCP DNS server is
 * configured; -71 for a malformed, mismatched or unsupported DNS response;
 * -110 on the bounded UDP receive timeout; otherwise a negative syscall error.
 * Without a DHCP DNS server it returns before opening a socket. If socket
 * close fails, that error overrides the query result so cleanup failure is
 * observable. address_out is written only on success.
 */
long ns_dns_resolve_a(const char *name, uint8_t address_out[4]);

#endif
