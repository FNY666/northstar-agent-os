#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TESTS="$ROOT/tests"
BUILD_DIR=${NORTHSTAR_USER_DNS_BUILD_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/northstar-user-dns.XXXXXX")}
QEMU=${QEMU:-qemu-system-x86_64}
REMOVE_BUILD=0
if [ -z "${NORTHSTAR_USER_DNS_BUILD_DIR:-}" ]; then
  REMOVE_BUILD=1
fi
cleanup() {
  if [ "$REMOVE_BUILD" = 1 ]; then
    rm -rf "$BUILD_DIR"
  fi
}
trap cleanup EXIT HUP INT TERM
for tool in "$QEMU" python3 gcc cc ld; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required CPL3 user DNS test tool not found: $tool" >&2
    exit 1
  }
done
mkdir -p "$BUILD_DIR"
cc -std=c11 -Wall -Wextra -Werror -O2 \
  "$TESTS/user_dns_wire_test.c" "$ROOT/src/user_dns_wire.c" \
  -o "$BUILD_DIR/user_dns_wire_test"
"$BUILD_DIR/user_dns_wire_test"
cc -std=c11 -Wall -Wextra -Werror -O2 -ffunction-sections -fdata-sections \
  -DNS_DNS_UDP_OPEN=mock_udp_open -DNS_DNS_UDP_BIND=mock_udp_bind \
  -DNS_DNS_UDP_SENDTO=mock_udp_sendto -DNS_DNS_UDP_RECVFROM=mock_udp_recvfrom \
  -DNS_DNS_UDP_CLOSE=mock_udp_close -DNS_DNS_NETWORK_CONFIG_GET=mock_network_config_get \
  -include "$TESTS/user_dns_mock_syscalls.h" \
  "$TESTS/user_dns_resolver_test.c" "$ROOT/src/user_dns_resolver.c" \
  "$ROOT/src/user_dns_wire.c" -Wl,--gc-sections \
  -o "$BUILD_DIR/user_dns_resolver_test"
"$BUILD_DIR/user_dns_resolver_test"
python3 "$TESTS/user_dns_two_guest_qemu.py" "$QEMU" "$BUILD_DIR"
