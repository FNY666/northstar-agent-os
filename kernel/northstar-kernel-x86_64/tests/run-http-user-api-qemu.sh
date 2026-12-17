#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TESTS="$ROOT/tests"
BUILD_DIR=${NORTHSTAR_HTTP_USER_API_BUILD_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/northstar-http-user-api.XXXXXX")}
QEMU=${QEMU:-qemu-system-x86_64}
REMOVE_BUILD=0
if [ -z "${NORTHSTAR_HTTP_USER_API_BUILD_DIR:-}" ]; then
  REMOVE_BUILD=1
fi
cleanup() {
  if [ "$REMOVE_BUILD" = 1 ]; then
    rm -rf "$BUILD_DIR"
  fi
}
trap cleanup EXIT HUP INT TERM
for tool in "$QEMU" python3 gcc ld; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required HTTP user API test tool not found: $tool" >&2
    exit 1
  }
done
mkdir -p "$BUILD_DIR"
gcc -std=c11 -Wall -Wextra -Werror -O2 -I"$ROOT/src" \
  "$TESTS/user_http_response_test.c" "$ROOT/src/user_http_response.c" \
  -o "$BUILD_DIR/user-http-response-tests"
"$BUILD_DIR/user-http-response-tests"
gcc -std=c11 -Wall -Wextra -Werror -O2 -I"$ROOT/src" \
  "$TESTS/user_http_url_test.c" "$ROOT/src/user_http_url.c" \
  -o "$BUILD_DIR/user-http-url-tests"
"$BUILD_DIR/user-http-url-tests"
python3 "$TESTS/http_user_api_qemu.py" "$QEMU" "$BUILD_DIR"
