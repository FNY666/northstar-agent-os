#!/bin/sh
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
QEMU=${QEMU:-qemu-system-x86_64}
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-stack-e820-map.XXXXXX")
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

python3 "$ROOT/tests/verify_boot_stack_e820_qemu.py" "$BUILD_DIR"
# Pin the coverage contract independently of the generator. A truncated or
# duplicated manifest must not reduce the test set or change its verdicts.
cat > "$BUILD_DIR/expected.tsv" <<'CASES'
single-enabled-range accepted
adjacent-ordered accepted
adjacent-reversed accepted
maximum-reversed-chain accepted
one-byte-hole rejected
reserved-overlap rejected
disabled-ram-overlap rejected
reserved-outside accepted
range-above-4g-outside accepted
uncovered-tail rejected
bad-signature rejected
unsupported-map rejected
bad-entry-stride rejected
missing-entries rejected
too-many-entries rejected
CASES
if ! cmp -s "$BUILD_DIR/expected.tsv" "$BUILD_DIR/cases.tsv"; then
  echo 'invalid E820 case manifest: expected all 15 cases and their verdicts' >&2
  exit 1
fi

passed=0
while IFS=' ' read -r name expected; do
  object="$BUILD_DIR/$name.o"
  image="$BUILD_DIR/$name.elf"
  as --32 -o "$object" "$BUILD_DIR/$name.S"
  ld -m elf_i386 -Ttext 0x300000 -e _start -o "$image" "$object"
  if [ "$expected" = accepted ]; then
    expected_status=33
  else
    expected_status=35
  fi
  set +e
  timeout 8s "$QEMU" \
    -machine pc,accel=tcg \
    -m 32M \
    -display none \
    -monitor none \
    -serial none \
    -kernel "$image" \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 >/dev/null 2>&1
  status=$?
  set -e
  if [ "$status" -ne "$expected_status" ]; then
    echo "$name: expected QEMU status $expected_status, got $status" >&2
    exit 1
  fi
  printf '%s: %s — PASS\n' "$name" "$expected"
  passed=$((passed + 1))
done < "$BUILD_DIR/expected.tsv"
if [ "$passed" -ne 15 ]; then
  echo "invalid E820 run count: completed $passed of 15 cases" >&2
  exit 1
fi
printf 'PASS: %s real-assembly E820 stack-map cases\n' "$passed"
