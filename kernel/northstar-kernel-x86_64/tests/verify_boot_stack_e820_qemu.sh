#!/bin/sh
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-stack-e820-map.XXXXXX")
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

python3 "$ROOT/tests/verify_boot_stack_e820_qemu.py" "$BUILD_DIR"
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
  timeout 8s qemu-system-x86_64 \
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
done < "$BUILD_DIR/cases.tsv"
printf 'PASS: 15 real-assembly E820 stack-map cases\n'
