#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
TARGET=aarch64-unknown-none
ELF="$ROOT/target/$TARGET/release/northstar-arm64-boot"
RAW="${TMPDIR:-/tmp}/northstar-arm64-boot.bin"
SERIAL="${NORTHSTAR_ARM64_SERIAL:-${TMPDIR:-/tmp}/northstar-arm64-qemu.serial}"
TIMEOUT="${NORTHSTAR_ARM64_QEMU_TIMEOUT:-10s}"

cargo build --release --manifest-path "$ROOT/Cargo.toml" --target "$TARGET"
aarch64-linux-gnu-objcopy -O binary "$ELF" "$RAW"
timeout "$TIMEOUT" qemu-system-aarch64 \
  -machine virt -cpu cortex-a57 -m 128M -kernel "$RAW" \
  -nographic -monitor none -serial "file:$SERIAL" >/dev/null 2>&1 || status=$?
status=${status:-0}
printf 'QEMU_EXIT=%s\n' "$status"
cat "$SERIAL"
grep -F 'Northstar ARM64 boot OK' "$SERIAL" >/dev/null
case "$status" in
  0|124) exit 0 ;;
  *) exit "$status" ;;
esac
