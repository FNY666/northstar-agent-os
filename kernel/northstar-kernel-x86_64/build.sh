#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD_DIR=${NORTHSTAR_KERNEL_BUILD_DIR:-"$ROOT/build"}
TARGET=x86_64-unknown-none

for tool in cargo rustc rustup as ld objcopy python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required build tool not found: $tool" >&2
    exit 1
  }
done
if ! rustup target list --installed | grep -Fxq "$TARGET"; then
  echo "Rust target $TARGET is not installed; run: rustup target add $TARGET" >&2
  exit 1
fi
mkdir -p "$BUILD_DIR"
CARGO_TARGET_DIR="$BUILD_DIR/cargo-target" cargo build \
  --manifest-path "$ROOT/Cargo.toml" \
  --target "$TARGET" --release

ELF="$BUILD_DIR/cargo-target/$TARGET/release/northstar-kernel-x86_64"
PAYLOAD="$BUILD_DIR/northstar-kernel.payload"
BOOT_OBJ="$BUILD_DIR/boot-sector.o"
BOOT_BIN="$BUILD_DIR/boot-sector.bin"
IMAGE="$BUILD_DIR/northstar-kernel.img"
objcopy -O binary "$ELF" "$PAYLOAD"

payload_bytes=$(wc -c < "$PAYLOAD" | tr -d ' ')
max_bytes=$((120 * 512))
if [ "$payload_bytes" -eq 0 ] || [ "$payload_bytes" -gt "$max_bytes" ]; then
  echo "kernel payload is $payload_bytes bytes; BIOS loader limit is 1..$max_bytes bytes" >&2
  exit 1
fi
as --32 "$ROOT/src/boot_sector.S" -o "$BOOT_OBJ"
ld -m elf_i386 -Ttext 0x7c00 -e boot_sector_entry --build-id=none \
  --oformat binary -o "$BOOT_BIN" "$BOOT_OBJ"
boot_bytes=$(wc -c < "$BOOT_BIN" | tr -d ' ')
if [ "$boot_bytes" -ne 512 ]; then
  echo "boot sector must be exactly 512 bytes, got $boot_bytes" >&2
  exit 1
fi

python3 - "$BOOT_BIN" "$PAYLOAD" "$IMAGE" <<'PY'
from pathlib import Path
import sys

boot = bytearray(Path(sys.argv[1]).read_bytes())
payload = Path(sys.argv[2]).read_bytes()
image = bytearray(2880 * 512)
if len(boot) != 512 or boot[510:512] != b"\x55\xaa":
    raise SystemExit("invalid BIOS boot sector or signature")
sectors = (len(payload) + 511) // 512
if not 1 <= sectors <= 120:
    raise SystemExit(f"payload needs {sectors} sectors; BIOS loader limit is 120")
marker = b"\x07\xb0"  # .word 0xb007 in boot_sector.S
positions = [offset for offset in range(len(boot)) if boot.startswith(marker, offset)]
if len(positions) != 1:
    raise SystemExit(f"expected one sector-count marker in boot sector; found {len(positions)}")
offset = positions[0]
boot[offset:offset + 2] = sectors.to_bytes(2, "little")
image[:512] = boot
image[512:512 + len(payload)] = payload
Path(sys.argv[3]).write_bytes(image)
print(f"Boot sectors loaded: {sectors}")
PY

printf 'ELF: %s\nImage: %s\nPayload bytes: %s / %s\n' \
  "$ELF" "$IMAGE" "$payload_bytes" "$max_bytes"
