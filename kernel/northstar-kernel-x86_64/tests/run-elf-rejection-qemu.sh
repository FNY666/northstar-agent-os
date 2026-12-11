#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=${NORTHSTAR_KERNEL_BUILD_DIR:-"$ROOT/build-elf-rejection"}
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-15s}
VALID_ELF="$BUILD_DIR/northstar-user-a.elf"
mkdir -p "$BUILD_DIR"

NORTHSTAR_COMPAT_BUILD=1 NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR" "$ROOT/build.sh"
BAD_MAGIC="$BUILD_DIR/bad-magic.elf"
BAD_FLAGS="$BUILD_DIR/write-execute.elf"
python3 - "$VALID_ELF" "$BAD_MAGIC" "$BAD_FLAGS" <<'PY'
from pathlib import Path
import struct
import sys

valid = Path(sys.argv[1]).read_bytes()
Path(sys.argv[2]).write_bytes(b"not-an-ELF64-image".ljust(64, b"\x00"))
mutated = bytearray(valid)
if mutated[:4] != b"\x7fELF" or mutated[4] != 2:
    raise SystemExit("build output is not ELF64")
phoff = struct.unpack_from("<Q", mutated, 32)[0]
phentsize = struct.unpack_from("<H", mutated, 54)[0]
phnum = struct.unpack_from("<H", mutated, 56)[0]
for index in range(phnum):
    at = phoff + index * phentsize
    kind = struct.unpack_from("<I", mutated, at)[0]
    if kind == 1:
        struct.pack_into("<I", mutated, at + 4, 7)  # PF_R | PF_W | PF_X
        break
else:
    raise SystemExit("build output has no PT_LOAD to mutate")
Path(sys.argv[3]).write_bytes(mutated)
PY

run_rejection() {
  candidate=$1
  expected=$2
  label=$3
  serial="$BUILD_DIR/reject-$label.serial"
  rm -f "$serial"
  NORTHSTAR_COMPAT_BUILD=1 NORTHSTAR_USER_ELF="$candidate" \
    NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR" "$ROOT/build.sh"
  set +e
  timeout "$TIMEOUT" "$QEMU" \
    -machine pc,accel=tcg \
    -m 64M \
    -drive "file=$BUILD_DIR/northstar-kernel.img,format=raw,if=floppy" \
    -boot order=a \
    -serial "file:$serial" \
    -monitor none \
    -display none \
    -no-reboot \
    -no-shutdown \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04
  status=$?
  set -e
  printf 'QEMU rejection case %s serial output:\n' "$label"
  cat "$serial"
  if [ "$status" -ne 37 ]; then
    echo "QEMU exited with status $status; expected 37 from ELF rejection" >&2
    exit 1
  fi
  if ! grep -Fq "NORTHSTAR_ELF_REJECTED reason=$expected" "$serial"; then
    echo "expected ELF rejection reason missing: $expected" >&2
    exit 1
  fi
}

run_rejection "$BAD_MAGIC" BadMagic bad-magic
run_rejection "$BAD_FLAGS" WriteExecute write-execute
echo "QEMU ELF rejection tests passed"
