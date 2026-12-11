#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD_DIR=${NORTHSTAR_KERNEL_BUILD_DIR:-"$ROOT/build"}
TARGET=x86_64-unknown-none

for tool in cargo rustc rustup as ld objcopy python3 cp; do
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
if [ "${NORTHSTAR_FAT16_BOOT:-0}" = 1 ] \
  || [ "${NORTHSTAR_FAT16_USER_ABI_TEST:-0}" = 1 ] \
  || [ "${NORTHSTAR_FAT16_PROCESS_TEST:-0}" = 1 ] \
  || [ "${NORTHSTAR_SERIAL_SHELL:-0}" = 1 ] \
  || [ "${NORTHSTAR_SERIAL_SHELL_TEST:-0}" = 1 ] \
  || [ "${NORTHSTAR_FAT16_TEST+x}" = x ]; then
  echo "FAT16 boot build: enabling size optimization for the 120-sector BIOS payload cap"
  CARGO_PROFILE_RELEASE_OPT_LEVEL=z CARGO_TARGET_DIR="$BUILD_DIR/cargo-target" cargo build \
    --manifest-path "$ROOT/Cargo.toml" \
    --target "$TARGET" --release
else
  CARGO_TARGET_DIR="$BUILD_DIR/cargo-target" cargo build \
    --manifest-path "$ROOT/Cargo.toml" \
    --target "$TARGET" --release
fi

KERNEL_ELF="$BUILD_DIR/cargo-target/$TARGET/release/northstar-kernel-x86_64"
KERNEL_PAYLOAD="$BUILD_DIR/northstar-kernel.payload"
USER_ELF="$BUILD_DIR/northstar-user-a.elf"
BOOT_OBJ="$BUILD_DIR/boot-sector.o"
BOOT_BIN="$BUILD_DIR/boot-sector.bin"
IMAGE="$BUILD_DIR/northstar-kernel.img"
objcopy -O binary "$KERNEL_ELF" "$KERNEL_PAYLOAD"

if [ "${NORTHSTAR_USER_ELF+x}" = x ]; then
  cp "$NORTHSTAR_USER_ELF" "$USER_ELF"
elif [ "${NORTHSTAR_SERIAL_SHELL:-0}" = 1 ] \
  || [ "${NORTHSTAR_SERIAL_SHELL_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-root-shell.o"
  as --64 "$ROOT/src/user_task_root_shell.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -T "$ROOT/user_elf.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_FAT16_USER_ABI_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-fat16-abi.o"
  as --64 "$ROOT/src/user_task_a_fat16_abi.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -T "$ROOT/user_elf.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_ELF_PAGE_PERMISSIONS_TEST:-0}" = 1 ]; then
  PERMISSION_SCENARIO=${NORTHSTAR_ELF_PAGE_PERMISSION_SCENARIO:-1}
  case "$PERMISSION_SCENARIO" in
    1|2|3) ;;
    *) echo "invalid ELF page-permission scenario: $PERMISSION_SCENARIO" >&2; exit 1 ;;
  esac
  USER_OBJ="$BUILD_DIR/user-task-a-permissions.o"
  as --64 --defsym=ELF_PAGE_PERMISSION_SCENARIO="$PERMISSION_SCENARIO" \
    "$ROOT/src/user_task_a_permissions.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -T "$ROOT/user_elf_permissions.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_BRK_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-brk.o"
  as --64 "$ROOT/src/user_task_a_brk.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -T "$ROOT/user_elf.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_DEMAND_PAGING_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-demand.o"
  as --64 "$ROOT/src/user_task_a_demand.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -T "$ROOT/user_elf.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_PROCESS_LIFECYCLE_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-process.o"
  as --64 "$ROOT/src/user_task_a_process.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -T "$ROOT/user_elf.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_USER_FAULT_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-fault.o"
  as --64 "$ROOT/src/user_task_a_fault.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -T "$ROOT/user_elf.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_IDLE_TASK_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-idle.o"
  as --64 "$ROOT/src/user_task_a_idle.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -T "$ROOT/user_elf.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_TIMER_PREEMPTION_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-timer.o"
  as --64 "$ROOT/src/user_task_timer_a.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -T "$ROOT/user_elf.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
else
  USER_OBJ="$BUILD_DIR/user-task-a.o"
  as --64 "$ROOT/src/user_task_a.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -T "$ROOT/user_elf.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
fi

as --32 "$ROOT/src/boot_sector.S" -o "$BOOT_OBJ"
ld -m elf_i386 -Ttext 0x7c00 -e boot_sector_entry --build-id=none \
  --oformat binary -o "$BOOT_BIN" "$BOOT_OBJ"

python3 - "$BOOT_BIN" "$KERNEL_PAYLOAD" "$USER_ELF" "$IMAGE" <<'PY'
from pathlib import Path
import sys

boot_path, kernel_path, user_path, image_path = map(Path, sys.argv[1:])
boot = bytearray(boot_path.read_bytes())
kernel = kernel_path.read_bytes()
user_elf = user_path.read_bytes()

SECTOR = 512
FLOPPY_SECTORS = 2880
BIOS_MAX_SECTORS = 120
if len(boot) != SECTOR or boot[510:512] != b"\x55\xaa":
    raise SystemExit("invalid BIOS boot sector or signature")
if not kernel:
    raise SystemExit("kernel payload must not be empty")
if not user_elf:
    raise SystemExit("user ELF must not be empty")
if len(user_elf) > BIOS_MAX_SECTORS * SECTOR:
    raise SystemExit("user ELF exceeds the BIOS staging limit")

kernel_sectors = (len(kernel) + SECTOR - 1) // SECTOR
user_sectors = (len(user_elf) + SECTOR - 1) // SECTOR
total_sectors = kernel_sectors + user_sectors
if not 1 <= total_sectors <= BIOS_MAX_SECTORS:
    raise SystemExit(
        f"kernel + user ELF needs {total_sectors} sectors; BIOS loader limit is {BIOS_MAX_SECTORS}"
    )
if kernel_sectors > 0x7F or len(kernel) > 0xFFFF:
    raise SystemExit("kernel sector metadata exceeds the boot handoff encoding")


def patch_unique(marker: bytes, value: bytes, name: str) -> None:
    positions = [offset for offset in range(len(boot)) if boot.startswith(marker, offset)]
    if len(positions) != 1:
        raise SystemExit(f"expected one {name} marker in boot sector; found {len(positions)}")
    offset = positions[0]
    boot[offset:offset + len(value)] = value


patch_unique(b"\x07\xb0", total_sectors.to_bytes(2, "little"), "total-sector count")
patch_unique(b"\x53\x4b", kernel_sectors.to_bytes(2, "little"), "kernel-sector count")
patch_unique(b"\xef\xbe\xad\xde", len(user_elf).to_bytes(4, "little"), "user-ELF size")

image = bytearray(FLOPPY_SECTORS * SECTOR)
image[:SECTOR] = boot
kernel_offset = SECTOR
image[kernel_offset:kernel_offset + len(kernel)] = kernel
user_offset = SECTOR + kernel_sectors * SECTOR
image[user_offset:user_offset + len(user_elf)] = user_elf
image_path.write_bytes(image)
print(f"BIOS payload sectors: {total_sectors} (kernel={kernel_sectors}, user_elf={user_sectors})")
print(f"User ELF: {user_path} ({len(user_elf)} bytes, disk LBA {1 + kernel_sectors})")
print(f"Image: {image_path}")
print(f"Kernel payload bytes: {len(kernel)} / {BIOS_MAX_SECTORS * SECTOR}")
PY
