#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD_DIR=${NORTHSTAR_KERNEL_BUILD_DIR:-"$ROOT/build"}
TARGET=x86_64-unknown-none
COMPAT_BUILD=${NORTHSTAR_COMPAT_BUILD:-0}
case "$COMPAT_BUILD" in
  0|1) ;;
  *) echo "NORTHSTAR_COMPAT_BUILD must be 0 or 1" >&2; exit 1 ;;
esac
ROOT_SHELL_BUILD=0
if [ "$COMPAT_BUILD" != 1 ]; then
  if [ "${NORTHSTAR_SERIAL_SHELL:-0}" = 1 ] \
    || [ "${NORTHSTAR_SERIAL_SHELL_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_SERIAL_CONSOLE:-0}" = 1 ]; then
    ROOT_SHELL_BUILD=1
  elif [ "${NORTHSTAR_FAT16_TEST+x}" = x ] \
    || [ "${NORTHSTAR_FAT16_USER_ABI_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_FAT16_PROCESS_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_ATA_PIO_TEST+x}" = x ] \
    || [ "${NORTHSTAR_TIMER_PREEMPTION_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_IDLE_TASK_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_PROCESS_LIFECYCLE_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_USER_FAULT_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_ELF_PAGE_PERMISSIONS_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_KERNEL_EXCEPTION_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_FRAME_ALLOCATOR_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_HIGH_FRAME_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_DEMAND_PAGING_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_BRK_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_AGENT_CONTRACT_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_AGENT_CONTRACT_AUDIT_FULL_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_AGENT_CONTRACT_AUDIT_INTEGRITY_TAMPER_TEST:-0}" = 1 ]; then
    ROOT_SHELL_BUILD=0
  else
    ROOT_SHELL_BUILD=1
  fi
fi
FAT16_BOOT_BUILD=0
if [ "$COMPAT_BUILD" != 1 ] \
  && { [ "$ROOT_SHELL_BUILD" = 1 ] \
    || [ "${NORTHSTAR_FAT16_BOOT:-0}" = 1 ] \
    || [ "${NORTHSTAR_FAT16_TEST+x}" = x ] \
    || [ "${NORTHSTAR_FAT16_USER_ABI_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_FAT16_PROCESS_TEST:-0}" = 1 ]; }; then
  FAT16_BOOT_BUILD=1
fi
BIOS_STAGE_USER_ELF=1
if [ "$FAT16_BOOT_BUILD" = 1 ]; then
  BIOS_STAGE_USER_ELF=0
fi

AS=${NORTHSTAR_X86_AS:-x86_64-linux-gnu-as}
LD=${NORTHSTAR_X86_LD:-x86_64-linux-gnu-ld}
OBJCOPY=${NORTHSTAR_X86_OBJCOPY:-x86_64-linux-gnu-objcopy}

for tool in cargo rustc rustup python3 cp "$AS" "$LD" "$OBJCOPY"; do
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
if [ "$ROOT_SHELL_BUILD" = 1 ] \
  || [ "${NORTHSTAR_FAT16_BOOT:-0}" = 1 ] \
  || [ "${NORTHSTAR_FAT16_USER_ABI_TEST:-0}" = 1 ] \
  || [ "${NORTHSTAR_FAT16_PROCESS_TEST:-0}" = 1 ] \
  || [ "${NORTHSTAR_SERIAL_SHELL:-0}" = 1 ] \
  || [ "${NORTHSTAR_SERIAL_SHELL_TEST:-0}" = 1 ] \
  || [ "${NORTHSTAR_SERIAL_CONSOLE:-0}" = 1 ] \
  || [ "${NORTHSTAR_FAT16_TEST+x}" = x ]; then
  echo "FAT16 boot build: enabling size optimization for the BIOS real-mode load window"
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
STAGE2_OBJ="$BUILD_DIR/boot-stage2.o"
STAGE2_BIN="$BUILD_DIR/boot-stage2.bin"
IMAGE="$BUILD_DIR/northstar-kernel.img"
"$OBJCOPY" -O binary "$KERNEL_ELF" "$KERNEL_PAYLOAD"

if [ "${NORTHSTAR_USER_ELF+x}" = x ]; then
  cp "$NORTHSTAR_USER_ELF" "$USER_ELF"
elif [ "$ROOT_SHELL_BUILD" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-root-shell.o"
  "$AS" --64 "$ROOT/src/user_task_root_shell.S" -o "$USER_OBJ"
  "$LD" -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_FAT16_USER_ABI_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-fat16-abi.o"
  "$AS" --64 "$ROOT/src/user_task_a_fat16_abi.S" -o "$USER_OBJ"
  "$LD" -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_ELF_PAGE_PERMISSIONS_TEST:-0}" = 1 ]; then
  PERMISSION_SCENARIO=${NORTHSTAR_ELF_PAGE_PERMISSION_SCENARIO:-1}
  case "$PERMISSION_SCENARIO" in
    1|2|3) ;;
    *) echo "invalid ELF page-permission scenario: $PERMISSION_SCENARIO" >&2; exit 1 ;;
  esac
  USER_OBJ="$BUILD_DIR/user-task-a-permissions.o"
  "$AS" --64 --defsym=ELF_PAGE_PERMISSION_SCENARIO="$PERMISSION_SCENARIO" \
    "$ROOT/src/user_task_a_permissions.S" -o "$USER_OBJ"
  "$LD" -m elf_x86_64 -T "$ROOT/user_elf_permissions.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_BRK_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-brk.o"
  "$AS" --64 "$ROOT/src/user_task_a_brk.S" -o "$USER_OBJ"
  "$LD" -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_DEMAND_PAGING_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-demand.o"
  "$AS" --64 "$ROOT/src/user_task_a_demand.S" -o "$USER_OBJ"
  "$LD" -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_PROCESS_LIFECYCLE_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-process.o"
  "$AS" --64 "$ROOT/src/user_task_a_process.S" -o "$USER_OBJ"
  "$LD" -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_USER_FAULT_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-fault.o"
  "$AS" --64 "$ROOT/src/user_task_a_fault.S" -o "$USER_OBJ"
  "$LD" -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_IDLE_TASK_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-idle.o"
  "$AS" --64 "$ROOT/src/user_task_a_idle.S" -o "$USER_OBJ"
  "$LD" -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_TIMER_PREEMPTION_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-timer.o"
  "$AS" --64 "$ROOT/src/user_task_timer_a.S" -o "$USER_OBJ"
  "$LD" -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_AGENT_CONTRACT_AUDIT_FULL_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-tasks-agent-contract-audit-full.o"
  "$AS" --64 "$ROOT/src/user_task_a_agent_contract_audit_full.S" -o "$USER_OBJ"
  "$LD" -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_AGENT_CONTRACT_AUDIT_INTEGRITY_TAMPER_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-agent-contract-audit-integrity-tamper.o"
  "$AS" --64 "$ROOT/src/user_task_a_agent_contract_audit_integrity_tamper.S" -o "$USER_OBJ"
  "$LD" -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_AGENT_CONTRACT_LIFECYCLE_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-agent-contract-lifecycle.o"
  "$AS" --64 "$ROOT/src/user_task_a_agent_contract_lifecycle.S" -o "$USER_OBJ"
  "$LD" -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_AGENT_CONTRACT_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-agent-contract.o"
  "$AS" --64 "$ROOT/src/user_task_a_agent_contract.S" -o "$USER_OBJ"
  "$LD" -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
else
  USER_OBJ="$BUILD_DIR/user-task-a.o"
  "$AS" --64 "$ROOT/src/user_task_a.S" -o "$USER_OBJ"
  "$LD" -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
fi

"$AS" --32 "$ROOT/src/boot_sector.S" -o "$BOOT_OBJ"
"$LD" -m elf_i386 -Ttext 0x7c00 -e boot_sector_entry --build-id=none \
  --oformat binary -o "$BOOT_BIN" "$BOOT_OBJ"
"$AS" --32 "$ROOT/src/boot_stage2.S" -o "$STAGE2_OBJ"
"$LD" -m elf_i386 -Ttext 0x8000 -e stage2_entry --build-id=none \
  --oformat binary -o "$STAGE2_BIN" "$STAGE2_OBJ"

python3 - "$BOOT_BIN" "$STAGE2_BIN" "$KERNEL_PAYLOAD" "$USER_ELF" "$IMAGE" "$BIOS_STAGE_USER_ELF" <<'PY'
from pathlib import Path
import zlib
import sys
boot_path, stage2_path, kernel_path, user_path, image_path = map(Path, sys.argv[1:6])
stage_user_elf = sys.argv[6] == "1"
boot = bytearray(boot_path.read_bytes())
stage2 = bytearray(stage2_path.read_bytes())
kernel = kernel_path.read_bytes()
user_elf = user_path.read_bytes()
staged_elf = user_elf if stage_user_elf else b""

SECTOR = 512
FLOPPY_SECTORS = 2880
STAGE2_SECTORS = 4
STAGE2_BYTES = STAGE2_SECTORS * SECTOR
STAGE2_LBA = 1
KERNEL_LBA = STAGE2_LBA + STAGE2_SECTORS
MAX_LOAD_SECTORS = 896  # physical range [0x10000, 0x80000)
MAX_STAGED_USER_SECTORS = 120
if len(boot) != SECTOR or boot[510:512] != b"\x55\xaa":
    raise SystemExit("invalid BIOS boot sector or signature")
if len(stage2) > STAGE2_BYTES:
    raise SystemExit(f"BIOS stage 2 is {len(stage2)} bytes; fixed stage-2 area is {STAGE2_BYTES} bytes")
stage2.extend(bytes(STAGE2_BYTES - len(stage2)))
if not kernel:
    raise SystemExit("kernel payload must not be empty")
if not user_elf:
    raise SystemExit("user ELF must not be empty")
if stage_user_elf and len(user_elf) > MAX_STAGED_USER_SECTORS * SECTOR:
    raise SystemExit(f"user ELF exceeds the {MAX_STAGED_USER_SECTORS}-sector staging limit")
kernel_sectors = (len(kernel) + SECTOR - 1) // SECTOR
user_sectors = (len(staged_elf) + SECTOR - 1) // SECTOR
total_sectors = kernel_sectors + user_sectors
if not 1 <= total_sectors <= MAX_LOAD_SECTORS:
    raise SystemExit(
        f"kernel + user ELF needs {total_sectors} sectors; physical load window supports at most {MAX_LOAD_SECTORS}"
    )
if KERNEL_LBA + total_sectors > FLOPPY_SECTORS:
    raise SystemExit("kernel + user ELF payload exceeds the 1.44 MiB BIOS floppy")


def patch_unique(target: bytearray, marker: bytes, value: bytes, name: str) -> None:
    positions = [offset for offset in range(len(target)) if target.startswith(marker, offset)]
    if len(positions) != 1:
        raise SystemExit(f"expected one {name} marker; found {len(positions)}")
    offset = positions[0]
    target[offset:offset + len(value)] = value


payload = bytearray(total_sectors * SECTOR)
payload[:len(kernel)] = kernel
user_payload_offset = kernel_sectors * SECTOR
payload[user_payload_offset:user_payload_offset + len(staged_elf)] = staged_elf
payload_crc32 = zlib.crc32(payload) & 0xffffffff
patch_unique(stage2, b"\x53\x4b", kernel_sectors.to_bytes(2, "little"), "kernel-sector count")
patch_unique(stage2, b"\x53\x55", user_sectors.to_bytes(2, "little"), "user-ELF sector count")
patch_unique(stage2, b"\xef\xbe\xad\xde", len(kernel).to_bytes(4, "little"), "kernel byte count")
patch_unique(stage2, b"\xbe\xba\xfe\xca", len(staged_elf).to_bytes(4, "little"), "user-ELF byte count")
patch_unique(stage2, b"\xdf\x9b\x57\x13", payload_crc32.to_bytes(4, "little"), "payload CRC32")

image = bytearray(FLOPPY_SECTORS * SECTOR)
image[:SECTOR] = boot
image[STAGE2_LBA * SECTOR:KERNEL_LBA * SECTOR] = stage2
kernel_offset = KERNEL_LBA * SECTOR
image[kernel_offset:kernel_offset + len(kernel)] = kernel
user_offset = kernel_offset + kernel_sectors * SECTOR
image[user_offset:user_offset + len(staged_elf)] = staged_elf
image_path.write_bytes(image)
print(f"BIOS payload sectors: {total_sectors} (kernel={kernel_sectors}, user_elf={user_sectors})")
print(f"BIOS multistage layout: stage2={STAGE2_SECTORS} sectors (LBA {STAGE2_LBA}), kernel_lba={KERNEL_LBA}, crc32=0x{payload_crc32:08x}")
if stage_user_elf:
    print(f"User ELF: {user_path} ({len(user_elf)} bytes, disk LBA {KERNEL_LBA + kernel_sectors})")
else:
    print(f"User ELF: {user_path} ({len(user_elf)} bytes, staged_from=fat16_root_only)")
print(f"Image: {image_path}")
print(f"Kernel payload bytes: {len(kernel)}; BIOS physical load window: {MAX_LOAD_SECTORS * SECTOR} bytes (0x10000..0x80000)")
PY

if [ "$ROOT_SHELL_BUILD" = 1 ]; then
  CHILD_OBJ="$BUILD_DIR/user-task-root-shell-child.o"
  CHILD_ELF="$BUILD_DIR/northstar-root-shell-child.elf"
  ROOT_DISK="$BUILD_DIR/northstar-fat16-root.img"
  "$AS" --64 "$ROOT/src/user_task_root_shell_child.S" -o "$CHILD_OBJ"
  "$LD" -m elf_x86_64 -T "$ROOT/user_elf.ld" --build-id=none \
    -o "$CHILD_ELF" "$CHILD_OBJ"
  python3 - "$ROOT_DISK" "$USER_ELF" "$CHILD_ELF" <<'PY'
from pathlib import Path
import math
import struct
import sys

image_path, init_path, child_path = map(Path, sys.argv[1:])
files = [
    (b"INIT    ELF", init_path.read_bytes()),
    (b"CHILD   ELF", child_path.read_bytes()),
    (b"README  TXT", b"Northstar OS_ROOT FAT16 volume.\r\n"),
]
if any(not data for _, data in files):
    raise SystemExit("root volume files must not be empty")
if len(files[0][1]) > 120 * 512:
    raise SystemExit("INIT.ELF exceeds the BIOS staging limit")
if len(files[1][1]) > 60 * 1024:
    raise SystemExit("CHILD.ELF exceeds the process loader limit")

SECTOR = 512
TOTAL_SECTORS = 32768
FAT_SECTORS = 128
ROOT_ENTRIES = 512
ROOT_SECTORS = ROOT_ENTRIES * 32 // SECTOR
DATA_START = 1 + 2 * FAT_SECTORS + ROOT_SECTORS
CLUSTER_COUNT = TOTAL_SECTORS - DATA_START
if not 4085 <= CLUSTER_COUNT <= 65524:
    raise SystemExit(f"image geometry is not FAT16: {CLUSTER_COUNT} clusters")

image = bytearray(TOTAL_SECTORS * SECTOR)
boot = memoryview(image)[:SECTOR]
boot[0:3] = b"\xeb\x3c\x90"
boot[3:11] = b"NORTHSTR"
struct.pack_into("<H", boot, 11, SECTOR)
boot[13] = 1
struct.pack_into("<H", boot, 14, 1)
boot[16] = 2
struct.pack_into("<H", boot, 17, ROOT_ENTRIES)
struct.pack_into("<H", boot, 19, 0)
boot[21] = 0xF8
struct.pack_into("<H", boot, 22, FAT_SECTORS)
struct.pack_into("<HH", boot, 24, 63, 16)
struct.pack_into("<I", boot, 28, 0)
struct.pack_into("<I", boot, 32, TOTAL_SECTORS)
boot[36] = 0x80
boot[38] = 0x29
struct.pack_into("<I", boot, 39, 0x4E535441)
boot[43:54] = b"NORTHSTAR  "
boot[54:62] = b"FAT16   "
boot[510:512] = b"\x55\xaa"

fat = bytearray(FAT_SECTORS * SECTOR)
def set_fat(cluster, value):
    struct.pack_into("<H", fat, cluster * 2, value)
set_fat(0, 0xFFF8)
set_fat(1, 0xFFFF)
root_start = (1 + 2 * FAT_SECTORS) * SECTOR
root = memoryview(image)[root_start:root_start + ROOT_SECTORS * SECTOR]
next_cluster = 2
for slot, (name, contents) in enumerate(files):
    cluster_count = max(1, math.ceil(len(contents) / SECTOR))
    if next_cluster + cluster_count - 2 > CLUSTER_COUNT:
        raise SystemExit(f"FAT16 data region exhausted while adding {name!r}")
    clusters = list(range(next_cluster, next_cluster + cluster_count))
    for index, cluster in enumerate(clusters):
        set_fat(cluster, clusters[index + 1] if index + 1 < len(clusters) else 0xFFFF)
        offset = (DATA_START + cluster - 2) * SECTOR
        chunk = contents[index * SECTOR:(index + 1) * SECTOR]
        image[offset:offset + len(chunk)] = chunk
    offset = slot * 32
    root[offset:offset + 11] = name
    root[offset + 11] = 0x20
    struct.pack_into("<H", root, offset + 26, clusters[0])
    struct.pack_into("<I", root, offset + 28, len(contents))
    next_cluster += cluster_count

for copy in range(2):
    start = (1 + copy * FAT_SECTORS) * SECTOR
    image[start:start + len(fat)] = fat
image_path.write_bytes(image)
print(f"Default FAT16 root image: {image_path} ({TOTAL_SECTORS} sectors, files=INIT.ELF,CHILD.ELF,README.TXT)")
PY
fi
