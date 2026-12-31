#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUILD_DIR=${NORTHSTAR_KERNEL_BUILD_DIR:-"$ROOT/build"}
TARGET=x86_64-unknown-none
COMPAT_BUILD=${NORTHSTAR_COMPAT_BUILD:-0}
E1000_TEST=${NORTHSTAR_E1000_TEST:-0}
PCI_MSI_TEST=${NORTHSTAR_PCI_MSI_TEST:-0}
TIMER_PREEMPTION_PROFILE=${NORTHSTAR_TIMER_PREEMPTION_PROFILE:-0}
TCP_USER_API_TEST=${NORTHSTAR_TCP_USER_API_TEST:-0}
UDP_USER_API_TEST=${NORTHSTAR_UDP_USER_API_TEST:-0}
NMI_TEST=${NORTHSTAR_KERNEL_NMI_TEST:-0}
MACHINE_CHECK_TEST=${NORTHSTAR_KERNEL_MACHINE_CHECK_TEST:-0}
case "$COMPAT_BUILD" in
  0|1) ;;
  *) echo "NORTHSTAR_COMPAT_BUILD must be 0 or 1" >&2; exit 1 ;;
esac
case "$E1000_TEST" in
  0|1) ;;
  *) echo "NORTHSTAR_E1000_TEST must be 0 or 1" >&2; exit 1 ;;
esac
case "$PCI_MSI_TEST" in
  0|1) ;;
  *) echo "NORTHSTAR_PCI_MSI_TEST must be 0 or 1" >&2; exit 1 ;;
esac
case "$TIMER_PREEMPTION_PROFILE" in
  0|1) ;;
  *) echo "NORTHSTAR_TIMER_PREEMPTION_PROFILE must be 0 or 1" >&2; exit 1 ;;
esac
case "$TCP_USER_API_TEST" in
  0|1) ;;
  *) echo "NORTHSTAR_TCP_USER_API_TEST must be 0 or 1" >&2; exit 1 ;;
esac
case "$UDP_USER_API_TEST" in
  0|1) ;;
  *) echo "NORTHSTAR_UDP_USER_API_TEST must be 0 or 1" >&2; exit 1 ;;
esac
case "$NMI_TEST" in
  0|1) ;;
  *) echo "NORTHSTAR_KERNEL_NMI_TEST must be 0 or 1" >&2; exit 1 ;;
esac
case "$MACHINE_CHECK_TEST" in
  0|1) ;;
  *) echo "NORTHSTAR_KERNEL_MACHINE_CHECK_TEST must be 0 or 1" >&2; exit 1 ;;
esac
if [ "$TCP_USER_API_TEST" = 1 ] && [ "$UDP_USER_API_TEST" = 1 ]; then
  echo "TCP and UDP user API tests cannot be combined" >&2
  exit 1
fi
if [ "$E1000_TEST" = 1 ]; then
  E1000_SCENARIO=${NORTHSTAR_E1000_TEST_SCENARIO:-pair}
  case "$E1000_SCENARIO" in
    absent|pair|link_timeout) ;;
    *) echo "NORTHSTAR_E1000_TEST_SCENARIO must be absent, pair, or link_timeout" >&2; exit 1 ;;
  esac
fi
if [ "$PCI_MSI_TEST" = 1 ]; then
  PCI_MSI_SCENARIO=${NORTHSTAR_PCI_MSI_TEST_SCENARIO:-present}
  case "$PCI_MSI_SCENARIO" in
    present|absent) ;;
    *) echo "NORTHSTAR_PCI_MSI_TEST_SCENARIO must be present or absent" >&2; exit 1 ;;
  esac
fi
ROOT_SHELL_BUILD=0
if [ "$COMPAT_BUILD" != 1 ]; then
  if [ "${NORTHSTAR_SERIAL_SHELL:-0}" = 1 ] \
    || [ "${NORTHSTAR_SERIAL_SHELL_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_SERIAL_CONSOLE:-0}" = 1 ] \
    || [ "$TCP_USER_API_TEST" = 1 ] \
    || [ "$UDP_USER_API_TEST" = 1 ]; then
    ROOT_SHELL_BUILD=1
  elif [ "${NORTHSTAR_FAT16_TEST+x}" = x ] \
    || [ "${NORTHSTAR_FAT32_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_FAT16_USER_ABI_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_FAT32_USER_ABI_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_FAT16_PROCESS_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_ATA_PIO_TEST+x}" = x ] \
    || [ "${NORTHSTAR_TIMER_PREEMPTION_TEST:-0}" = 1 ] \
    || [ "$TIMER_PREEMPTION_PROFILE" = 1 ] \
    || [ "${NORTHSTAR_IDLE_TASK_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_PROCESS_LIFECYCLE_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_USER_FAULT_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_ELF_PAGE_PERMISSIONS_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_KERNEL_EXCEPTION_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_KERNEL_DOUBLE_FAULT_TEST:-0}" = 1 ] \
    || [ "$NMI_TEST" = 1 ] \
    || [ "$MACHINE_CHECK_TEST" = 1 ] \
    || [ "${NORTHSTAR_KERNEL_WX_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_KERNEL_SMEP_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_KERNEL_SMAP_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_FRAME_ALLOCATOR_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_HIGH_FRAME_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_DEMAND_PAGING_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_ANON_RECLAIM_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_BRK_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_MMAP_PROTECTION_TEST:-0}" = 1 ] \
    || [ "$E1000_TEST" = 1 ] \
    || [ "$PCI_MSI_TEST" = 1 ]; then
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
    || [ "${NORTHSTAR_FAT32_USER_ABI_TEST:-0}" = 1 ] \
    || [ "${NORTHSTAR_FAT16_PROCESS_TEST:-0}" = 1 ]; }; then
  FAT16_BOOT_BUILD=1
fi
BIOS_STAGE_USER_ELF=1
if [ "$FAT16_BOOT_BUILD" = 1 ] \
  && [ "${NORTHSTAR_FAT32_USER_ABI_TEST:-0}" != 1 ]; then
  BIOS_STAGE_USER_ELF=0
fi
if [ "$E1000_TEST" = 1 ]; then
  BIOS_STAGE_USER_ELF=0
fi
if [ "$PCI_MSI_TEST" = 1 ]; then
  BIOS_STAGE_USER_ELF=0
fi

for tool in cargo rustc rustup as ld objcopy python3 cp gcc; do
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
# Fold identical code at link time so the default kernel remains inside the fixed BIOS window.
if [ "${CARGO_ENCODED_RUSTFLAGS+x}" = x ]; then
  RUSTFLAG_SEPARATOR=$(printf '\037')
  if [ -n "$CARGO_ENCODED_RUSTFLAGS" ]; then
    CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS}${RUSTFLAG_SEPARATOR}-C${RUSTFLAG_SEPARATOR}link-arg=--icf=all"
  else
    CARGO_ENCODED_RUSTFLAGS="-C${RUSTFLAG_SEPARATOR}link-arg=--icf=all"
  fi
  export CARGO_ENCODED_RUSTFLAGS
else
  RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }-C link-arg=--icf=all"
  export RUSTFLAGS
fi
if [ "$ROOT_SHELL_BUILD" = 1 ] \
  || [ "${NORTHSTAR_FAT16_BOOT:-0}" = 1 ] \
  || [ "${NORTHSTAR_FAT16_USER_ABI_TEST:-0}" = 1 ] \
  || [ "${NORTHSTAR_FAT32_USER_ABI_TEST:-0}" = 1 ] \
  || [ "${NORTHSTAR_FAT16_PROCESS_TEST:-0}" = 1 ] \
  || [ "${NORTHSTAR_FAT32_TEST:-0}" = 1 ] \
  || [ "${NORTHSTAR_SERIAL_SHELL:-0}" = 1 ] \
  || [ "${NORTHSTAR_SERIAL_SHELL_TEST:-0}" = 1 ] \
  || [ "${NORTHSTAR_SERIAL_CONSOLE:-0}" = 1 ] \
  || [ "${NORTHSTAR_FAT16_TEST+x}" = x ] \
  || [ "$E1000_TEST" = 1 ]; then
  echo "BIOS load-window build: enabling size optimization for the real-mode load window"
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
objcopy -O binary "$KERNEL_ELF" "$KERNEL_PAYLOAD"

if [ "${NORTHSTAR_USER_ELF+x}" = x ]; then
  cp "$NORTHSTAR_USER_ELF" "$USER_ELF"
elif [ "$ROOT_SHELL_BUILD" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-root-shell.o"
  as --64 "$ROOT/src/user_task_root_shell.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_FAT32_USER_ABI_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-fat32-abi.o"
  as --64 "$ROOT/src/user_task_a_fat32_abi.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_FAT16_USER_ABI_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-fat16-abi.o"
  as --64 "$ROOT/src/user_task_a_fat16_abi.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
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
  ld -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_MMAP_PROTECTION_TEST:-0}" = 1 ]; then
  PROTECTION_SCENARIO=${NORTHSTAR_MMAP_PROTECTION_SCENARIO:-committed}
  case "$PROTECTION_SCENARIO" in
    committed) PROTECTION_SCENARIO_ID=0 ;;
    lazy) PROTECTION_SCENARIO_ID=1 ;;
    *) echo "NORTHSTAR_MMAP_PROTECTION_SCENARIO must be committed or lazy" >&2; exit 1 ;;
  esac
  USER_OBJ="$BUILD_DIR/user-task-a-mmap-protection.o"
  as --64 --defsym=NORTHSTAR_MMAP_PROTECTION_SCENARIO="$PROTECTION_SCENARIO_ID" \
    "$ROOT/src/user_task_a_mmap_protection.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_mmap_protection.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_ANON_RECLAIM_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-anon-reclaim.o"
  as --64 "$ROOT/src/user_task_a_anonymous_reclaim.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_DEMAND_PAGING_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-demand.o"
  as --64 "$ROOT/src/user_task_a_demand.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_PROCESS_LIFECYCLE_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-process.o"
  as --64 "$ROOT/src/user_task_a_process.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_USER_FAULT_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-fault.o"
  as --64 "$ROOT/src/user_task_a_fault.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_IDLE_TASK_TEST:-0}" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-idle.o"
  as --64 "$ROOT/src/user_task_a_idle.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
elif [ "${NORTHSTAR_TIMER_PREEMPTION_TEST:-0}" = 1 ] \
  || [ "$TIMER_PREEMPTION_PROFILE" = 1 ]; then
  USER_OBJ="$BUILD_DIR/user-task-a-timer.o"
  as --64 "$ROOT/src/user_task_timer_a.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
else
  USER_OBJ="$BUILD_DIR/user-task-a.o"
  as --64 "$ROOT/src/user_task_a.S" -o "$USER_OBJ"
  ld -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf_compact.ld" --build-id=none \
    -o "$USER_ELF" "$USER_OBJ"
fi

HTTPGET_ELF=
if [ "$ROOT_SHELL_BUILD" = 1 ] && [ "${NORTHSTAR_USER_ELF+x}" != x ]; then
  HTTPGET_OBJ_DIR="$BUILD_DIR/http-get-objects"
  HTTPGET_ELF="$BUILD_DIR/northstar-httpget.elf"
  mkdir -p "$HTTPGET_OBJ_DIR"
  HTTPGET_FLAGS="-m64 -std=c11 -Wall -Wextra -Werror -Os -ffreestanding -fno-builtin -fno-stack-protector -fno-pic -fno-pie -fno-asynchronous-unwind-tables -fno-unwind-tables -mno-red-zone -mno-mmx -mno-sse -mno-sse2 -I$ROOT/src"
  for source in user_http_get_command.c user_http_url.c user_http_response.c user_dns_resolver.c user_dns_wire.c; do
    object="$HTTPGET_OBJ_DIR/${source%.c}.o"
    case "$source" in
      user_http_get_command.c)
        gcc $HTTPGET_FLAGS -c "$ROOT/src/$source" -o "$object"
        ;;
      user_dns_resolver.c)
        gcc $HTTPGET_FLAGS -DNORTHSTAR_DNS_RESOLVER_LIBRARY_ONLY=1 \
          -c "$ROOT/src/$source" -o "$object"
        ;;
      *)
        gcc $HTTPGET_FLAGS -c "$ROOT/src/$source" -o "$object"
        ;;
    esac
  done
  ld -m elf_x86_64 -s -z max-page-size=0x200 \
    -T "$ROOT/user_elf.ld" --build-id=none -o "$HTTPGET_ELF" \
    "$HTTPGET_OBJ_DIR/user_http_get_command.o" \
    "$HTTPGET_OBJ_DIR/user_http_url.o" \
    "$HTTPGET_OBJ_DIR/user_http_response.o" \
    "$HTTPGET_OBJ_DIR/user_dns_resolver.o" \
    "$HTTPGET_OBJ_DIR/user_dns_wire.o"
fi

HTTPD_ELF=
if [ "$ROOT_SHELL_BUILD" = 1 ] && [ "${NORTHSTAR_USER_ELF+x}" != x ]; then
  HTTPD_OBJ_DIR="$BUILD_DIR/httpd-objects"
  HTTPD_ELF="$BUILD_DIR/northstar-httpd.elf"
  if [ -n "${NORTHSTAR_HTTPD_ELF_OVERRIDE:-}" ]; then
    cp "$NORTHSTAR_HTTPD_ELF_OVERRIDE" "$HTTPD_ELF"
  else
    mkdir -p "$HTTPD_OBJ_DIR"
    HTTPD_FLAGS="-m64 -std=c11 -Wall -Wextra -Werror -Os -ffreestanding -fno-builtin -fno-stack-protector -fno-pic -fno-pie -fno-asynchronous-unwind-tables -fno-unwind-tables -mno-red-zone -mno-mmx -mno-sse -mno-sse2 -DNORTHSTAR_HTTP_MAX_REQUESTS=5 -I$ROOT/src"
    gcc $HTTPD_FLAGS -c "$ROOT/src/user_http_responder.c" -o "$HTTPD_OBJ_DIR/user_http_responder.o"
    ld -m elf_x86_64 -s -z max-page-size=0x200 \
      -T "$ROOT/user_elf.ld" --build-id=none -o "$HTTPD_ELF" \
      "$HTTPD_OBJ_DIR/user_http_responder.o"
  fi
fi

as --32 "$ROOT/src/boot_sector.S" -o "$BOOT_OBJ"
ld -m elf_i386 -Ttext 0x7c00 -e boot_sector_entry --build-id=none \
  --oformat binary -o "$BOOT_BIN" "$BOOT_OBJ"
as --32 "$ROOT/src/boot_stage2.S" -o "$STAGE2_OBJ"
ld -m elf_i386 -Ttext 0x8000 -e stage2_entry --build-id=none \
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
MAX_LOAD_SECTORS = 896  # physical range [0x0e000, 0x7e000)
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
print(f"Kernel payload bytes: {len(kernel)}; BIOS physical load window: {MAX_LOAD_SECTORS * SECTOR} bytes (0x0e000..0x7e000)")
PY

if [ "$ROOT_SHELL_BUILD" = 1 ]; then
  CHILD_OBJ="$BUILD_DIR/user-task-root-shell-child.o"
  CHILD_ELF="$BUILD_DIR/northstar-root-shell-child.elf"
  ROOT_DISK="$BUILD_DIR/northstar-fat16-root.img"
  as --64 "$ROOT/src/user_task_root_shell_child.S" -o "$CHILD_OBJ"
  ld -m elf_x86_64 -T "$ROOT/user_elf.ld" --build-id=none \
    -o "$CHILD_ELF" "$CHILD_OBJ"
  TCP_CHILD_ELF=
  if [ "$TCP_USER_API_TEST" = 1 ]; then
    TCP_CHILD_OBJ="$BUILD_DIR/user-task-tcp-api-child.o"
    TCP_CHILD_ELF="$BUILD_DIR/northstar-tcp-api-child.elf"
    as --64 "$ROOT/src/user_task_tcp_api_child.S" -o "$TCP_CHILD_OBJ"
    ld -m elf_x86_64 -T "$ROOT/user_elf.ld" --build-id=none \
      -o "$TCP_CHILD_ELF" "$TCP_CHILD_OBJ"
  fi
  UDP_CHILD_ELF=
  if [ "$UDP_USER_API_TEST" = 1 ]; then
    UDP_CHILD_OBJ="$BUILD_DIR/user-task-udp-api-child.o"
    UDP_CHILD_ELF="$BUILD_DIR/northstar-udp-api-child.elf"
    as --64 "$ROOT/src/user_task_udp_api_child.S" -o "$UDP_CHILD_OBJ"
    ld -m elf_x86_64 -T "$ROOT/user_elf.ld" --build-id=none \
      -o "$UDP_CHILD_ELF" "$UDP_CHILD_OBJ"
  fi
  set -- "$ROOT_DISK" "$USER_ELF" "$CHILD_ELF"
  if [ -n "$HTTPGET_ELF" ]; then
    set -- "$@" "$HTTPGET_ELF"
  fi
  if [ -n "$HTTPD_ELF" ]; then
    set -- "$@" "$HTTPD_ELF"
  fi
  if [ -n "$TCP_CHILD_ELF" ]; then
    set -- "$@" "$TCP_CHILD_ELF"
  fi
  if [ -n "$UDP_CHILD_ELF" ]; then
    set -- "$@" "$UDP_CHILD_ELF"
  fi
  python3 - "$@" <<'PY'
from pathlib import Path
import math
import struct
import sys

arguments = list(map(Path, sys.argv[1:]))
image_path, init_path, child_path = arguments[:3]
files = [
    (b"INIT    ELF", init_path.read_bytes()),
    (b"CHILD   ELF", child_path.read_bytes()),
]
for child_elf in arguments[3:]:
    lowered_name = child_elf.name.lower()
    if "httpget" in lowered_name:
        child_name = b"HTTPGET ELF"
    elif "httpd" in lowered_name:
        child_name = b"HTTPD   ELF"
    elif "udp" in lowered_name:
        child_name = b"UDPCHILDELF"
    else:
        child_name = b"TCPCHILDELF"
    files.append((child_name, child_elf.read_bytes()))
files.append((b"README  TXT", b"Northstar OS_ROOT FAT16 volume.\r\n"))
if any(not data for _, data in files):
    raise SystemExit("root volume files must not be empty")
if len(files[0][1]) > 120 * 512:
    raise SystemExit("INIT.ELF exceeds the BIOS staging limit")
if any(len(data) > 60 * 1024 for _, data in files[1:-1]):
    raise SystemExit("child ELF exceeds the process loader limit")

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
file_names = ",".join(name.decode("ascii").strip() for name, _ in files)
print(f"Default FAT16 root image: {image_path} ({TOTAL_SECTORS} sectors, files={file_names})")
PY
fi
