#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-static-pie.XXXXXX")
SERIAL="$BUILD_DIR/kernel.serial"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${NORTHSTAR_QEMU_TIMEOUT:-45s}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

for tool in "$QEMU" timeout as ld readelf python3; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required static-PIE test tool not found: $tool" >&2
    exit 1
  }
done

as --64 "$ROOT/src/user_task_static_pie.S" -o "$BUILD_DIR/user-task-static-pie.o"
ld -m elf_x86_64 -pie --no-dynamic-linker -z max-page-size=0x1000 \
  -T "$ROOT/user_elf_static_pie.ld" --build-id=none \
  -o "$BUILD_DIR/northstar-static-pie.elf" "$BUILD_DIR/user-task-static-pie.o"

# GNU ld emits process-loader tags irrelevant to this no-interpreter test image.
# Keep the four tags the kernel profile consumes, preserve its RELA table, and
# replace all other dynamic entries with canonical DT_NULL padding.
python3 - "$BUILD_DIR/northstar-static-pie.elf" <<'PY'
from pathlib import Path
import struct
import sys

path = Path(sys.argv[1])
image = bytearray(path.read_bytes())
if image[:4] != b"\x7fELF" or image[4] != 2 or image[5] != 1:
    raise SystemExit("linker output is not ELF64 little-endian")
if struct.unpack_from("<HH", image, 16) != (3, 62):
    raise SystemExit("linker output is not x86_64 ET_DYN")
phoff = struct.unpack_from("<Q", image, 32)[0]
phentsize, phnum = struct.unpack_from("<HH", image, 54)
loads = []
dynamics = []
for index in range(phnum):
    at = phoff + index * phentsize
    kind, flags = struct.unpack_from("<II", image, at)
    offset, vaddr = struct.unpack_from("<QQ", image, at + 8)
    filesz, memsz = struct.unpack_from("<QQ", image, at + 32)
    if kind == 1:
        if flags & 3 == 3:
            raise SystemExit("PIE fixture contains a W+X PT_LOAD")
        loads.append((offset, vaddr, filesz, memsz, flags))
    elif kind == 2:
        dynamics.append((offset, vaddr, filesz, memsz))
    elif kind not in (0,):
        raise SystemExit(f"unsupported fixture program header type {kind}")
if len(loads) != 2 or len(dynamics) != 1:
    raise SystemExit(f"unexpected fixture PHDR profile: loads={len(loads)} dynamic={len(dynamics)}")
loads.sort(key=lambda item: item[1])
dyn_offset, dyn_vaddr, dyn_filesz, dyn_memsz = dynamics[0]
if dyn_filesz == 0 or dyn_filesz % 16 or dyn_filesz > dyn_memsz:
    raise SystemExit("invalid PT_DYNAMIC bounds")
known = {}
for at in range(dyn_offset, dyn_offset + dyn_filesz, 16):
    tag, value = struct.unpack_from("<QQ", image, at)
    if tag == 0:
        break
    if tag in (7, 8, 9, 0x6FFFFFF9):
        if tag in known:
            raise SystemExit(f"duplicate fixture dynamic tag {tag:#x}")
        known[tag] = value
else:
    raise SystemExit("linker output has no terminating DT_NULL")
if not all(tag in known for tag in (7, 8, 9, 0x6FFFFFF9)):
    raise SystemExit(f"missing required relative-relocation tags: {known}")
if known[8] != 24 or known[9] != 24 or known[0x6FFFFFF9] != 1:
    raise SystemExit(f"fixture must carry exactly one ELF64 RELA: {known}")
rela_vaddr = known[7]
rela_file = None
for offset, vaddr, filesz, _memsz, _flags in loads:
    if vaddr <= rela_vaddr and rela_vaddr + known[8] <= vaddr + filesz:
        rela_file = offset + (rela_vaddr - vaddr)
        break
if rela_file is None or rela_file + 24 > len(image):
    raise SystemExit("DT_RELA does not point into file-backed PT_LOAD bytes")
r_offset, r_info, addend = struct.unpack_from("<QQq", image, rela_file)
if r_info != 8 or addend <= 0:
    raise SystemExit("fixture is not one symbol-zero R_X86_64_RELATIVE relocation")
target_load = next((item for item in loads if item[1] <= r_offset and r_offset + 8 <= item[1] + item[3]), None)
if target_load is None or not (target_load[4] & 2) or target_load[4] & 1:
    raise SystemExit("relative relocation target is not writable and non-executable")
entry = struct.unpack_from("<Q", image, 24)[0]
if not any(flags & 1 and vaddr <= entry < vaddr + filesz for _off, vaddr, filesz, _memsz, flags in loads):
    raise SystemExit("fixture entry is not file-backed executable")
entries = [(7, known[7]), (8, known[8]), (9, known[9]), (0x6FFFFFF9, known[0x6FFFFFF9])]
entries.extend([(0, 0)] * (dyn_filesz // 16 - len(entries)))
for index, item in enumerate(entries):
    struct.pack_into("<QQ", image, dyn_offset + index * 16, *item)
path.write_bytes(image)
print(f"Static PIE fixture profile: ET_DYN, PT_LOAD={len(loads)} (RX/RW, W^X-free), PT_DYNAMIC={dyn_filesz} bytes, one symbol-zero R_X86_64_RELATIVE at {r_offset:#x} with addend {addend:#x}")
PY

readelf -h "$BUILD_DIR/northstar-static-pie.elf" | grep -E 'Type:[[:space:]]+DYN'
readelf -lW "$BUILD_DIR/northstar-static-pie.elf" | grep -E 'LOAD|DYNAMIC'
readelf -dW "$BUILD_DIR/northstar-static-pie.elf" | grep -E 'RELA|RELACOUNT|NULL'
readelf -rW "$BUILD_DIR/northstar-static-pie.elf" | grep -F 'R_X86_64_RELATIVE'

NORTHSTAR_COMPAT_BUILD=1 \
NORTHSTAR_USER_ELF="$BUILD_DIR/northstar-static-pie.elf" \
NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/build" \
  sh "$ROOT/build.sh"

set +e
timeout "$TIMEOUT" "$QEMU" \
  -machine pc,accel=tcg \
  -cpu max \
  -m 64M \
  -drive "file=$BUILD_DIR/build/northstar-kernel.img,format=raw,if=floppy" \
  -boot order=a \
  -serial "file:$SERIAL" \
  -monitor none \
  -display none \
  -no-reboot \
  -no-shutdown \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
status=$?
set -e
printf 'QEMU static-PIE serial output:\n'
cat "$SERIAL"
if [ "$status" -ne 33 ]; then
  echo "QEMU exited with status $status (expected 33 from successful static-PIE/scheduler assertions)" >&2
  exit 1
fi
required_markers='NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_DYN source=floppy
NORTHSTAR_STATIC_PIE_RELATIVE_RELOCATION_OK task=2 cpl=3
NORTHSTAR_CPL3_ENTER task=2 cpl=3
NORTHSTAR_ELF_RW_SEGMENT_OK task=2
NORTHSTAR_TASK_STATES task=2:faulted task=3:exited
NORTHSTAR_CPL3_SCHEDULER_OK root_principal=1 root_task=1 syscall_policy=restricted page_isolation=1 ipc_siblings=1 ipc_blocking=1'
printf '%s\n' "$required_markers" | while IFS= read -r marker; do
  if ! grep -Fq "$marker" "$SERIAL"; then
    echo "required static-PIE BIOS/QEMU evidence missing: $marker" >&2
    exit 1
  fi
done
if grep -Fq 'NORTHSTAR_KERNEL_FAIL' "$SERIAL" || grep -Fq 'NORTHSTAR_KERNEL_PANIC' "$SERIAL"; then
  echo "kernel reported a static-PIE invariant failure" >&2
  exit 1
fi
echo "BIOS/QEMU static PIE execution, relative relocation, RW data, W^X-separated mappings, IPC, and fault/scheduler regression passed"
