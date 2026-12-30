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
ld -m elf_x86_64 -pie --no-dynamic-linker -z relro \
  -z common-page-size=0x1000 -z max-page-size=0x200000 \
  -T "$ROOT/user_elf_static_pie.ld" --build-id=none \
  -o "$BUILD_DIR/northstar-static-pie.elf" "$BUILD_DIR/user-task-static-pie.o"

# GNU ld emits process-loader tags irrelevant to this no-interpreter test image.
# Keep the four tags the kernel profile consumes, preserve its RELA table, and
# replace all other dynamic entries with canonical DT_NULL padding.
python3 - "$BUILD_DIR/northstar-static-pie.elf" "$BUILD_DIR/relro-target-vaddr" <<'PY'
from pathlib import Path
import struct
import sys

path = Path(sys.argv[1])
image = bytearray(path.read_bytes())
if image[:4] != b"\x7fELF" or image[4] != 2 or image[5] != 1:
    raise SystemExit("linker output is not ELF64 little-endian")
elf_type, machine = struct.unpack_from("<HH", image, 16)
if machine != 62 or elf_type not in (2, 3):
    raise SystemExit("linker output is not an x86_64 executable image")
# GNU ld's explicit PHDRS script can label this no-interpreter PIE ET_EXEC.
# The fixture uses only position-independent code and RELATIVE relocations;
# normalize the ELF type so the BIOS test exercises the kernel's ET_DYN path.
if elf_type == 2:
    struct.pack_into("<H", image, 16, 3)
phoff = struct.unpack_from("<Q", image, 32)[0]
phentsize, phnum = struct.unpack_from("<HH", image, 54)
loads = []
dynamics = []
relros = []
max_load_alignment = 0
for index in range(phnum):
    at = phoff + index * phentsize
    kind, flags = struct.unpack_from("<II", image, at)
    offset, vaddr = struct.unpack_from("<QQ", image, at + 8)
    filesz, memsz = struct.unpack_from("<QQ", image, at + 32)
    if kind == 1:
        alignment = struct.unpack_from("<Q", image, at + 48)[0]
        if alignment > 1 and alignment & (alignment - 1):
            raise SystemExit(f"PT_LOAD p_align is not a power of two: {alignment:#x}")
        if alignment > 1 and offset % alignment != vaddr % alignment:
            raise SystemExit(f"PT_LOAD p_offset/p_vaddr violate p_align: {offset:#x}/{vaddr:#x}/{alignment:#x}")
        max_load_alignment = max(max_load_alignment, alignment)
        if flags & 3 == 3:
            raise SystemExit("PIE fixture contains a W+X PT_LOAD")
        loads.append((offset, vaddr, filesz, memsz, flags))
    elif kind == 2:
        dynamics.append((offset, vaddr, filesz, memsz))
    elif kind == 0x6474e552:
        relros.append((offset, vaddr, filesz, memsz))
    elif kind not in (0,):
        raise SystemExit(f"unsupported fixture program header type {kind}")
if len(loads) != 2 or len(dynamics) != 1 or len(relros) != 1:
    raise SystemExit(f"unexpected fixture PHDR profile: loads={len(loads)} dynamic={len(dynamics)} relro={len(relros)}")
loads.sort(key=lambda item: item[1])
nonempty_loads = [item for item in loads if item[3] > 0]
if max_load_alignment < 0x200000 or min(item[1] for item in nonempty_loads) != 0x1000:
    raise SystemExit(f"fixture must cover nonzero first PT_LOAD and 2 MiB p_align: align={max_load_alignment:#x} loads={loads}")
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
relro_offset, relro_vaddr, relro_filesz, relro_memsz = relros[0]
relro_end = relro_vaddr + relro_memsz
if relro_vaddr & 0xfff or relro_end & 0xfff or relro_memsz != 0x1000:
    raise SystemExit(f"RELRO must cover exactly one page with aligned boundaries: {relros[0]}")
if not (relro_vaddr <= r_offset and r_offset + 8 <= relro_end):
    raise SystemExit("RELRO page does not cover the relocation target")
relro_load = next((item for item in loads if item[1] <= relro_vaddr and relro_end <= item[1] + item[3]), None)
if relro_load is None or relro_load[4] & 3 != 2:
    raise SystemExit("RELRO page is not contained in a single RW, non-executable PT_LOAD")
relro_expected_offset = relro_load[0] + (relro_vaddr - relro_load[1])
if relro_offset != relro_expected_offset or relro_filesz > relro_memsz:
    raise SystemExit("RELRO file range is inconsistent with its PT_LOAD")
if relro_offset + relro_filesz > len(image):
    raise SystemExit("RELRO file range is past end of file")

# Resolve the two fixture symbols from .symtab and require the relocation slot
# to be the actual RELRO target, with the ordinary RW probe on the next page.
shoff = struct.unpack_from("<Q", image, 40)[0]
shentsize, shnum = struct.unpack_from("<HH", image, 58)
symbols = {}
for section_index in range(shnum):
    section_at = shoff + section_index * shentsize
    section_type = struct.unpack_from("<I", image, section_at + 4)[0]
    if section_type != 2:  # SHT_SYMTAB
        continue
    symbol_offset, symbol_size = struct.unpack_from("<QQ", image, section_at + 24)
    string_section_index = struct.unpack_from("<I", image, section_at + 40)[0]
    symbol_entry_size = struct.unpack_from("<Q", image, section_at + 56)[0]
    string_section_at = shoff + string_section_index * shentsize
    string_offset, string_size = struct.unpack_from("<QQ", image, string_section_at + 24)
    strings = image[string_offset:string_offset + string_size]
    for symbol_at in range(symbol_offset, symbol_offset + symbol_size, symbol_entry_size):
        name_offset = struct.unpack_from("<I", image, symbol_at)[0]
        if name_offset >= len(strings):
            continue
        name_end = strings.find(b"\0", name_offset)
        name = strings[name_offset:name_end].decode("ascii", "replace")
        value = struct.unpack_from("<Q", image, symbol_at + 8)[0]
        if name in ("static_pie_reloc_slot", "user_data_probe"):
            symbols[name] = value
if symbols.get("static_pie_reloc_slot") != r_offset:
    raise SystemExit(f"RELATIVE target is not static_pie_reloc_slot: target={r_offset:#x} symbols={symbols}")
if symbols.get("user_data_probe", 0) // 0x1000 != relro_end // 0x1000:
    raise SystemExit(f"ordinary RW probe is not on the page after RELRO: {symbols}")
entry = struct.unpack_from("<Q", image, 24)[0]
if not any(flags & 1 and vaddr <= entry < vaddr + filesz for _off, vaddr, filesz, _memsz, flags in loads):
    raise SystemExit("fixture entry is not file-backed executable")
entries = [(7, known[7]), (8, known[8]), (9, known[9]), (0x6FFFFFF9, known[0x6FFFFFF9])]
entries.extend([(0, 0)] * (dyn_filesz // 16 - len(entries)))
for index, item in enumerate(entries):
    struct.pack_into("<QQ", image, dyn_offset + index * 16, *item)
path.write_bytes(image)
Path(sys.argv[2]).write_text(f"0x{0x40000000 + r_offset:016x}\n")
print(f"Static PIE fixture profile: ET_DYN, PT_LOAD={len(loads)} (RX/RW, W^X-free, lowest={min(item[1] for item in nonempty_loads):#x}, max p_align={max_load_alignment:#x}), PT_DYNAMIC={dyn_filesz} bytes, PT_GNU_RELRO={relro_vaddr:#x}-{relro_end:#x}, one symbol-zero R_X86_64_RELATIVE at {r_offset:#x} with addend {addend:#x}; adjacent RW probe={symbols['user_data_probe']:#x}")
PY

readelf -h "$BUILD_DIR/northstar-static-pie.elf" | grep -E 'Type:[[:space:]]+DYN'
readelf -lW "$BUILD_DIR/northstar-static-pie.elf" | grep -E 'LOAD|DYNAMIC|GNU_RELRO'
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
RELRO_FAULT_ADDR=$(cat "$BUILD_DIR/relro-target-vaddr")
PFERR_PRESENT_WRITE_USER=0x0000000000000007
if ! grep -Fq "NORTHSTAR_USER_PAGE_FAULT task=2 addr=$RELRO_FAULT_ADDR error=$PFERR_PRESENT_WRITE_USER" "$SERIAL"; then
  echo "required RELRO present+write+user page-fault evidence missing at $RELRO_FAULT_ADDR" >&2
  exit 1
fi
if ! grep -Fq "NORTHSTAR_USER_FAULT task=2 cpl=3 vector=14 error=$PFERR_PRESENT_WRITE_USER cr2=$RELRO_FAULT_ADDR disposition=contained" "$SERIAL"; then
  echo "required RELRO CPL3 containment evidence missing at $RELRO_FAULT_ADDR" >&2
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
echo "BIOS/QEMU static PIE execution, relative relocation, page-aligned RELRO write protection, adjacent RW data, IPC, and fault/scheduler regression passed"
