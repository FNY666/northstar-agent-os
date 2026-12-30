#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BUILD_DIR=$(mktemp -d "${TMPDIR:-/tmp}/northstar-rtc-syscall.XXXXXX")
QEMU=${QEMU:-qemu-system-x86_64}
trap 'rm -rf "$BUILD_DIR"' EXIT HUP INT TERM

for tool in "$QEMU" python3 as ld; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "required RTC syscall QEMU test tool not found: $tool" >&2
    exit 1
  }
done

# Do not inherit selectors that could silently change the BIOS image or task model.
unset NORTHSTAR_COMPAT_BUILD NORTHSTAR_FAT16_BOOT NORTHSTAR_ATA_PIO_TEST \
  NORTHSTAR_TIMER_PREEMPTION_TEST NORTHSTAR_IDLE_TASK_TEST \
  NORTHSTAR_PROCESS_LIFECYCLE_TEST NORTHSTAR_USER_FAULT_TEST \
  NORTHSTAR_ELF_PAGE_PERMISSIONS_TEST NORTHSTAR_ELF_PAGE_PERMISSION_SCENARIO \
  NORTHSTAR_KERNEL_EXCEPTION_TEST NORTHSTAR_KERNEL_DOUBLE_FAULT_TEST \
  NORTHSTAR_KERNEL_NMI_TEST NORTHSTAR_KERNEL_MACHINE_CHECK_TEST \
  NORTHSTAR_KERNEL_WX_TEST NORTHSTAR_KERNEL_SMEP_TEST NORTHSTAR_KERNEL_SMAP_TEST \
  NORTHSTAR_FRAME_ALLOCATOR_TEST NORTHSTAR_HIGH_FRAME_TEST \
  NORTHSTAR_DEMAND_PAGING_TEST NORTHSTAR_BRK_TEST NORTHSTAR_FAT16_TEST \
  NORTHSTAR_FAT16_USER_ABI_TEST NORTHSTAR_FAT16_PROCESS_TEST \
  NORTHSTAR_FAT32_TEST NORTHSTAR_FAT32_USER_ABI_TEST \
  NORTHSTAR_SERIAL_SHELL_TEST NORTHSTAR_SERIAL_CONSOLE NORTHSTAR_SERIAL_SHELL \
  NORTHSTAR_TCP_USER_API_TEST NORTHSTAR_UDP_USER_API_TEST NORTHSTAR_E1000_TEST \
  NORTHSTAR_RTC_TEST NORTHSTAR_MONOTONIC_TIME_TEST || true

# This user ELF is the actual BIOS OS_ROOT shell task entry in the first boot.
as --64 --defsym=RTC_TEST_UNTRUSTED=0 \
  "$ROOT/tests/rtc-syscall-os-root.S" -o "$BUILD_DIR/rtc-os-root.o"
ld -m elf_x86_64 -s -z max-page-size=0x200 \
  -T "$ROOT/tests/rtc-syscall-elf.ld" --build-id=none \
  -o "$BUILD_DIR/rtc-os-root.elf" "$BUILD_DIR/rtc-os-root.o"

# The second boot starts task 3 (principal=untrusted) with the same syscall
# probes, adding its kernel-emitted CPL3/task-index marker.
as --64 --defsym=RTC_TEST_UNTRUSTED=1 \
  "$ROOT/tests/rtc-syscall-os-root.S" -o "$BUILD_DIR/rtc-untrusted.o"
ld -m elf_x86_64 -s -z max-page-size=0x200 \
  -T "$ROOT/tests/rtc-syscall-elf.ld" --build-id=none \
  -o "$BUILD_DIR/rtc-untrusted.elf" "$BUILD_DIR/rtc-untrusted.o"

if ! CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
  NORTHSTAR_MONOTONIC_TIME_TEST=1 \
  NORTHSTAR_SERIAL_SHELL=1 \
  NORTHSTAR_USER_ELF="$BUILD_DIR/rtc-os-root.elf" \
  NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/os-root/build" \
  sh "$ROOT/build.sh" >"$BUILD_DIR/os-root-build.log" 2>&1; then
  cat "$BUILD_DIR/os-root-build.log" >&2
  exit 1
fi
cat "$BUILD_DIR/os-root-build.log"

if ! CARGO_PROFILE_RELEASE_OPT_LEVEL=z \
  NORTHSTAR_MONOTONIC_TIME_TEST=1 \
  NORTHSTAR_FAT16_USER_ABI_TEST=1 \
  NORTHSTAR_USER_ELF="$BUILD_DIR/rtc-untrusted.elf" \
  NORTHSTAR_KERNEL_BUILD_DIR="$BUILD_DIR/untrusted/build" \
  sh "$ROOT/build.sh" >"$BUILD_DIR/untrusted-build.log" 2>&1; then
  cat "$BUILD_DIR/untrusted-build.log" >&2
  exit 1
fi
cat "$BUILD_DIR/untrusted-build.log"

python3 - "$QEMU" "$BUILD_DIR" <<'PY'
from __future__ import annotations
import datetime as dt
import json
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

qemu = sys.argv[1]
work = Path(sys.argv[2])
fixed_base = dt.datetime(2024, 2, 29, 12, 34, 0, tzinfo=dt.timezone.utc)


def make_fat16(path: Path, elf_path: Path) -> None:
    elf = elf_path.read_bytes()
    if not elf or len(elf) > 60 * 1024:
        raise RuntimeError(f"invalid INIT.ELF fixture size: {len(elf)}")
    sector = 512
    total_sectors = 32768
    fat_sectors = 128
    root_entries = 512
    root_sectors = root_entries * 32 // sector
    data_start = 1 + 2 * fat_sectors + root_sectors
    cluster_count = total_sectors - data_start
    if not 4085 <= cluster_count <= 65524:
        raise RuntimeError(f"test image is not FAT16: {cluster_count} clusters")
    image = bytearray(total_sectors * sector)
    boot = memoryview(image)[:sector]
    boot[0:3] = b"\xeb\x3c\x90"
    boot[3:11] = b"NORTHSTR"
    struct.pack_into("<H", boot, 11, sector)
    boot[13] = 1
    struct.pack_into("<H", boot, 14, 1)
    boot[16] = 2
    struct.pack_into("<H", boot, 17, root_entries)
    struct.pack_into("<H", boot, 19, 0)
    boot[21] = 0xF8
    struct.pack_into("<H", boot, 22, fat_sectors)
    struct.pack_into("<HH", boot, 24, 63, 16)
    struct.pack_into("<I", boot, 28, 0)
    struct.pack_into("<I", boot, 32, total_sectors)
    boot[36] = 0x80
    boot[38] = 0x29
    struct.pack_into("<I", boot, 39, 0x4E535441)
    boot[43:54] = b"NORTHSTAR  "
    boot[54:62] = b"FAT16   "
    boot[510:512] = b"\x55\xaa"

    fat = bytearray(fat_sectors * sector)
    struct.pack_into("<H", fat, 0, 0xFFF8)
    struct.pack_into("<H", fat, 2, 0xFFFF)
    cluster_count_for_elf = max(1, (len(elf) + sector - 1) // sector)
    for index in range(cluster_count_for_elf):
        cluster = 2 + index
        next_cluster = 0xFFFF if index + 1 == cluster_count_for_elf else cluster + 1
        struct.pack_into("<H", fat, cluster * 2, next_cluster)
    for copy in range(2):
        begin = (1 + copy * fat_sectors) * sector
        image[begin:begin + len(fat)] = fat

    root_offset = (1 + 2 * fat_sectors) * sector
    entry = memoryview(image)[root_offset:root_offset + 32]
    entry[:11] = b"INIT    ELF"
    entry[11] = 0x20
    struct.pack_into("<H", entry, 26, 2)
    struct.pack_into("<I", entry, 28, len(elf))
    file_offset = data_start * sector
    image[file_offset:file_offset + len(elf)] = elf
    path.write_bytes(image)


def qmp_read(stream, request_id):
    while True:
        line = stream.readline()
        if not line:
            raise RuntimeError("QMP connection closed")
        response = json.loads(line)
        if response.get("id") != request_id:
            continue
        if "error" in response:
            raise RuntimeError(f"QMP error: {response['error']!r}")
        return response.get("return")


def qmp_call(stream, request_id, command, arguments=None):
    request_id += 1
    message = {"execute": command, "id": request_id}
    if arguments is not None:
        message["arguments"] = arguments
    stream.write((json.dumps(message) + "\r\n").encode("ascii"))
    return request_id, qmp_read(stream, request_id)


def connect_qmp(proc, path: Path):
    deadline = time.monotonic() + 30
    last_error = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"QEMU exited before QMP was ready: {proc.returncode}")
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            connection.connect(str(path))
            stream = connection.makefile("rwb", buffering=0)
            greeting = json.loads(stream.readline())
            if "QMP" not in greeting:
                raise RuntimeError(f"invalid QMP greeting: {greeting!r}")
            _, _ = qmp_call(stream, 0, "qmp_capabilities")
            return connection, stream
        except (OSError, json.JSONDecodeError) as exc:
            last_error = exc
            connection.close()
            time.sleep(0.05)
    raise TimeoutError(f"QMP did not become ready: {last_error}")


def run_case(name: str, build_dir: Path, init_elf: Path, expected_markers: tuple[bytes, ...]) -> None:
    case_dir = work / name
    case_dir.mkdir(parents=True, exist_ok=True)
    disk = case_dir / "fat16-root.raw"
    serial = case_dir / "serial.log"
    qmp_path = case_dir / "qmp.sock"
    stderr_path = case_dir / "qemu.stderr"
    make_fat16(disk, init_elf)
    floppy = build_dir / "northstar-kernel.img"
    if not floppy.is_file() or floppy.stat().st_size != 2880 * 512:
        raise RuntimeError(f"missing BIOS floppy image: {floppy}")
    qmp_path.unlink(missing_ok=True)
    serial.unlink(missing_ok=True)
    args = [
        qemu, "-machine", "pc,accel=tcg", "-cpu", "max", "-m", "64M",
        # Use the supported PIC timer fallback here; LAPIC MMIO is not mapped
        # in every user CR3 yet, which is a separate address-space concern.
        "-no-acpi",
        "-drive", f"file={floppy},format=raw,if=floppy",
        # pc is i440FX with PIIX3; this is the legacy PIIX3 IDE primary disk.
        "-drive", f"file={disk},format=raw,if=ide,index=0",
        "-boot", "order=a", "-rtc", "base=2024-02-29T12:34:00,clock=vm",
        "-serial", f"file:{serial}",
        "-qmp", f"unix:{qmp_path},server=on,wait=off",
        "-monitor", "none", "-display", "none", "-no-reboot", "-no-shutdown",
        "-nic", "none", "-S",
    ]
    stderr_file = stderr_path.open("wb")
    proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=stderr_file)
    connection = stream = None
    try:
        connection, stream = connect_qmp(proc, qmp_path)
        # QEMU 8.2 lacks query-rtc; -rtc pins the CMOS base, and the guest
        # independently verifies year/month/day/hour/minute plus second range.
        _, _ = qmp_call(stream, 1, "cont")
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            output = serial.read_bytes() if serial.exists() else b""
            if b"NORTHSTAR_RTC_SYSCALL_FAIL" in output:
                raise RuntimeError(f"{name}: fixture reported failure; serial tail={output[-5000:]!r}")
            if b"NORTHSTAR_KERNEL_FAIL" in output or b"NORTHSTAR_KERNEL_PANIC" in output:
                raise RuntimeError(f"{name}: kernel failure; serial tail={output[-5000:]!r}")
            if b"NORTHSTAR_SYSCALL_REJECTED unsupported_number" in output:
                raise RuntimeError(f"{name}: an expected syscall was rejected; serial tail={output[-5000:]!r}")
            if (
                all(marker in output for marker in expected_markers)
                and b"NORTHSTAR_RTC_SYSCALL_PASS " in output
                and b"NORTHSTAR_TIME_ABI_PASS " in output
            ):
                print(
                    f"PASS {name} firmware=SeaBIOS machine=pc/PIIX3-IDE accel=TCG "
                    f"-rtc-base={fixed_base.isoformat()} tested=RTC_READ-83,MONOTONIC_TICKS-84,SLEEP_UNTIL-85"
                )
                return
            if proc.poll() is not None:
                raise RuntimeError(
                    f"{name}: QEMU exited {proc.returncode} before all assertions; "
                    f"serial tail={output[-5000:]!r}"
                )
            time.sleep(0.05)
        output = serial.read_bytes() if serial.exists() else b""
        raise TimeoutError(f"{name}: fixture timed out; serial tail={output[-5000:]!r}")
    finally:
        if connection is not None and stream is not None:
            try:
                qmp_call(stream, 90, "quit")
            except (OSError, RuntimeError, json.JSONDecodeError):
                pass
            try:
                stream.close()
                connection.close()
            except OSError:
                pass
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        stderr_file.close()


run_case(
    "os-root-shell-entry",
    work / "os-root" / "build",
    work / "rtc-os-root.elf",
    (
        b"NORTHSTAR_TIMER_READY hz=100 vector=32 source=pic_irq0",
        b"NORTHSTAR_OS_ROOT_SHELL_IDENTITY task=2 principal=1 class=system_service",
        b"NORTHSTAR_CPL3_ENTER task=2 cpl=3",
    ),
)
run_case(
    "untrusted-task3",
    work / "untrusted" / "build",
    work / "rtc-untrusted.elf",
    (
        b"NORTHSTAR_TIMER_READY hz=100 vector=32 source=pic_irq0",
        b"NORTHSTAR_FAT16_ABI_TASK_IDENTITY task=2 principal=OS_ROOT task=3 principal=untrusted",
        b"NORTHSTAR_CPL3_ENTER task=3 cpl=3",
    ),
)
print(
    "NORTHSTAR_RTC_SYSCALL_QEMU_OK root_shell_entry=1 non_root_task3=1 "
    "success=0 bad=-14 readonly=-14 cross_page=-14 wrong_length=-22 overflow_guard=1 "
    "monotonic=nondecreasing expired_deadline=immediate future_deadline=reached"
)
PY
