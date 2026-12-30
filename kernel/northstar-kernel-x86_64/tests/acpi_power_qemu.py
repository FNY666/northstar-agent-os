#!/usr/bin/env python3
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path


def fail(message, serial_path, stderr_path):
    serial = serial_path.read_bytes() if serial_path.exists() else b""
    stderr = stderr_path.read_bytes() if stderr_path.exists() else b""
    raise RuntimeError(
        f"{message}\n--- serial tail ---\n{serial[-5000:]!r}"
        f"\n--- QEMU stderr tail ---\n{stderr[-3000:]!r}"
    )


def main():
    qemu, build_dir_s = sys.argv[1:]
    build_dir = Path(build_dir_s)
    build_log = (build_dir / "build.log").read_bytes()
    if not re.search(rb"BIOS multistage layout: stage2=4 sectors \(LBA 1\), kernel_lba=5, crc32=0x[0-9a-f]{8}", build_log):
        raise RuntimeError("build did not produce the CRC-checked multistage BIOS image")

    floppy = build_dir / "build/northstar-kernel.img"
    disk = build_dir / "build/northstar-fat16-root.img"
    child = build_dir / "build/northstar-root-shell-child.elf"
    if not floppy.is_file() or not disk.is_file() or not child.is_file():
        raise RuntimeError("default build is missing the BIOS floppy, FAT16 root disk, or child ELF")

    serial_path = build_dir / "qemu.serial"
    stderr_path = build_dir / "qemu.stderr"
    qmp_path = build_dir / "qmp.sock"
    proc = subprocess.Popen(
        [
            qemu,
            "-machine", "q35,accel=tcg",
            "-cpu", "max",
            "-m", "64M",
            "-drive", f"file={floppy},format=raw,if=floppy",
            "-device", "piix3-ide,id=legacyide",
            "-drive", f"if=none,id=osdisk,file={disk},format=raw",
            "-device", "ide-hd,drive=osdisk,bus=legacyide.0",
            "-boot", "order=a",
            "-serial", f"file:{serial_path}",
            "-qmp", f"unix:{qmp_path},server=on,wait=off",
            "-monitor", "none",
            "-display", "none",
        ],
        stdout=subprocess.DEVNULL,
        stderr=stderr_path.open("wb"),
    )
    qmp_socket = None
    qmp_file = None
    qmp_id = 0

    def connect_qmp(timeout=30):
        nonlocal qmp_socket, qmp_file
        deadline = time.monotonic() + timeout
        last_error = None
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                fail(f"QEMU exited before QMP became ready: {proc.returncode}", serial_path, stderr_path)
            try:
                qmp_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                qmp_socket.connect(str(qmp_path))
                qmp_file = qmp_socket.makefile("rwb", buffering=0)
                greeting = json.loads(qmp_file.readline())
                if "QMP" not in greeting:
                    raise RuntimeError(f"invalid QMP greeting: {greeting!r}")
                qmp("qmp_capabilities")
                return
            except (OSError, json.JSONDecodeError) as exc:
                last_error = exc
                if qmp_file:
                    qmp_file.close()
                    qmp_file = None
                if qmp_socket:
                    qmp_socket.close()
                    qmp_socket = None
                time.sleep(0.05)
        fail(f"QMP socket did not become ready: {last_error}", serial_path, stderr_path)

    def qmp(execute, arguments=None):
        nonlocal qmp_id
        qmp_id += 1
        request = {"execute": execute, "id": qmp_id}
        if arguments is not None:
            request["arguments"] = arguments
        qmp_file.write((json.dumps(request) + "\r\n").encode())
        while True:
            line = qmp_file.readline()
            if not line:
                raise RuntimeError(f"QMP connection closed during {execute}")
            response = json.loads(line)
            if response.get("id") != qmp_id:
                continue
            if "error" in response:
                raise RuntimeError(f"QMP {execute} failed: {response['error']!r}")
            return response.get("return")

    def input_event(qcode, down):
        return {"type": "key", "data": {"key": {"type": "qcode", "data": qcode}, "down": down}}

    def send_key(qcode):
        qmp("input-send-event", {"events": [input_event(qcode, True), input_event(qcode, False)]})
        time.sleep(0.003)

    def send_char(char):
        if char == "\n":
            send_key("ret")
        elif char == " ":
            send_key("spc")
        elif char.isupper():
            qmp("input-send-event", {"events": [
                input_event("shift", True), input_event(char.lower(), True),
                input_event(char.lower(), False), input_event("shift", False),
            ]})
            time.sleep(0.003)
        else:
            send_key({".": "dot", "-": "minus"}.get(char, char))

    def type_text(text):
        for char in text:
            send_char(char)

    def read_serial():
        try:
            return serial_path.read_bytes() if serial_path.exists() else b""
        except OSError:
            return b""

    def wait_for(marker, start=0, seconds=30):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            output = read_serial()
            found = output.find(marker, start)
            if found >= 0:
                return found + len(marker), output
            if proc.poll() is not None:
                fail(f"QEMU exited unexpectedly with status {proc.returncode} before {marker!r}", serial_path, stderr_path)
            time.sleep(0.03)
        fail(f"timed out waiting for {marker!r}", serial_path, stderr_path)

    try:
        connect_qmp()
        ready = b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=640"
        cursor, _ = wait_for(ready, seconds=60)
        cursor, _ = wait_for(b"northstar# ", cursor, seconds=30)

        # A CPL3 child exercises the actual syscall boundary. Both hardware
        # actions must return permission denied without reading ACPI tables.
        type_text("run CHILD.ELF power-test\n")
        cursor, output = wait_for(b"CHILD: reboot and poweroff denied to ordinary CPL3 child.\r\n", cursor)
        cursor, output = wait_for(b"child exit code: 23", cursor)
        cursor, _ = wait_for(b"northstar# ", cursor)
        for operation in (b"reboot", b"poweroff"):
            if not re.search(rb"NORTHSTAR_POWER_DENIED op=" + operation + rb" task=\d+ reason=not_os_root_shell\r\n", output):
                fail(f"missing explicit denial marker for {operation.decode()}", serial_path, stderr_path)
        if b"NORTHSTAR_POWER_DISCOVERY_FAILED" in output:
            fail("unauthorized child reached firmware discovery", serial_path, stderr_path)

        # ACPI reset must restart the guest through q35 SeaBIOS, which reaches
        # the same keyboard-ready marker a second time.
        type_text("reboot\n")
        cursor, _ = wait_for(b"NORTHSTAR_POWER_REBOOT_REQUESTED\r\n", cursor, seconds=30)
        cursor, _ = wait_for(ready, cursor, seconds=60)
        cursor, _ = wait_for(b"northstar# ", cursor, seconds=30)
        if read_serial().count(ready) < 2:
            fail("ACPI reset did not produce a second BIOS boot", serial_path, stderr_path)

        # ACPI S5 on q35 must issue a real QEMU shutdown, not merely return to
        # the shell or write an unrelated port.
        type_text("poweroff\n")
        cursor, _ = wait_for(b"NORTHSTAR_POWER_SHUTDOWN_REQUESTED\r\n", cursor, seconds=30)
        try:
            status = proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            fail("QEMU remained running after ACPI S5 poweroff", serial_path, stderr_path)
        if status != 0:
            fail(f"QEMU shutdown exit status was {status}, expected 0", serial_path, stderr_path)

        serial = read_serial()
        if serial.count(ready) < 2 or b"NORTHSTAR_POWER_REBOOT_REQUESTED\r\n" not in serial:
            fail("final serial evidence is missing a reboot/reset cycle", serial_path, stderr_path)
        if b"NORTHSTAR_POWER_SHUTDOWN_REQUESTED\r\n" not in serial:
            fail("final serial evidence is missing the S5 request", serial_path, stderr_path)
        print("QEMU q35 BIOS ACPI power controls passed:")
        print("- CPL3 child denied for both reboot and poweroff before ACPI discovery")
        print("- FADT reset register restarted the guest through a second SeaBIOS boot")
        print("- static DSDT _S5 programming powered QEMU down with exit status 0")
        print(serial.decode("ascii", errors="replace")[-1800:])
    finally:
        if qmp_file:
            try:
                qmp_file.close()
            except OSError:
                pass
        if qmp_socket:
            try:
                qmp_socket.close()
            except OSError:
                pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"ACPI power QEMU test failed: {exc}", file=sys.stderr)
        raise
