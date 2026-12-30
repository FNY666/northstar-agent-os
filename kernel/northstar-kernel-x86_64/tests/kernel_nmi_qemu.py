#!/usr/bin/env python3
"""Inject one QMP NMI into the BIOS-booted Northstar test guest."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from typing import Any


if len(sys.argv) != 6:
    raise SystemExit(
        "usage: kernel_nmi_qemu.py QEMU IMAGE SERIAL QMP_SOCKET QEMU_STDERR"
    )

qemu, image, serial_path, qmp_path, stderr_path = sys.argv[1:]
serial_file = Path(serial_path)
stderr_file = Path(stderr_path)
timeout_seconds = float(os.environ.get("NORTHSTAR_QEMU_TIMEOUT_SECONDS", "30"))
if timeout_seconds <= 0:
    raise SystemExit("NORTHSTAR_QEMU_TIMEOUT_SECONDS must be positive")

READY = "NORTHSTAR_NMI_IST_TEST_READY vector=2 ist=2 vcpu=1"
SUCCESS = (
    "NORTHSTAR_NMI_IST_OK vector=2 ist=2 frame_on_ist2=1 "
    "hardware_error_code=none if=0 registers_restored=1 count=1 "
    "bytes=40 rsp0_unchanged=1"
)
REQUIRED = [
    "NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1",
    READY,
    SUCCESS,
]
FORBIDDEN = [
    "NORTHSTAR_NMI_IST_FAIL",
    "NORTHSTAR_KERNEL_EXCEPTION",
    "NORTHSTAR_KERNEL_PANIC",
    "NORTHSTAR_KERNEL_FAIL",
]


def contents(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except FileNotFoundError:
        return ""


def qmp_read_line(stream: Any, deadline: float) -> dict[str, Any]:
    while time.monotonic() < deadline:
        raw = stream.readline()
        if not raw:
            raise RuntimeError("QMP socket closed before a response")
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RuntimeError(f"invalid QMP JSON line: {raw!r}") from error
    raise TimeoutError("timed out reading QMP response")


def qmp_call(stream: Any, command: str, command_id: str, deadline: float) -> Any:
    payload = {"execute": command, "id": command_id}
    stream.write((json.dumps(payload) + "\r\n").encode("utf-8"))
    while time.monotonic() < deadline:
        response = qmp_read_line(stream, deadline)
        if response.get("id") != command_id:
            continue
        if "error" in response:
            raise RuntimeError(f"QMP {command} failed: {response['error']}")
        if "return" not in response:
            raise RuntimeError(f"QMP {command} returned no result: {response}")
        return response["return"]
    raise TimeoutError(f"timed out waiting for QMP {command}")


def fail(message: str, process: subprocess.Popen[bytes] | None) -> None:
    serial = contents(serial_file)
    qemu_stderr = contents(stderr_file)
    status = None if process is None else process.poll()
    raise SystemExit(
        f"{message}; qemu_status={status}\n"
        f"--- guest serial ---\n{serial}\n"
        f"--- qemu stderr ---\n{qemu_stderr}"
    )


process: subprocess.Popen[bytes] | None = None
qmp_socket: socket.socket | None = None
qmp_stream: Any = None
try:
    with stderr_file.open("wb") as stderr_output:
        command = [
            qemu,
            "-machine",
            "pc,accel=tcg",
            "-cpu",
            "max",
            "-smp",
            "1",
            "-m",
            "64M",
            "-drive",
            f"file={image},format=raw,if=floppy",
            "-boot",
            "order=a",
            "-serial",
            f"file:{serial_path}",
            "-qmp",
            f"unix:{qmp_path},server=on,wait=off",
            "-monitor",
            "none",
            "-display",
            "none",
            "-no-reboot",
            "-no-shutdown",
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04",
        ]
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=stderr_output,
        )
        deadline = time.monotonic() + timeout_seconds

        while time.monotonic() < deadline:
            if process.poll() is not None:
                fail("QEMU exited before the guest was ready", process)
            try:
                qmp_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                qmp_socket.settimeout(1.0)
                qmp_socket.connect(qmp_path)
                break
            except (FileNotFoundError, ConnectionRefusedError, socket.timeout):
                if qmp_socket is not None:
                    qmp_socket.close()
                    qmp_socket = None
                time.sleep(0.05)
        if qmp_socket is None:
            fail("timed out connecting to QMP", process)

        qmp_stream = qmp_socket.makefile("rwb", buffering=0)
        greeting = qmp_read_line(qmp_stream, deadline)
        if "QMP" not in greeting:
            fail(f"unexpected QMP greeting: {greeting}", process)
        qmp_call(qmp_stream, "qmp_capabilities", "capabilities", deadline)
        status = qmp_call(qmp_stream, "query-status", "status", deadline)
        if status.get("status") != "running":
            fail(f"guest was not running before NMI injection: {status}", process)

        while time.monotonic() < deadline and READY not in contents(serial_file):
            if process.poll() is not None:
                fail("QEMU exited before the NMI ready marker", process)
            time.sleep(0.05)
        if READY not in contents(serial_file):
            fail("timed out waiting for the NMI ready marker", process)

        # The ready text traverses the guest UART after the assembly wait loop
        # is armed; allow that final serial write to complete before injection.
        time.sleep(0.1)
        qmp_call(qmp_stream, "inject-nmi", "inject-nmi", deadline)

        while time.monotonic() < deadline:
            text = contents(serial_file)
            if SUCCESS in text:
                break
            if process.poll() is not None:
                break
            time.sleep(0.05)

        text = contents(serial_file)
        if SUCCESS not in text:
            fail("guest did not report a successful NMI IST2 assertion", process)
        positions = [text.find(marker) for marker in REQUIRED]
        if any(position < 0 for position in positions) or positions != sorted(positions):
            fail("required BIOS/NMI evidence was missing or out of order", process)
        if text.count(READY) != 1 or text.count(SUCCESS) != 1:
            fail("NMI handshake or success marker appeared more than once", process)
        for marker in FORBIDDEN:
            if marker in text:
                fail(f"forbidden failure marker appeared: {marker}", process)

        remaining = max(0.0, deadline - time.monotonic())
        try:
            status_code = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            fail("guest emitted success but did not reach debug-exit", process)
        if status_code != 33:
            fail(f"QEMU exited with status {status_code}, expected debug-exit status 33", process)
        print("QEMU TCG BIOS QMP NMI injection passed: vector=2, IST2 frame, IF=0, GPR/RSP return, RSP0 unchanged")
        print(text, end="" if text.endswith("\n") else "\n")
finally:
    if qmp_stream is not None:
        qmp_stream.close()
    if qmp_socket is not None:
        qmp_socket.close()
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
