#!/usr/bin/env python3
"""Run real BIOS/floppy PCI MSI tests against QEMU's EDU endpoint."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

QEMU, BUILD_DIR_S = sys.argv[1:]
BUILD_DIR = Path(BUILD_DIR_S)
TIMEOUT_SECONDS = int(os.environ.get("NORTHSTAR_QEMU_TIMEOUT_SECONDS", "30"))


def run_case(name: str, scenario: str, attach_edu: bool, expected_status: int, markers: tuple[str, ...]) -> str:
    case_dir = BUILD_DIR / "qemu-runs" / name
    case_dir.mkdir(parents=True, exist_ok=True)
    serial = case_dir / "kernel.serial"
    image = BUILD_DIR / scenario / "northstar-kernel.img"
    args = [
        QEMU,
        "-machine", "pc,accel=tcg",
        "-cpu", "max",
        "-m", "64M",
        "-nic", "none",
        "-drive", f"file={image},format=raw,if=floppy,readonly=on",
        "-boot", "order=a",
        "-serial", f"file:{serial}",
        "-monitor", "none",
        "-display", "none",
        "-no-reboot",
        "-no-shutdown",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    ]
    if attach_edu:
        args += ["-device", "edu"]
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        status = proc.wait(timeout=TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        output = serial.read_text(errors="replace") if serial.exists() else ""
        stderr = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
        raise RuntimeError(f"{name} timed out after {TIMEOUT_SECONDS}s\n{output}\n{stderr}")
    output = serial.read_text(errors="replace") if serial.exists() else ""
    stderr = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
    if status != expected_status:
        raise RuntimeError(
            f"{name} exited with {status}, expected {expected_status}\nserial:\n{output}\nstderr:\n{stderr}"
        )
    missing = [marker for marker in markers if marker not in output]
    if missing:
        raise RuntimeError(f"{name} lacks {missing!r}\nserial:\n{output}\nstderr:\n{stderr}")
    print(f"=== BIOS/QEMU {name} serial ===")
    print(output, end="")
    return output


try:
    run_case(
        "edu-present-positive",
        "present",
        True,
        33,
        (
            "NORTHSTAR_PCI_MSI_CONFIGURED vendor=1234 device=11e8",
            "NORTHSTAR_PCI_MSI_OK triggers=3 handler=3 device_ack=3 lapic_eoi=3 intx_disabled=1 bios=1",
        ),
    )
    run_case(
        "edu-absent-positive",
        "absent",
        False,
        33,
        ("NORTHSTAR_PCI_MSI_ABSENT_OK", "msi_programmed=0"),
    )
    run_case(
        "edu-absent-in-present-mode-negative",
        "present",
        False,
        35,
        ("NORTHSTAR_PCI_MSI_FAIL reason=device_absent",),
    )
    run_case(
        "edu-present-in-absent-mode-negative",
        "absent",
        True,
        35,
        ("NORTHSTAR_PCI_MSI_FAIL reason=unexpected_edu_device",),
    )
except Exception as exc:
    print(f"PCI MSI QEMU test failed: {exc}", file=sys.stderr)
    raise SystemExit(1)
else:
    print(
        "PCI MSI BIOS/QEMU matrix passed: EDU MSI trigger/ISR/ack/EOI, absent-device success, and both scenario mismatch negatives."
    )
