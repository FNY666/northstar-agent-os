#!/usr/bin/env python3
"""Strict BIOS/QEMU tests for the bounded xHCI HID boot-keyboard path."""
from __future__ import annotations

import json
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

QEMU, DEFAULT_BUILD_S, CONTROLLER_BUILD_S, TRANSFER_BUILD_S, WORK_S = sys.argv[1:]
BUILDS = {
    "default": Path(DEFAULT_BUILD_S),
    "controller-timeout": Path(CONTROLLER_BUILD_S),
    "transfer-timeout": Path(TRANSFER_BUILD_S),
}
WORK = Path(WORK_S) / "qemu-cases"
WORK.mkdir(parents=True, exist_ok=True)
BOOT_TIMEOUT = 45

HELP_LINE = (
    b"Commands: help, df, pwd, cd [PATH], list [PATH], stat PATH, cat FILE.TXT, "
    b"cp SRC DST, cp -r SRC DST, touch PATH, write FILE.TXT TEXT, append FILE.TXT TEXT, "
    b"pwrite FILE OFFSET TEXT, truncate PATH, chmod +/-w PATH, mkdir PATH, mkdir -p PATH, "
    b"rm FILE, rm -r DIR, rmdir DIR, mv SRC DST, rename SRC DST, run NAME.ELF [ARGS], "
    b"http-get URL [FILE.EXT], http-serve, dhcp, route, dns HOSTNAME, ping IPv4, "
    b"udp-send IPv4 SRC DST TEXT, udp-recv PORT, tcp-echo IPv4 PORT TEXT, "
    b"tcp-serve PORT [PEERS 1|2], reboot, poweroff\r\n"
)


def qmp_connect(proc: subprocess.Popen, path: Path, timeout: float = 20.0):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
            raise RuntimeError(f"QEMU exited before QMP was ready ({proc.returncode}): {stderr}")
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(2)
        try:
            connection.connect(str(path))
            stream = connection.makefile("rwb", buffering=0)
            greeting = json.loads(stream.readline())
            if "QMP" not in greeting:
                raise RuntimeError(f"invalid QMP greeting: {greeting!r}")
            client = [connection, stream, 0]
            qmp_call(client, "qmp_capabilities")
            return client
        except (OSError, json.JSONDecodeError) as exc:
            last_error = exc
            try:
                connection.close()
            except OSError:
                pass
            time.sleep(0.05)
    raise TimeoutError(f"QMP did not become ready: {last_error}")


def qmp_call(client, execute: str, arguments: dict | None = None):
    _, stream, request_id = client
    request_id += 1
    client[2] = request_id
    request = {"execute": execute, "id": request_id}
    if arguments is not None:
        request["arguments"] = arguments
    stream.write((json.dumps(request) + "\r\n").encode())
    while True:
        line = stream.readline()
        if not line:
            raise RuntimeError(f"QMP closed during {execute}")
        response = json.loads(line)
        if response.get("id") != request_id:
            continue
        if "error" in response:
            raise RuntimeError(f"QMP {execute} failed: {response['error']!r}")
        return response.get("return")


def key_event(qcode: str, down: bool):
    return {"type": "key", "data": {"key": {"type": "qcode", "data": qcode}, "down": down}}


def key_down(client, qcode: str):
    qmp_call(client, "input-send-event", {"events": [key_event(qcode, True)]})


def key_up(client, qcode: str):
    qmp_call(client, "input-send-event", {"events": [key_event(qcode, False)]})


def press_key(client, qcode: str):
    key_down(client, qcode)
    time.sleep(0.035)
    key_up(client, qcode)
    time.sleep(0.04)


def type_text(client, text: str):
    for char in text:
        if char == "\n":
            press_key(client, "ret")
        elif char == " ":
            press_key(client, "spc")
        elif char.isupper():
            code = char.lower()
            key_down(client, "shift")
            time.sleep(0.025)
            key_down(client, code)
            time.sleep(0.035)
            key_up(client, code)
            time.sleep(0.02)
            key_up(client, "shift")
            time.sleep(0.04)
        else:
            press_key(client, {".": "dot", "/": "slash", "-": "minus"}.get(char, char))


def serial_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes() if path.exists() else b""
    except OSError:
        return b""


def wait_for(proc: subprocess.Popen, serial: Path, marker: bytes,
             start: int = 0, seconds: float = BOOT_TIMEOUT):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        output = serial_bytes(serial)
        found = output.find(marker, start)
        if found >= 0:
            return found + len(marker), output
        if proc.poll() is not None:
            stderr = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
            raise RuntimeError(
                f"QEMU exited ({proc.returncode}) before {marker!r}; "
                f"serial={output[-2500:]!r}; stderr={stderr}"
            )
        time.sleep(0.03)
    raise TimeoutError(f"timed out waiting for {marker!r}; serial tail={serial_bytes(serial)[-3000:]!r}")


def qemu_args(build: Path, case_dir: Path, topology: tuple[str, ...]):
    floppy = build / "northstar-kernel.img"
    disk = build / "northstar-fat16-root.img"
    if not floppy.is_file() or floppy.stat().st_size != 2880 * 512:
        raise RuntimeError(f"missing or malformed BIOS floppy image: {floppy}")
    if not disk.is_file() or disk.stat().st_size != 32768 * 512:
        raise RuntimeError(f"missing or malformed FAT16 image: {disk}")
    args = [
        QEMU, "-machine", "pc,accel=tcg,i8042=off", "-cpu", "max", "-m", "64M",
        "-drive", f"file={floppy},format=raw,if=floppy",
        "-drive", f"file={disk},format=raw,if=ide,index=0",
        "-boot", "order=a", "-serial", f"file:{case_dir / 'serial.log'}",
        "-qmp", f"unix:{case_dir / 'qmp.sock'},server=on,wait=off",
        "-monitor", "none", "-display", "none", "-no-reboot", "-no-shutdown", "-S", "-nic", "none",
    ]
    if "xhci-msi" in topology:
        args += ["-device", "nec-usb-xhci,id=xhci,msi=on,msix=off"]
    elif "xhci" in topology:
        args += ["-device", "qemu-xhci,id=xhci"]
    if "keyboard" in topology:
        args += ["-device", "usb-kbd,id=northstar-kbd,bus=xhci.0,port=1"]
    if "mouse" in topology:
        args += ["-device", "usb-mouse,bus=xhci.0,port=1"]
    return args


def start_case(label: str, build_name: str, topology: tuple[str, ...]):
    case_dir = WORK / label
    case_dir.mkdir(parents=True, exist_ok=True)
    serial = case_dir / "serial.log"
    qmp_path = case_dir / "qmp.sock"
    proc = subprocess.Popen(
        qemu_args(BUILDS[build_name], case_dir, topology),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        client = qmp_connect(proc, qmp_path)
        qmp_call(client, "cont")
        return proc, client, serial
    except Exception:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
        raise


def stop_case(case):
    if not case:
        return
    proc, client, _ = case
    try:
        client[1].close()
        client[0].close()
    except (OSError, IndexError, TypeError):
        pass
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3)


def wait_shell(case):
    proc, _, serial = case
    # This matrix deliberately disables i8042, so the BIOS shell must be
    # identified by its boot evidence and prompt, not by PS/2 initialization.
    cursor, transcript = wait_for(proc, serial, b"northstar# ")
    required = (
        b"NORTHSTAR_KERNEL_BOOT_OK arch=x86_64 cpl=0 root_principal=1 root_task=1",
        b"NORTHSTAR_OS_ROOT_SHELL_IDENTITY task=2 principal=1 class=system_service",
        b"NORTHSTAR_FAT16_FILE_LOADED name=INIT.ELF",
    )
    missing = [marker for marker in required if marker not in transcript]
    if missing:
        raise RuntimeError(f"BIOS shell reached prompt without expected boot evidence: {missing!r}")
    return cursor


def run_boot_assertion(label: str, build_name: str, topology: tuple[str, ...], expected: bytes):
    case = None
    try:
        case = start_case(label, build_name, topology)
        proc, _, serial = case
        cursor, output = wait_for(proc, serial, expected)
        cursor = wait_shell(case)
        output = serial_bytes(serial)
        if output.count(expected) != 1:
            raise RuntimeError(f"{label}: expected exactly one {expected!r}, got {output.count(expected)}")
        if b"NORTHSTAR_BOOT_FAIL" in output:
            raise RuntimeError(f"{label}: BIOS boot emitted failure marker: {output[-2500:]!r}")
        print(f"PASS: {label}: {expected.decode(errors='replace')}")
    finally:
        stop_case(case)


def run_positive():
    case = None
    try:
        case = start_case("positive-usb-keyboard", "default", ("xhci", "keyboard"))
        proc, client, serial = case
        cursor, output = wait_for(
            proc, serial,
            b" transport=polling interrupts=off dma=static\r\n",
        )
        ready = re.search(
            rb"NORTHSTAR_XHCI_KEYBOARD_READY port=\d+ slot=\d+ endpoint=\d+ "
            rb"transport=polling interrupts=off dma=static\r\n", output
        )
        if not ready:
            raise RuntimeError(f"positive case lacked a complete xHCI ready record: {output[-1800:]!r}")
        cursor, output = wait_for(
            proc, serial,
            b"NORTHSTAR_XHCI_INTERRUPT_FALLBACK reason=msi_unavailable transport=polling\r\n",
            cursor,
        )
        if b"NORTHSTAR_XHCI_MSI_READY" in output:
            raise RuntimeError(f"qemu-xhci polling case unexpectedly enabled MSI: {output[-1800:]!r}")
        cursor = wait_shell(case)

        # Exercise Shift, ordinary key presses, Backspace correction and Enter.
        # The uppercase X must be removed so the shell receives exactly `help`.
        key_down(client, "shift")
        time.sleep(0.025)
        key_down(client, "x")
        time.sleep(0.04)
        key_up(client, "x")
        time.sleep(0.02)
        key_up(client, "shift")
        time.sleep(0.04)
        press_key(client, "backspace")
        type_text(client, "help\n")

        cursor, output = wait_for(
            proc, serial,
            b"NORTHSTAR_KEYBOARD_INPUT_SOURCE source=xhci irq1=0 queue=bounded\r\n",
            cursor,
        )
        cursor, output = wait_for(proc, serial, HELP_LINE, cursor)
        cursor, output = wait_for(proc, serial, b"northstar# ", cursor)
        transcript = serial_bytes(serial)
        if transcript.count(HELP_LINE) != 1:
            raise RuntimeError(f"shell help result was not emitted exactly once: {output[-2000:]!r}")
        if b"unknown command; type help" in output:
            raise RuntimeError(f"editor did not remove the shifted character with Backspace: {output[-2000:]!r}")
        print("PASS: BIOS/QEMU USB keyboard delivered Shift, ordinary keys, Backspace and Enter; exact `help` result returned with xHCI source and i8042 disabled")
    finally:
        stop_case(case)


def run_msi_positive():
    case = None
    try:
        case = start_case(
            "positive-usb-keyboard-msi", "default", ("xhci-msi", "keyboard")
        )
        proc, client, serial = case
        cursor, output = wait_for(
            proc, serial,
            b"msix=off readback=verified transport=interrupt\r\n",
        )
        ready = re.search(
            rb"NORTHSTAR_XHCI_MSI_READY vector=97 destination=\d+ pci_msi=1 mme=0 "
            rb"address=[^ ]+ data=97 intx_disable=1 msix=off "
            rb"readback=verified transport=interrupt\r\n",
            output,
        )
        keyboard_ready = re.search(
            rb"NORTHSTAR_XHCI_KEYBOARD_READY port=\d+ slot=\d+ endpoint=\d+ "
            rb"transport=polling interrupts=off dma=static\r\n",
            output,
        )
        if not ready or not keyboard_ready:
            raise RuntimeError(f"MSI case lacked xHCI/PCI MSI readback evidence: {output[-2200:]!r}")
        if output.count(b"NORTHSTAR_XHCI_MSI_READY") != 1 or b"NORTHSTAR_XHCI_INTERRUPT_FALLBACK" in output:
            raise RuntimeError(f"MSI case did not enter exactly one interrupt mode: {output[-2200:]!r}")
        cursor = wait_shell(case)

        # Exercise Shift, ordinary key presses, Backspace correction and Enter.
        # The uppercase X must be removed so the shell receives exactly `help`.
        key_down(client, "shift")
        time.sleep(0.025)
        key_down(client, "x")
        time.sleep(0.04)
        key_up(client, "x")
        time.sleep(0.02)
        key_up(client, "shift")
        time.sleep(0.04)
        press_key(client, "backspace")
        type_text(client, "help\n")

        cursor, output = wait_for(
            proc, serial,
            b"NORTHSTAR_KEYBOARD_INPUT_SOURCE source=xhci_msi",
            cursor,
        )
        cursor, output = wait_for(proc, serial, b" queue=bounded\r\n", cursor)
        source = re.search(
            rb"NORTHSTAR_KEYBOARD_INPUT_SOURCE source=xhci_msi handler=(\d+) "
            rb"events=(\d+) lapic_eoi=(\d+) queue=bounded\r\n",
            output,
        )
        if not source or any(int(value) == 0 for value in source.groups()):
            raise RuntimeError(f"MSI keyboard input lacked handler/Event Ring/EOI evidence: {output[-2200:]!r}")
        cursor, output = wait_for(proc, serial, HELP_LINE, cursor)
        cursor, output = wait_for(proc, serial, b"northstar# ", cursor)
        transcript = serial_bytes(serial)
        if transcript.count(HELP_LINE) != 1:
            raise RuntimeError(f"MSI shell help result was not emitted exactly once: {output[-2200:]!r}")
        if transcript.count(b"NORTHSTAR_KEYBOARD_INPUT_SOURCE") != 1:
            raise RuntimeError(f"MSI keyboard source record was not unique: {output[-2200:]!r}")
        if b"unknown command; type help" in output or b"NORTHSTAR_BOOT_FAIL" in transcript:
            raise RuntimeError(f"MSI path failed keyboard editing or BIOS boot: {output[-2200:]!r}")
        print(
            "PASS: BIOS/QEMU NEC xHCI MSI delivered Shift, ordinary keys, Backspace and Enter; "
            "MSI readback, handler, Event Ring consumption, LAPIC EOI and exact `help` were verified"
        )
    finally:
        stop_case(case)


def run_disconnect_case(label: str, topology: tuple[str, ...], msi: bool):
    case = None
    try:
        case = start_case(label, "default", topology)
        proc, client, serial = case
        if msi:
            cursor, output = wait_for(
                proc, serial, b"readback=verified transport=interrupt\r\n"
            )
            if b"NORTHSTAR_XHCI_MSI_READY" not in output or b"NORTHSTAR_XHCI_KEYBOARD_READY" not in output:
                raise RuntimeError(f"{label}: xHCI/MSI keyboard did not reach ready state: {output[-2200:]!r}")
        else:
            cursor, output = wait_for(
                proc, serial, b"transport=polling interrupts=off dma=static\r\n"
            )
            if not re.search(
                rb"NORTHSTAR_XHCI_KEYBOARD_READY port=\d+ slot=\d+ endpoint=\d+ "
                rb"transport=polling interrupts=off dma=static\r\n",
                output,
            ):
                raise RuntimeError(f"{label}: polling keyboard did not reach ready state: {output[-1800:]!r}")
            cursor, output = wait_for(
                proc, serial,
                b"NORTHSTAR_XHCI_INTERRUPT_FALLBACK reason=msi_unavailable transport=polling\r\n",
                cursor,
            )
        cursor = wait_shell(case)

        # Prove the selected transport accepted an input before removing its device.
        type_text(client, "help\n")
        source = (
            b"NORTHSTAR_KEYBOARD_INPUT_SOURCE source=xhci_msi"
            if msi else
            b"NORTHSTAR_KEYBOARD_INPUT_SOURCE source=xhci irq1=0 queue=bounded\r\n"
        )
        cursor, output = wait_for(proc, serial, source, cursor)
        if msi:
            cursor, output = wait_for(proc, serial, b"queue=bounded\r\n", cursor)
            if not re.search(
                rb"NORTHSTAR_KEYBOARD_INPUT_SOURCE source=xhci_msi handler=\d+ "
                rb"events=\d+ lapic_eoi=\d+ queue=bounded\r\n",
                output,
            ):
                raise RuntimeError(f"{label}: missing MSI delivery/EOI evidence: {output[-1800:]!r}")
        cursor, output = wait_for(proc, serial, HELP_LINE, cursor)
        cursor, output = wait_for(proc, serial, b"northstar# ", cursor)
        baseline = serial_bytes(serial)
        if baseline.count(HELP_LINE) != 1 or baseline.count(b"NORTHSTAR_KEYBOARD_INPUT_SOURCE") != 1:
            raise RuntimeError(f"{label}: baseline keyboard input was not uniquely accepted: {baseline[-2400:]!r}")

        qmp_call(client, "device_del", {"id": "northstar-kbd"})
        _, output = wait_for(
            proc, serial, b"dma=retained\r\n", len(baseline), seconds=20
        )
        transcript = serial_bytes(serial)
        disconnect_record = re.compile(
            rb"NORTHSTAR_XHCI_DEVICE_DISCONNECTED port=\d+ "
            rb"source=port_status halted=1 bus_master=0 dma=retained\r\n"
        )
        records = disconnect_record.findall(transcript)
        if len(records) != 1 or transcript.count(b"NORTHSTAR_XHCI_DEVICE_DISCONNECTED") != 1:
            raise RuntimeError(
                f"{label}: expected one Halted/BME-cleared/DMA-retained report, "
                f"got records={records!r}; serial={transcript[-2400:]!r}"
            )

        # Try another line after the removal. It must not reach the shell through
        # the removed xHCI device, and the guest must remain responsive and alive.
        input_rejected = False
        try:
            type_text(client, "help\n")
        except RuntimeError as exc:
            if "Input handler not found for event type key" not in str(exc):
                raise
            input_rejected = True
        deadline = time.monotonic() + 0.75
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"{label}: QEMU exited after detach: {serial_bytes(serial)[-2400:]!r}")
            time.sleep(0.03)
        transcript = serial_bytes(serial)
        if transcript.count(HELP_LINE) != 1:
            raise RuntimeError(f"{label}: post-detach keyboard input reached shell: {transcript[-2400:]!r}")
        if transcript.count(b"NORTHSTAR_KEYBOARD_INPUT_SOURCE") != 1:
            raise RuntimeError(f"{label}: keyboard input was reported after detach: {transcript[-2400:]!r}")
        if transcript.count(b"NORTHSTAR_XHCI_DEVICE_DISCONNECTED") != 1:
            raise RuntimeError(f"{label}: disconnect was reported more than once: {transcript[-2400:]!r}")
        if b"PANIC" in transcript or b"NORTHSTAR_BOOT_FAIL" in transcript:
            raise RuntimeError(f"{label}: panic/boot failure after detach: {transcript[-2400:]!r}")
        status = qmp_call(client, "query-status")
        if status.get("status") != "running":
            raise RuntimeError(f"{label}: guest was not responsive after detach: {status!r}")
        mode = "MSI" if msi else "polling"
        rejection = "; QMP rejected key injection after device removal" if input_rejected else ""
        print(
            f"PASS: {label}: {mode} xHCI QMP device_del produced exactly one "
            "halted=1 bus_master=0 dma=retained report; no post-detach keyboard input, panic, or hang"
            f"{rejection}"
        )
    finally:
        stop_case(case)


def run_reconnect_case():
    case = None
    try:
        case = start_case(
            "reconnect-usb-keyboard-delayed", "default", ("xhci", "keyboard")
        )
        proc, client, serial = case
        cursor, output = wait_for(
            proc, serial, b"transport=polling interrupts=off dma=static\r\n"
        )
        ready = re.search(
            rb"NORTHSTAR_XHCI_KEYBOARD_READY port=(\d+) slot=\d+ endpoint=\d+ "
            rb"transport=polling interrupts=off dma=static\r\n",
            output,
        )
        if not ready:
            raise RuntimeError(f"reconnect: initial keyboard lacked a complete ready record: {output[-1800:]!r}")
        port = int(ready.group(1))
        cursor = wait_shell(case)

        type_text(client, "help\n")
        cursor, output = wait_for(
            proc, serial,
            b"NORTHSTAR_KEYBOARD_INPUT_SOURCE source=xhci irq1=0 queue=bounded\r\n",
            cursor,
        )
        cursor, output = wait_for(proc, serial, HELP_LINE, cursor)
        cursor, output = wait_for(proc, serial, b"northstar# ", cursor)

        qmp_call(client, "device_del", {"id": "northstar-kbd"})
        cursor, output = wait_for(proc, serial, b"dma=retained\r\n", cursor, seconds=20)
        if output.count(b"NORTHSTAR_XHCI_DEVICE_DISCONNECTED") != 1:
            raise RuntimeError(f"reconnect: missing unique safe disconnect record: {output[-1800:]!r}")

        # Leave the original root port empty long enough to prove scans do not
        # claim a keyboard before a device has returned.
        time.sleep(0.8)
        transcript = serial_bytes(serial)
        if b"NORTHSTAR_XHCI_KEYBOARD_RECONNECTED" in transcript:
            raise RuntimeError(f"reconnect: reported ready while port {port} was empty: {transcript[-1800:]!r}")
        if proc.poll() is not None or qmp_call(client, "query-status").get("status") != "running":
            raise RuntimeError(f"reconnect: guest did not remain live during the empty-port window: {transcript[-1800:]!r}")

        qmp_call(client, "device_add", {
            "driver": "usb-kbd",
            "id": "northstar-kbd-replug",
            "bus": "xhci.0",
            # QEMU's xHCI USB2 bus logical port 1 maps to controller PORTSC 5.
            "port": "1",
        })
        reconnect_marker = f"NORTHSTAR_XHCI_KEYBOARD_RECONNECTED port={port} slot=".encode()
        cursor, output = wait_for(
            proc, serial,
            reconnect_marker,
            cursor,
            seconds=25,
        )
        if not re.search(
            rb"NORTHSTAR_XHCI_KEYBOARD_RECONNECTED port=" + str(port).encode()
            + rb" slot=\d+ endpoint=\d+ transport=polling interrupts=off dma=static\r\n",
            output,
        ):
            raise RuntimeError(f"reconnect: malformed or incomplete ready record: {output[-1800:]!r}")

        type_text(client, "help\n")
        cursor, output = wait_for(
            proc, serial,
            b"NORTHSTAR_KEYBOARD_INPUT_SOURCE source=xhci irq1=0 queue=bounded\r\n",
            cursor,
        )
        cursor, output = wait_for(proc, serial, HELP_LINE, cursor)
        cursor, output = wait_for(proc, serial, b"northstar# ", cursor)
        transcript = serial_bytes(serial)
        if transcript.count(b"NORTHSTAR_XHCI_DEVICE_DISCONNECTED") != 1:
            raise RuntimeError(f"reconnect: disconnect report was not unique: {transcript[-2200:]!r}")
        if transcript.count(b"NORTHSTAR_XHCI_KEYBOARD_RECONNECTED") != 1:
            raise RuntimeError(f"reconnect: expected exactly one ready report: {transcript[-2200:]!r}")
        if transcript.count(HELP_LINE) != 2 or transcript.count(b"NORTHSTAR_KEYBOARD_INPUT_SOURCE") != 2:
            raise RuntimeError(f"reconnect: expected two independently accepted help commands: {transcript[-2200:]!r}")
        if b"PANIC" in transcript or b"NORTHSTAR_BOOT_FAIL" in transcript:
            raise RuntimeError(f"reconnect: panic/boot failure after replug: {transcript[-2200:]!r}")
        print(
            "PASS: delayed same-port QMP replug kept the empty port unready, then produced exactly one "
            "polling keyboard reconnect and accepted a second exact `help` command"
        )
    finally:
        stop_case(case)


def main():
    run_positive()
    run_msi_positive()
    run_disconnect_case("disconnect-usb-keyboard", ("xhci", "keyboard"), False)
    run_disconnect_case("disconnect-usb-keyboard-msi", ("xhci-msi", "keyboard"), True)
    run_reconnect_case()
    run_boot_assertion(
        "no-controller", "default", (),
        b"NORTHSTAR_XHCI_KEYBOARD_UNAVAILABLE reason=no_controller fallback=ps2\r\n",
    )
    run_boot_assertion(
        "empty-xhci-port", "default", ("xhci",),
        b"NORTHSTAR_XHCI_KEYBOARD_UNAVAILABLE reason=no_device fallback=ps2\r\n",
    )
    run_boot_assertion(
        "mouse-only", "default", ("xhci", "mouse"),
        b"NORTHSTAR_XHCI_KEYBOARD_UNAVAILABLE reason=no_boot_keyboard fallback=ps2\r\n",
    )
    run_boot_assertion(
        "controller-timeout", "controller-timeout", ("xhci",),
        b"NORTHSTAR_XHCI_KEYBOARD_UNAVAILABLE reason=controller_timeout fallback=ps2\r\n",
    )
    run_boot_assertion(
        "transfer-timeout", "transfer-timeout", ("xhci", "keyboard"),
        b"NORTHSTAR_XHCI_KEYBOARD_UNAVAILABLE reason=transfer_timeout fallback=ps2\r\n",
    )
    print("NORTHSTAR_XHCI_KEYBOARD_QEMU_OK bios=1 polling=1 msi=1 disconnect_polling=1 disconnect_msi=1 reconnect_polling=1 delayed_reinsert=1 no_early_ready=1 i8042_off=1 shift=1 ordinary_keys=1 backspace=1 enter=1 exact_help=1 handler=1 event_ring=1 lapic_eoi=1 no_controller=1 empty_port=1 mouse_only=1 controller_timeout=1 transfer_timeout=1")


if __name__ == "__main__":
    main()
