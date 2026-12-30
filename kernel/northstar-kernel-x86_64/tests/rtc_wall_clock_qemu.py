#!/usr/bin/env python3
"""Exercise the real OS_ROOT `date` command against QEMU's RTC in BIOS boots."""
from __future__ import annotations

import datetime as dt
import json
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

QEMU, BUILD_DIR_S = sys.argv[1:]
BUILD_DIR = Path(BUILD_DIR_S)
FLOPPY = BUILD_DIR / "northstar-kernel.img"
DISK = BUILD_DIR / "northstar-fat16-root.img"
RUNS = BUILD_DIR / "rtc-wall-clock-qemu"
RUNS.mkdir(parents=True, exist_ok=True)
UTC = dt.timezone.utc
PROMPT = b"northstar# "
KEYBOARD_READY = b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=640"
DATE_LINE = re.compile(rb"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC)$")

CASES = (
    {
        "name": "leap-day-midnight",
        "base": "2024-02-29T23:59:40",
        "boundary": "2024-03-01T00:00:00",
        "no_acpi": False,
    },
    {
        "name": "century-1999-to-2000",
        "base": "1999-12-31T23:59:40",
        "boundary": "2000-01-01T00:00:00",
        "no_acpi": False,
    },
    {
        "name": "non-leap-century-2100",
        "base": "2100-02-28T23:59:40",
        "boundary": "2100-03-01T00:00:00",
        "no_acpi": False,
    },
    {
        "name": "no-acpi-century-fallback",
        "base": "2024-02-29T23:59:40",
        "boundary": "2024-03-01T00:00:00",
        "no_acpi": True,
    },
)


def parse_iso(value: str) -> dt.datetime:
    return dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC)


def qmp_connect(proc: subprocess.Popen[bytes], path: Path, timeout: float = 30.0):
    deadline = time.monotonic() + timeout
    last_error: BaseException | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"QEMU exited before QMP became ready: {proc.returncode}")
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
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
            connection.close()
            time.sleep(0.05)
    raise TimeoutError(f"QMP did not become ready: {last_error}")


def qmp_call(client, execute: str, arguments: dict | None = None):
    _connection, stream, request_id = client
    request_id += 1
    client[2] = request_id
    request = {"execute": execute, "id": request_id}
    if arguments is not None:
        request["arguments"] = arguments
    stream.write((json.dumps(request) + "\r\n").encode("ascii"))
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


def qcode_event(qcode: str, down: bool):
    return {"type": "key", "data": {"key": {"type": "qcode", "data": qcode}, "down": down}}


def send_key(client, qcode: str):
    qmp_call(client, "input-send-event", {"events": [qcode_event(qcode, True), qcode_event(qcode, False)]})
    time.sleep(0.003)


def type_text(client, text: str):
    for char in text:
        if char == "\n":
            send_key(client, "ret")
        elif char == " ":
            send_key(client, "spc")
        elif char == ".":
            send_key(client, "dot")
        elif char == "-":
            send_key(client, "minus")
        else:
            send_key(client, char)


def serial_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes() if path.exists() else b""
    except OSError:
        return b""


def wait_for(proc: subprocess.Popen[bytes], serial: Path, marker: bytes,
             start: int = 0, timeout: float = 45.0) -> tuple[int, bytes]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        output = serial_bytes(serial)
        found = output.find(marker, start)
        if found >= 0:
            return found + len(marker), output
        if proc.poll() is not None:
            raise RuntimeError(
                f"QEMU exited with {proc.returncode} waiting for {marker!r}; "
                f"serial tail={output[-3000:]!r}"
            )
        time.sleep(0.03)
    raise TimeoutError(f"timed out waiting for {marker!r}; serial tail={serial_bytes(serial)[-4000:]!r}")


def wait_until(monotonic_deadline: float, proc: subprocess.Popen[bytes]) -> None:
    while True:
        if proc.poll() is not None:
            raise RuntimeError(f"QEMU exited while waiting for a scheduled shell date: {proc.returncode}")
        remaining = monotonic_deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(remaining, 0.02))


def extract_date(segment: bytes, case_name: str) -> dt.datetime:
    normalized = segment.replace(b"\r", b"")
    matches = [match.group(1) for line in normalized.splitlines()
               if (match := DATE_LINE.fullmatch(line)) is not None]
    if len(matches) != 1:
        raise RuntimeError(
            f"{case_name}: expected exactly one standalone ISO UTC date line, found {matches!r}; "
            f"serial segment={normalized[-2400:]!r}"
        )
    try:
        text = matches[0].decode("ascii")
        parsed = dt.datetime.strptime(text, "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=UTC)
    except (UnicodeDecodeError, ValueError) as exc:
        raise RuntimeError(f"{case_name}: malformed ISO UTC date output {matches[0]!r}") from exc
    return parsed


def qemu_args(case: dict, serial: Path, qmp_path: Path):
    args = [
        QEMU,
        "-machine", "pc,accel=tcg",
        "-cpu", "max",
        "-m", "64M",
        "-drive", f"file={FLOPPY},format=raw,if=floppy",
        # The pc machine is i440FX + PIIX3; the legacy IDE drive is attached to
        # its PIIX3 IDE controller, matching the normal run-qemu.sh disk path.
        "-drive", f"file={DISK},format=raw,if=ide,index=0",
        "-boot", "order=a",
        "-rtc", f"base={case['base']},clock=vm",
        "-serial", f"file:{serial}",
        "-qmp", f"unix:{qmp_path},server=on,wait=off",
        "-monitor", "none",
        "-display", "none",
        "-no-reboot",
        "-no-shutdown",
        "-S",
        "-nic", "none",
    ]
    if case["no_acpi"]:
        args.append("-no-acpi")
    return args


def run_case(case: dict) -> None:
    name = case["name"]
    case_dir = RUNS / name
    case_dir.mkdir(parents=True, exist_ok=True)
    serial = case_dir / "serial.log"
    qmp_path = case_dir / "qmp.sock"
    stderr_path = case_dir / "qemu.stderr"
    qmp_path.unlink(missing_ok=True)
    serial.unlink(missing_ok=True)
    process = subprocess.Popen(
        qemu_args(case, serial, qmp_path),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=stderr_path.open("wb"),
    )
    client = None
    try:
        client = qmp_connect(process, qmp_path)
        configured_base = parse_iso(case["base"])
        boundary = parse_iso(case["boundary"])
        if boundary - configured_base != dt.timedelta(seconds=20):
            raise RuntimeError(f"{name}: fixed RTC base must be exactly 20 seconds before the boundary")

        # The VM starts stopped (-S). The explicit `cont` is the RTC time anchor:
        # `clock=vm` starts at the fixed -rtc base here and advances with host
        # monotonic time. Bracketing QMP `cont` avoids relying on optional QMP RTC
        # query support and includes QMP dispatch uncertainty in every assertion.
        cont_before = time.monotonic()
        qmp_call(client, "cont")
        cont_after = time.monotonic()
        if cont_after - cont_before > 1.0:
            raise RuntimeError(
                f"{name}: QMP cont host-monotonic bracket unexpectedly wide: "
                f"{cont_after - cont_before:.6f}s"
            )
        cursor, _ = wait_for(process, serial, KEYBOARD_READY)
        cursor, _ = wait_for(process, serial, PROMPT, cursor)

        # Request samples at +250 ms into each integer second, so expected output
        # is unambiguous while covering two seconds before through two seconds
        # after midnight. Startup/boot time is naturally accounted for because
        # all deadlines are relative to the measured cont anchor.
        results: list[tuple[dt.datetime, dt.datetime, dt.datetime, float]] = []
        sample_errors: list[str] = []
        for offset in (-2, -1, 0, 1, 2):
            expected = boundary + dt.timedelta(seconds=offset)
            target_elapsed = (expected - configured_base).total_seconds() + 0.25
            target_host = (cont_before + cont_after) / 2 + target_elapsed
            wait_until(target_host, process)

            command_start = time.monotonic()
            type_text(client, "date\n")
            end, output = wait_for(process, serial, PROMPT, cursor, timeout=10.0)
            command_end = time.monotonic()
            bracket_width = command_end - command_start
            if bracket_width > 0.75:
                raise RuntimeError(
                    f"{name}: shell date sample took too long to bracket "
                    f"({bracket_width:.3f}s); refusing an ambiguous time assertion"
                )
            actual = extract_date(output[cursor:end], f"{name} offset={offset:+d}s")
            cursor = end

            # Date is sampled after command dispatch and before the prompt returns.
            # Add cont uncertainty to both sides, then require exact agreement with
            # the scheduled second as well as membership in this independent bound.
            earliest = configured_base + dt.timedelta(
                seconds=max(0, int(command_start - cont_after))
            )
            latest = configured_base + dt.timedelta(
                seconds=max(0, int(command_end - cont_before))
            )
            if not earliest <= actual <= latest:
                sample_errors.append(
                    f"{name}: shell date is outside host-monotonic RTC bounds at offset {offset:+d}s: "
                    f"expected={expected.isoformat()} actual={actual.isoformat()} "
                    f"host_envelope=[{earliest.isoformat()},{latest.isoformat()}] "
                    f"cont_bracket={cont_after - cont_before:.6f}s"
                )
            if actual != expected:
                sample_errors.append(
                    f"{name}: shell `date` returned the wrong exact second at offset {offset:+d}s: "
                    f"expected={expected.isoformat()} actual={actual.isoformat()} "
                    f"host_envelope=[{earliest.isoformat()},{latest.isoformat()}]"
                )
            results.append((actual, earliest, latest, bracket_width))
            print(
                f"  SHELL_DATE {name} offset={offset:+d}s "
                f"actual={actual.strftime('%Y-%m-%d %H:%M:%S UTC')} "
                f"host_envelope=[{earliest.isoformat()},{latest.isoformat()}] "
                f"sample_bracket={bracket_width:.3f}s",
                flush=True,
            )

        for previous, current in zip(results, results[1:]):
            if current[0] - previous[0] != dt.timedelta(seconds=1):
                sample_errors.append(
                    f"{name}: shell date did not increment by exactly one second: "
                    f"{previous[0].isoformat()} -> {current[0].isoformat()}"
                )
        if sample_errors:
            raise RuntimeError("; ".join(sample_errors))

        mode = "-no-acpi" if case["no_acpi"] else "ACPI"
        print(
            f"PASS {name} firmware=SeaBIOS machine=pc/PIIX3-IDE accel=TCG mode={mode} "
            f"-rtc-base={case['base']} cont_elapsed={cont_after-cont_before:.6f}s "
            f"shell_dates={'|'.join(value[0].strftime('%Y-%m-%d %H:%M:%S') for value in results)} "
            f"sample_brackets={','.join(f'{value[3]:.3f}s' for value in results)}"
        )
    finally:
        if client is not None:
            try:
                qmp_call(client, "quit")
            except (OSError, RuntimeError, json.JSONDecodeError):
                pass
            try:
                client[1].close()
                client[0].close()
            except OSError:
                pass
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def main() -> None:
    for artifact in (FLOPPY, DISK):
        if not artifact.is_file() or artifact.stat().st_size == 0:
            raise SystemExit(f"missing default root-shell build artifact: {artifact}")
    failures: list[tuple[str, str]] = []
    for case in CASES:
        try:
            run_case(case)
        except Exception as exc:
            failures.append((case["name"], str(exc)))
            print(f"FAIL {case['name']}: {exc}", flush=True)
    if failures:
        print("NORTHSTAR_RTC_WALL_CLOCK_QEMU_FAILED", flush=True)
        for name, error in failures:
            print(f"  {name}: {error}", flush=True)
        raise SystemExit(1)
    print(
        "NORTHSTAR_RTC_WALL_CLOCK_QEMU_OK cases=4 real_root_shell=1 strict_iso_utc=1 "
        "exact_second_step=1 leap_day_midnight=1 century_1999_2000=1 "
        "nonleap_2100=1 no_acpi_fallback=1"
    )


if __name__ == "__main__":
    main()
