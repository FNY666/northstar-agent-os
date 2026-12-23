#!/usr/bin/env python3
"""Run short-lease DHCP lifecycle scenarios on the real BIOS/QEMU e1000 path."""
from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

QEMU, BUILD_DIR_S = sys.argv[1:]
BUILD_DIR = Path(BUILD_DIR_S)
KERNEL_DIR = Path(__file__).resolve().parent.parent
TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR))
sys.argv = [str(TESTS_DIR / "root_shell_network_qemu.py"), QEMU, str(BUILD_DIR)]
import root_shell_network_qemu as shell  # noqa: E402
from dhcp_qemu_support import (  # noqa: E402
    BROADCAST_MAC,
    CLIENT_IP,
    SERVER_IP,
    SERVER_MAC,
    DhcpSocketPeer,
)


def contains(output: bytes, marker: bytes, description: str) -> None:
    if marker not in output:
        raise RuntimeError(f"missing {description}: {marker!r}; serial tail={output[-6000:]!r}")


def wait_lifecycle_result(proc, serial: Path, start: int, seconds: float):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        output = shell.serial_bytes(serial)
        failed = output.find(b"NORTHSTAR_DHCP_LIFECYCLE_TEST_FAIL", start)
        if failed >= 0:
            raise RuntimeError(f"guest reported lifecycle failure: {output[failed:][-5000:]!r}")
        failed = output.find(b"NORTHSTAR_KERNEL_FAIL", start)
        if failed >= 0:
            raise RuntimeError(f"guest kernel failure: {output[failed:][-5000:]!r}")
        failed = output.find(b"NORTHSTAR_USER_FAULT", start)
        if failed >= 0:
            raise RuntimeError(f"guest user task fault: {output[failed:][-5000:]!r}")
        found = output.find(b"NORTHSTAR_DHCP_LIFECYCLE_TEST_OK", start)
        if found >= 0:
            return found + len(b"NORTHSTAR_DHCP_LIFECYCLE_TEST_OK"), output
        if proc.poll() is not None:
            raise RuntimeError(f"QEMU exited with {proc.returncode}; serial tail={output[-3500:]!r}")
        time.sleep(0.03)
    raise TimeoutError(
        "timed out waiting for lifecycle completion; "
        f"serial tail={shell.serial_bytes(serial)[-3500:]!r}"
    )


def build_test_elf(name: str, define: str) -> Path:
    build_dir = BUILD_DIR / f"dhcp-lifecycle-elf-{name}"
    build_dir.mkdir(parents=True, exist_ok=True)
    source = TESTS_DIR / "user_dhcp_lifecycle_test.c"
    obj = build_dir / "user_dhcp_lifecycle_test.o"
    elf = build_dir / "user_dhcp_lifecycle_test.elf"
    flags = [
        "-m64", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-pic",
        "-fno-pie", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        "-mno-red-zone", f"-D{define}=1",
    ]
    subprocess.run(["gcc", *flags, "-c", str(source), "-o", str(obj)], check=True)
    subprocess.run([
        "ld", "-m", "elf_x86_64", "-s", "-z", "max-page-size=0x200",
        "-T", str(KERNEL_DIR / "user_elf.ld"), "--build-id=none",
        "-o", str(elf), str(obj),
    ], check=True)
    if not elf.read_bytes().startswith(b"\x7fELF") or elf.stat().st_size > 120 * 512:
        raise RuntimeError(f"invalid or oversized lifecycle test ELF: {elf.stat().st_size} bytes")
    return elf


def build_guest(name: str, elf: Path) -> tuple[Path, Path]:
    build_dir = BUILD_DIR / f"dhcp-lifecycle-image-{name}"
    build_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    for key in tuple(env):
        if key.startswith("NORTHSTAR_"):
            env.pop(key, None)
    env.update({
        "NORTHSTAR_KERNEL_BUILD_DIR": str(build_dir),
        "NORTHSTAR_UDP_USER_API_TEST": "1",
        "NORTHSTAR_SERIAL_SHELL": "1",
        "NORTHSTAR_USER_ELF": str(elf),
    })
    build_log = BUILD_DIR / f"dhcp-lifecycle-{name}-build.log"
    with build_log.open("wb") as log:
        subprocess.run(["sh", str(KERNEL_DIR / "build.sh")], env=env,
                       cwd=KERNEL_DIR, stdout=log, stderr=subprocess.STDOUT,
                       check=True)
    report = build_log.read_bytes()
    match = re.search(rb"BIOS payload sectors: (\d+) \(kernel=(\d+), user_elf=(\d+)\)", report)
    if not match:
        raise RuntimeError("lifecycle build omitted BIOS load-window report")
    sectors, _kernel, staged_elf = map(int, match.groups())
    if not 1 <= sectors <= 896 or staged_elf != 0:
        raise RuntimeError(f"BIOS load window invalid: sectors={sectors} staged_elf={staged_elf}")
    image = BUILD_DIR / f"dhcp-lifecycle-{name}-boot.img"
    disk = BUILD_DIR / f"dhcp-lifecycle-{name}-fat16.img"
    shutil.copy2(build_dir / "northstar-kernel.img", image)
    shutil.copy2(build_dir / "northstar-fat16-root.img", disk)
    return image, disk


def validate_request_trace(peer: DhcpSocketPeer, *, expect_rebind: bool) -> None:
    renewals = [item for item in peer.dhcp_lifecycle_requests if item["phase"] == "renew"]
    rebinds = [item for item in peer.dhcp_lifecycle_requests if item["phase"] == "rebind"]
    if not renewals or (expect_rebind and not rebinds):
        raise RuntimeError(f"missing T1/T2 packet traces: {peer.dhcp_lifecycle_requests!r}")
    if len(renewals) > 5 or len(rebinds) > 5:
        raise RuntimeError(f"lifecycle retry count exceeded bound: T1={len(renewals)} T2={len(rebinds)}")
    for phase, requests in (("renew", renewals), ("rebind", rebinds)):
        for item in requests:
            expected_destination = SERVER_IP if phase == "renew" else bytes((255, 255, 255, 255))
            expected_mac = SERVER_MAC if phase == "renew" else BROADCAST_MAC
            expected_flags = 0 if phase == "renew" else 0x8000
            options = item["options"]
            if (item["source_ip"] != CLIENT_IP
                    or item["destination_ip"] != expected_destination
                    or item["destination_mac"] != expected_mac
                    or item["ciaddr"] != CLIENT_IP
                    or item["flags"] != expected_flags
                    or options.get(53) != b"\x03"
                    or 50 in options or 54 in options):
                raise RuntimeError(f"invalid {phase} DHCPREQUEST: {item!r}")
        for previous, current in zip(requests, requests[1:]):
            delta = float(current["time"]) - float(previous["time"])
            if delta < 0.15:
                raise RuntimeError(f"{phase} retry was not backoff-bounded: {delta:.3f}s")


def validate_initial_dora_trace(peer: DhcpSocketPeer) -> None:
    traces = peer.dora_option_traces
    message_types = {int(item["message_type"]) for item in traces}
    if not traces or not {1, 3}.issubset(message_types):
        raise RuntimeError(f"missing DORA option traces: {traces!r}")
    for item in traces:
        requested = set(item["parameter_request_list"])
        if not {58, 59}.issubset(requested) or item["reply_timers"] != (58, 59):
            raise RuntimeError(f"DORA did not negotiate requested T1/T2 options: {item!r}")


def run_case(name: str, define: str, mode: str, lease: int, t1: int, t2: int,
             markers: tuple[bytes, ...], *, expect_rebind: bool,
             timeout: float, expect_recovery: bool = True,
             expect_idle_pump: bool = False) -> None:
    cases = BUILD_DIR / f"dhcp-lifecycle-qemu-{name}"
    cases.mkdir(parents=True, exist_ok=True)
    elf = build_test_elf(name, define)
    image, disk = build_guest(name, elf)
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()

    node = None
    peer = None
    try:
        node = shell.launch(
            cases / "guest.serial", cases / "guest.qmp", disk, image,
            ["-netdev", f"socket,id=net0,listen=127.0.0.1:{port}",
             "-device", "e1000,netdev=net0,mac=52:54:00:12:34:01"],
        )
        connection = socket.create_connection(("127.0.0.1", port), timeout=10)
        peer = DhcpSocketPeer(
            connection, mode, lease_seconds=lease,
            renewal_seconds=t1, rebinding_seconds=t2,
        )
        shell.qmp_call(node[1], "cont")
        cursor, output = shell.wait_for(
            node[0], node[2], b"NORTHSTAR_DHCP_LIFECYCLE_TEST_START cpl3=1", 0, 90,
        )
        cursor, output = wait_lifecycle_result(node[0], node[2], cursor, timeout)
        for marker in markers:
            contains(output, marker, marker.decode(errors="replace"))
        validate_initial_dora_trace(peer)
        validate_request_trace(peer, expect_rebind=expect_rebind)
        if expect_recovery and (peer.discover_count < 2 or peer.request_count < 2):
            raise RuntimeError(f"server recovery did not complete a second DORA: discovers={peer.discover_count} requests={peer.request_count}")
        if expect_idle_pump:
            idle_markers = (
                b"NORTHSTAR_DHCP_LIFECYCLE_IDLE_SLEEP_START",
                b"NORTHSTAR_IDLE_ENTER all_user_tasks_blocked=1",
                b"NORTHSTAR_IDLE_NETWORK_PUMP cpl=0 irq=event_top_half bounded_rx=1 idle=sti_hlt",
                b"NORTHSTAR_DHCP_LIFECYCLE_IDLE_SLEEP_RESUMED",
            )
            positions = [output.find(marker) for marker in idle_markers]
            if any(position < 0 for position in positions) or positions != sorted(positions):
                raise RuntimeError(f"idle pump did not run between block and resume: {positions!r}")
        if peer.error is not None:
            raise RuntimeError(f"DHCP peer error: {peer.error!r}")
        print(
            f"PASS: actual BIOS/QEMU {name}: T1 unicast requests={len([x for x in peer.dhcp_lifecycle_requests if x['phase'] == 'renew'])}, "
            f"T2 broadcast requests={len([x for x in peer.dhcp_lifecycle_requests if x['phase'] == 'rebind'])}, "
            f"DORA timers=PRL58,59/reply58,59 recovery={peer.discover_count >= 2}"
        )
    except Exception:
        if node is not None:
            output = shell.serial_bytes(node[2])
            print(f"LIFECYCLE_{name}_SERIAL_TAIL:\n{output[-9000:].decode(errors='replace')}")
        if peer is not None:
            print("DHCP_LIFECYCLE_PACKET_TRACE:", peer.dhcp_lifecycle_requests)
        raise
    finally:
        if peer is not None:
            peer.close()
        shell.stop([node])


def main() -> None:
    run_case(
        "ack-nak", "NORTHSTAR_DHCP_LIFECYCLE_ACK_NAK",
        "lifecycle-ack-nak", 8, 1, 4,
        (b"NORTHSTAR_NET_DHCP_CLOCK_READY", b"NORTHSTAR_DHCP_LIFECYCLE_T1_STATE_OK",
         b"NORTHSTAR_DHCP_LIFECYCLE_ACK_SNAPSHOT_OK",
         b"NORTHSTAR_DHCP_LIFECYCLE_T2_STATE_OK",
         b"NORTHSTAR_DHCP_LIFECYCLE_NAK_REVOKE_OK",
         b"NORTHSTAR_DHCP_LIFECYCLE_RECOVERY_OK"),
        expect_rebind=True, timeout=60,
    )
    run_case(
        "silent-expiry", "NORTHSTAR_DHCP_LIFECYCLE_SILENT_EXPIRY",
        "lifecycle-silent", 22, 1, 18,
        (b"NORTHSTAR_NET_DHCP_CLOCK_READY", b"NORTHSTAR_DHCP_LIFECYCLE_EXPIRY_OK",
         b"NORTHSTAR_DHCP_LIFECYCLE_RECOVERY_OK"),
        expect_rebind=True, timeout=90,
    )
    run_case(
        "idle-renewal", "NORTHSTAR_DHCP_LIFECYCLE_IDLE",
        "lifecycle-ack-nak", 8, 1, 4,
        (b"NORTHSTAR_NET_DHCP_CLOCK_READY",
         b"NORTHSTAR_DHCP_LIFECYCLE_IDLE_SLEEP_START",
         b"NORTHSTAR_IDLE_ENTER all_user_tasks_blocked=1",
         b"NORTHSTAR_IDLE_NETWORK_PUMP cpl=0 irq=event_top_half bounded_rx=1 idle=sti_hlt",
         b"NORTHSTAR_DHCP_LIFECYCLE_IDLE_SLEEP_RESUMED",
         b"NORTHSTAR_DHCP_LIFECYCLE_IDLE_RENEWAL_OK"),
        expect_rebind=False, timeout=30,
        expect_recovery=False, expect_idle_pump=True,
    )
    print("NORTHSTAR_DHCP_LIFECYCLE_QEMU_OK actual_bios=1 e1000=1 dora_prl_timers=1 t1_unicast=1 t2_broadcast=1 renewal_snapshot=1 idle_renewal=1 nak_revoke=1 expiry_revoke=1 bounded_backoff=1 server_recovery=1")


if __name__ == "__main__":
    main()
