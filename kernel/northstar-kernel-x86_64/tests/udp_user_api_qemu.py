#!/usr/bin/env python3
"""Run CPL3 OS_ROOT UDP socket ELFs between two Northstar QEMU guests."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

QEMU, DEFAULT_BUILD_DIR_S = sys.argv[1:]
DEFAULT_BUILD_DIR = Path(DEFAULT_BUILD_DIR_S)
KERNEL_DIR = Path(__file__).resolve().parent.parent
TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR))
sys.argv = [str(TESTS_DIR / "tcp_two_guest_qemu.py"), QEMU, str(DEFAULT_BUILD_DIR)]
import tcp_two_guest_qemu as tcp_pair  # noqa: E402

shell = tcp_pair.shell


def contains(output: bytes, marker: bytes, description: str) -> None:
    if marker not in output:
        raise RuntimeError(f"missing {description}: {marker!r}; serial tail={output[-5000:]!r}")


def build_guest(name: str, source_name: str) -> tuple[Path, Path, bytes]:
    build_dir = DEFAULT_BUILD_DIR / f"udp-user-api-{name}-build"
    build_dir.mkdir(parents=True, exist_ok=True)
    object_file = build_dir / f"{name}.o"
    user_elf = build_dir / f"{name}.elf"
    subprocess.run(["as", "--64", str(KERNEL_DIR / "src" / source_name), "-o", str(object_file)], check=True)
    subprocess.run([
        "ld", "-m", "elf_x86_64", "-s", "-z", "max-page-size=0x200",
        "-T", str(KERNEL_DIR / "user_elf_compact.ld"), "--build-id=none",
        "-o", str(user_elf), str(object_file),
    ], check=True)
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("NORTHSTAR_"):
            env.pop(key, None)
    env.update({
        "NORTHSTAR_KERNEL_BUILD_DIR": str(build_dir),
        "NORTHSTAR_UDP_USER_API_TEST": "1",
        "NORTHSTAR_SERIAL_SHELL": "1",
        "NORTHSTAR_USER_ELF": str(user_elf),
    })
    build_log = build_dir / "build.log"
    with build_log.open("wb") as output:
        subprocess.run(["sh", str(KERNEL_DIR / "build.sh")], env=env,
                       cwd=KERNEL_DIR, stdout=output, stderr=subprocess.STDOUT,
                       check=True)
    log = build_log.read_bytes()
    match = re.search(rb"BIOS payload sectors: (\d+) \(kernel=(\d+), user_elf=(\d+)\)", log)
    if not match:
        raise RuntimeError(f"{name} build omitted BIOS sector report")
    payload_sectors, _, staged_user = map(int, match.groups())
    if not 1 <= payload_sectors <= 896 or staged_user != 0:
        raise RuntimeError(f"{name} BIOS load window invalid: {match.groups()!r}")
    if b"files=INIT    ELF,CHILD   ELF,UDPCHILDELF,README  TXT" not in log:
        raise RuntimeError(f"{name} FAT16 disk did not stage custom INIT.ELF and UDPCHILD.ELF")
    return build_dir / "northstar-kernel.img", build_dir / "northstar-fat16-root.img", log


def run_pair(server_image: Path, server_disk: Path,
             peer_image: Path, peer_disk: Path) -> None:
    test_dir = DEFAULT_BUILD_DIR / "udp-user-api-qemu"
    test_dir.mkdir(parents=True, exist_ok=True)
    relay = tcp_pair.EthernetRelay()
    nodes = []
    try:
        server_network = [
            "-netdev", f"socket,id=net0,connect=127.0.0.1:{relay.ports[0]}",
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:02",
        ]
        peer_network = [
            "-netdev", f"socket,id=net0,connect=127.0.0.1:{relay.ports[1]}",
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:01",
        ]
        server = shell.launch(test_dir / "server.serial", test_dir / "server.qmp",
                              server_disk, server_image, server_network)
        nodes.append(server)
        peer = shell.launch(test_dir / "peer.serial", test_dir / "peer.qmp",
                            peer_disk, peer_image, peer_network)
        nodes.append(peer)

        shell.qmp_call(server[1], "cont")
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_CPL3_UDP_SERVER_START", 0, 60,
        )
        contains(server_output, b"NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_EXEC source=fat16_root",
                 "server loaded by the standard FAT16 ELF path")
        contains(server_output, b"NORTHSTAR_UDP_USER_API_HANDLE_GUARD_OK cross_owner=1 forged=1 generation=1",
                 "kernel owner/forged/generation handle guard")
        shell.qmp_call(peer[1], "cont")
        peer_cursor, peer_output = shell.wait_for(
            peer[0], peer[2], b"NORTHSTAR_CPL3_UDP_PEER_START", 0, 60,
        )
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_CPL3_UDP_SERVER_READY", server_cursor, 60,
        )
        peer_cursor, peer_output = shell.wait_for(
            peer[0], peer[2], b"NORTHSTAR_CPL3_UDP_PEER_SUCCESS", peer_cursor, 90,
        )
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_CPL3_UDP_SERVER_SUCCESS", server_cursor, 90,
        )
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_NET_UDP_USER_CLEANUP task=2 sockets=2 slots_free=1",
            server_cursor, 45,
        )
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_UDP_USER_API_KERNEL_OK root_exit=0 udp_slots_released=1 fault_contained=0",
            server_cursor, 45,
        )
        peer_cursor, peer_output = shell.wait_for(
            peer[0], peer[2], b"NORTHSTAR_UDP_USER_API_KERNEL_OK root_exit=0 udp_slots_released=1 fault_contained=0",
            peer_cursor, 45,
        )

        if not any(event[2] == 1 and event[7:] == ("192.0.2.1", "192.0.2.2")
                   for event in relay.arp_events):
            raise RuntimeError("L2 relay did not observe peer-to-server ARP resolution")
        if not any(event[2] == 2 and event[7:] == ("192.0.2.2", "192.0.2.1")
                   for event in relay.arp_events):
            raise RuntimeError("L2 relay did not observe server-to-peer ARP reply")

        for marker, description in (
            (b"NORTHSTAR_NET_UDP_USER_BIND task=2 local=192.0.2.2 port=9000", "server bind under OS_ROOT CPL3 task"),
            (b"NORTHSTAR_NET_UDP_USER_TRUNCATED task=2 port=9000 bytes=8 capacity=4", "atomic oversized receive rejection"),
            (b"NORTHSTAR_CPL3_UDP_CHILD_DENIED open=1 bind=1 sendto=1 recvfrom=1 close=1 config=1 root_task_boundary=1", "root-spawned child denied all five UDP calls and config snapshot"),
            (b"operation=open reason=not_root_service_task", "child open denied before socket allocation"),
            (b"operation=bind reason=not_root_service_task", "child bind denied before handle lookup"),
            (b"operation=sendto reason=not_root_service_task", "child sendto denied before user copy"),
            (b"operation=recvfrom reason=not_root_service_task", "child recvfrom denied before user copy"),
            (b"operation=close reason=not_root_service_task", "child close denied before handle lookup"),
            (b"NORTHSTAR_CPL3_UDP_SERVER_SUCCESS root_cpl3=1 bind_checks=1 invalid_destination=1 full=1 binary=1 source_metadata=1 truncation=1 zero_length=1 repeated_recv=1 timeout=1 child_nonroot=1 stale_handle=1 exit_cleanup=1 boundary=512", "CPL3 server behavior and exit cleanup"),
        ):
            contains(server_output, marker, description)
        contains(
            peer_output,
            b"NORTHSTAR_CPL3_UDP_PEER_SUCCESS root_cpl3=1 full=1 generation=1 invalid_pointer=1 invalid_length=1 binary=1 source_metadata=1 truncation=1 zero_length=1 repeated_recv=1 timeout=1 boundary=512",
            "CPL3 peer validation and bidirectional datagrams",
        )
        for guest_output in (server_output, peer_output):
            if b"NORTHSTAR_CPL3_UDP_SERVER_FAIL" in guest_output \
                    or b"NORTHSTAR_CPL3_UDP_PEER_FAIL" in guest_output \
                    or b"NORTHSTAR_CPL3_UDP_NONROOT_FAIL" in guest_output \
                    or b"NORTHSTAR_KERNEL_FAIL" in guest_output:
                raise RuntimeError("UDP user API guest reported a user ELF or kernel invariant failure")
        print("PASS: BIOS/FAT16 loaded independent server and peer INIT.ELF programs; both guests were Northstar with e1000 and an L2-only relay")
        print("PASS: CPL3 OS_ROOT guests exchanged empty, binary and 512-byte datagrams both ways; source IP/port, truncation, finite timeout, invalid pointers/lengths/addresses/ports, capacity, generation, stale/forged/cross-owner handles and non-root denial verified")
        print("PASS: server task exit released its still-open socket; both root tasks exited successfully with all UDP slots free")
        print("NORTHSTAR_UDP_USER_API_QEMU_OK cpl3_elf=1 root_principal_only=1 two_task_owned_slots=1 invalid_pointer=1 invalid_length=1 cross_owner=1 nonroot_denied=1 two_northstar_guests=1 bidirectional=1 binary=1 zero_length=1 truncation=1 boundary_512=1 timeout=1 exit_cleanup=1 host_udp_endpoint=0")
    except Exception:
        for index, node in enumerate(nodes):
            output = shell.serial_bytes(node[2])
            print(f"GUEST_{index}_SERIAL_TAIL:\n{output[-6000:].decode(errors='replace')}")
        print("RELAY_ARP_TRACE:", relay.arp_events)
        raise
    finally:
        shell.stop(nodes)
        relay.close()


def run_no_device(image: Path, disk: Path) -> None:
    test_dir = DEFAULT_BUILD_DIR / "udp-user-api-no-device-qemu"
    test_dir.mkdir(parents=True, exist_ok=True)
    node = None
    try:
        node = shell.launch(test_dir / "no-device.serial", test_dir / "no-device.qmp", disk, image)
        shell.qmp_call(node[1], "cont")
        cursor, output = shell.wait_for(
            node[0], node[2], b"NORTHSTAR_CPL3_UDP_NO_DEVICE_OK open=ENODEV", 0, 90,
        )
        cursor, output = shell.wait_for(
            node[0], node[2], b"NORTHSTAR_UDP_USER_API_KERNEL_OK root_exit=0 udp_slots_released=1 fault_contained=0",
            cursor, 45,
        )
        contains(output, b"NORTHSTAR_UDP_USER_API_HANDLE_GUARD_OK cross_owner=1 forged=1 generation=1",
                 "no-device build also ran kernel-owned handle guards")
        if b"NORTHSTAR_CPL3_UDP_NO_DEVICE_FAIL" in output or b"NORTHSTAR_KERNEL_FAIL" in output:
            raise RuntimeError("no-device UDP user API guest reported failure")
        print("PASS: QEMU -nic none booted the CPL3 UDP ELF from FAT16; UDP open returned ENODEV and root exit left all socket slots free")
        print("NORTHSTAR_UDP_USER_API_NO_DEVICE_QEMU_OK cpl3_elf=1 fat16=1 no_device=1 root_exit=0 slots_free=1")
    finally:
        shell.stop([node])


def main() -> None:
    server_image, server_disk, _ = build_guest("server", "user_task_udp_server.S")
    peer_image, peer_disk, _ = build_guest("peer", "user_task_udp_peer.S")
    no_device_image, no_device_disk, _ = build_guest("no-device", "user_task_udp_no_device.S")
    print("Verified three CPL3 UDP ELF BIOS/FAT16 builds and the standard BIOS load-window checks")
    run_pair(server_image, server_disk, peer_image, peer_disk)
    run_no_device(no_device_image, no_device_disk)


if __name__ == "__main__":
    main()
