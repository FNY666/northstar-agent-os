#!/usr/bin/env python3
"""Run a CPL3 OS_ROOT TCP server ELF against an independent Northstar QEMU peer."""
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
        raise RuntimeError(f"missing {description}: {marker!r}; serial tail={output[-4500:]!r}")


def build_guest(name: str, source_name: str) -> tuple[Path, Path, bytes]:
    build_dir = DEFAULT_BUILD_DIR / f"tcp-user-server-{name}-build"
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
    if b"files=INIT    ELF,CHILD   ELF,README  TXT" not in log:
        raise RuntimeError(f"{name} FAT16 disk did not stage its custom INIT.ELF")
    return build_dir / "northstar-kernel.img", build_dir / "northstar-fat16-root.img", log


def main() -> None:
    server_image, server_disk, server_build = build_guest("server", "user_task_tcp_server.S")
    peer_image, peer_disk, peer_build = build_guest("peer", "user_task_tcp_peer.S")
    print("Verified both CPL3 INIT.ELF BIOS payloads fit the standard load window and use FAT16 root loading")

    test_dir = DEFAULT_BUILD_DIR / "tcp-user-server-qemu"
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
            server[0], server[2], b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=640", 0, 60,
        )
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_CPL3_TCP_SERVER_START", 0, 60,
        )
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_NET_TCP_USER_LISTEN", server_cursor, 60,
        )
        contains(server_output, b"backlog=2", "two-entry fixed backlog on CPL3 OS_ROOT listener")

        relay.set_faults(second_syn=True, server_port=8088)
        shell.qmp_call(peer[1], "cont")
        peer_cursor, peer_output = shell.wait_for(
            peer[0], peer[2], b"NORTHSTAR_CPL3_TCP_PEER_START", 0, 60,
        )
        peer_cursor, peer_output = shell.wait_for(
            peer[0], peer[2], b"NORTHSTAR_CPL3_TCP_PEER_SUCCESS", peer_cursor, 180,
        )
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_CPL3_TCP_SERVER_SUCCESS", server_cursor, 180,
        )
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_NET_TCP_USER_LISTENER_CLEANUP task=2 port=8089 listening=0",
            server_cursor, 30,
        )
        for marker, description in (
            (b"NORTHSTAR_NET_TCP_USER_BIND task=2 local=192.0.2.2 port=8088", "server bind under root task 2"),
            (b"NORTHSTAR_NET_TCP_USER_LISTEN local=192.0.2.2 port=8088 backlog=2", "server listen from CPL3 user ELF"),
            (b"NORTHSTAR_NET_TCP_USER_REJECT reason=port_unbound port=8089", "unbound server port returned TCP reset"),
            (b"NORTHSTAR_NET_TCP_USER_REJECT reason=backlog_full_or_slots_full", "third peer rejected at full fixed listener/socket capacity"),
            (b"NORTHSTAR_NET_TCP_USER_ACCEPT task=2", "accepted peer transferred into root task-owned socket table"),
            (b"NORTHSTAR_CPL3_TCP_SERVER_SUCCESS root_cpl3=1 bind_checks=1 backlog=2 accepted=2 echoed=2 listener_close=1 listener_exit_cleanup=1", "CPL3 server result"),
        ):
            contains(server_output, marker, description)
        if server_output.count(b"NORTHSTAR_NET_TCP_USER_ACCEPT task=2") != 2:
            raise RuntimeError("server did not accept both streams into its fixed two-slot socket table")
        with relay.lock:
            injected_syns = [
                event for event in relay.tcp_events
                if event["injected"] and event["flags"] & 0x02 and not event["flags"] & 0x10
                and event["destination_port"] == 8088
            ]
            overflow_resets = [
                event for event in relay.tcp_events
                if event["source_side"] == 0 and event["flags"] & 0x04
                and event["destination_port"] == 43210
            ]
        if len(injected_syns) != 1:
            raise RuntimeError(f"expected one injected third SYN for backlog-overflow coverage, got {len(injected_syns)}")
        if len(overflow_resets) != 1:
            raise RuntimeError(f"expected one Northstar RST for the injected overflow SYN, got {len(overflow_resets)}")
        contains(
            peer_output,
            b"NORTHSTAR_CPL3_TCP_PEER_SUCCESS refusal=1 slot_recovered=1 connect=2 concurrent_slots=2 echo_verified=2 close=2",
            "independent Northstar client recovered a refused socket slot and exchanged both streams",
        )
        contains(peer_output, b"NORTHSTAR_NET_TCP_FAILURE phase=user_handshake reason=refused", "client refusal from unbound port")
        if b"NORTHSTAR_CPL3_TCP_SERVER_FAIL" in server_output or b"NORTHSTAR_CPL3_TCP_PEER_FAIL" in peer_output:
            raise RuntimeError("CPL3 TCP QEMU guest reported a user ELF failure")
        if b"NORTHSTAR_KERNEL_FAIL" in server_output or b"NORTHSTAR_KERNEL_FAIL" in peer_output:
            raise RuntimeError("CPL3 TCP QEMU guest reported a kernel invariant failure")
        print("PASS: BIOS/FAT16 loaded the OS_ROOT server INIT.ELF and independent peer INIT.ELF under the default QMP/PS2 path")
        print("PASS: CPL3 OS_ROOT server bound/listened/accepted; local-address/port/backlog/forged-handle/overflow and task-exit cleanup checks passed")
        print("PASS: independent Northstar QEMU client observed refusal on port 8089, recovered the slot, held two concurrent sockets, and verified both echoes")
        print("NORTHSTAR_TCP_USER_SERVER_QEMU_OK server_cpl3_elf=1 principal_os_root=1 qmp_ps2=1 fat16=1 independent_northstar_peer=1 refusal=1 slot_recovery=1 two_slots=1 handles=1 bounds=1")
    except Exception:
        for index, node in enumerate(nodes):
            output = shell.serial_bytes(node[2])
            print(f"GUEST_{index}_SERIAL_TAIL:\n{output[-5000:].decode(errors='replace')}")
        print("RELAY_ARP_TRACE:", relay.arp_events)
        raise
    finally:
        shell.stop(nodes)
        relay.close()


if __name__ == "__main__":
    main()
