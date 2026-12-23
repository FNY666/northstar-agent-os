#!/usr/bin/env python3
"""Run the OS_ROOT CPL3 TCP socket API against a second Northstar QEMU guest."""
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


def build_test_client() -> tuple[Path, Path, bytes]:
    build_dir = DEFAULT_BUILD_DIR / "tcp-user-api-build"
    build_dir.mkdir(parents=True, exist_ok=True)
    root_object = build_dir / "tcp-user-api-init.o"
    root_elf = build_dir / "tcp-user-api-init.elf"
    subprocess.run(["as", "--64", str(KERNEL_DIR / "src/user_task_tcp_api.S"), "-o", str(root_object)], check=True)
    subprocess.run([
        "ld", "-m", "elf_x86_64", "-T", str(KERNEL_DIR / "user_elf.ld"),
        "--build-id=none", "-o", str(root_elf), str(root_object),
    ], check=True)
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("NORTHSTAR_"):
            env.pop(key, None)
    env.update({
        "NORTHSTAR_KERNEL_BUILD_DIR": str(build_dir),
        "NORTHSTAR_TCP_USER_API_TEST": "1",
        "NORTHSTAR_SERIAL_SHELL": "1",
        "NORTHSTAR_USER_ELF": str(root_elf),
    })
    build_log = build_dir / "build.log"
    with build_log.open("wb") as output:
        subprocess.run(["sh", str(KERNEL_DIR / "build.sh")], env=env,
                       cwd=KERNEL_DIR, stdout=output, stderr=subprocess.STDOUT,
                       check=True)
    log = build_log.read_bytes()
    match = re.search(rb"BIOS payload sectors: (\d+) \(kernel=(\d+), user_elf=(\d+)\)", log)
    if not match:
        raise RuntimeError("custom client build omitted BIOS sector report")
    payload_sectors, _, staged_user = map(int, match.groups())
    if not 1 <= payload_sectors <= 896 or staged_user != 0:
        raise RuntimeError(f"custom FAT16 client BIOS layout invalid: {match.groups()!r}")
    if b"files=INIT    ELF,CHILD   ELF,TCPCHILDELF,README  TXT" not in log:
        raise RuntimeError("custom root disk did not contain TCPCHILD.ELF")
    return build_dir / "northstar-kernel.img", build_dir / "northstar-fat16-root.img", log


def main() -> None:
    for path in (DEFAULT_BUILD_DIR / "northstar-kernel.img",
                 DEFAULT_BUILD_DIR / "northstar-fat16-root.img"):
        if not path.is_file():
            raise SystemExit(f"missing default Northstar guest artifact: {path}")
    client_image, client_disk, build_log = build_test_client()
    test_dir = DEFAULT_BUILD_DIR / "tcp-user-api-qemu"
    test_dir.mkdir(parents=True, exist_ok=True)
    relay = tcp_pair.EthernetRelay()
    nodes = []
    try:
        server_network = [
            "-netdev", f"socket,id=net0,connect=127.0.0.1:{relay.ports[0]}",
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:02",
        ]
        client_network = [
            "-netdev", f"socket,id=net0,connect=127.0.0.1:{relay.ports[1]}",
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:01",
        ]
        server = shell.launch(test_dir / "server.serial", test_dir / "server.qmp",
                              DEFAULT_BUILD_DIR / "northstar-fat16-root.img",
                              DEFAULT_BUILD_DIR / "northstar-kernel.img", server_network)
        nodes.append(server)
        client = shell.launch(test_dir / "client.serial", test_dir / "client.qmp",
                              client_disk, client_image, client_network)
        nodes.append(client)
        shell.qmp_call(server[1], "cont")
        server_cursor = shell.wait_shell(server[0], server[2])
        shell.type_text(server[1], "tcp-serve 8088 2\n")
        server_cursor, listen_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_NET_TCP_LISTEN", server_cursor, 20,
        )
        contains(listen_output, b"max_connections=2", "two-slot Northstar TCP listener")

        shell.qmp_call(client[1], "cont")
        client_cursor, output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_TCP_USER_API_ROOT_START", 0, 45,
        )
        client_cursor, output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_TCP_USER_API_NONROOT_DENIED task=3", client_cursor, 60,
        )
        client_cursor, output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_TCP_USER_API_CHILD_SUCCESS", client_cursor, 120,
        )
        client_cursor, output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_TCP_USER_API_ROOT_SUCCESS", client_cursor, 120,
        )
        for marker, description in (
            (b"NORTHSTAR_NET_TCP_USER_CONNECTED state=established checksum=valid", "user ELF TCP handshake"),
            (b"NORTHSTAR_NET_TCP_USER_TX bytes=192 segments=3 mss=64 acknowledged=all", "parent stream over one MSS"),
            (b"NORTHSTAR_NET_TCP_USER_TX bytes=195 segments=4 mss=64 acknowledged=all", "child stream over one MSS"),
            (b"NORTHSTAR_NET_TCP_USER_RX bytes=192 total=192 checksum=valid sequence=contiguous", "parent echo receive"),
            (b"NORTHSTAR_NET_TCP_USER_RX bytes=195 total=195 checksum=valid sequence=contiguous", "child echo receive"),
            (b"NORTHSTAR_NET_TCP_USER_DENIED task=3 operation=connect reason=principal_not_os_root", "non-root connect denial"),
            (b"NORTHSTAR_NET_TCP_USER_DENIED task=3 operation=send reason=principal_not_os_root", "non-root send denial before user copy"),
            (b"NORTHSTAR_NET_TCP_USER_DENIED task=3 operation=recv reason=principal_not_os_root", "non-root streaming receive denial"),
            (b"NORTHSTAR_NET_TCP_USER_DENIED task=3 operation=recv_waitall reason=principal_not_os_root", "non-root wait-all receive denial"),
            (b"NORTHSTAR_NET_TCP_USER_DENIED task=3 operation=shutdown_write reason=principal_not_os_root", "non-root write half-close denial"),
            (b"NORTHSTAR_NET_TCP_USER_DENIED task=3 operation=close reason=principal_not_os_root", "non-root close denial"),
            (b"NORTHSTAR_NET_TCP_USER_DENIED task=3 operation=bind reason=principal_not_os_root", "non-root bind denial"),
            (b"NORTHSTAR_NET_TCP_USER_DENIED task=3 operation=listen reason=principal_not_os_root", "non-root listen denial"),
            (b"NORTHSTAR_NET_TCP_USER_DENIED task=3 operation=accept reason=principal_not_os_root", "non-root accept denial"),
            (b"NORTHSTAR_PROCESS_REAPED task=4 parent=2 state=exited status=0", "root-principal child exit and reap"),
        ):
            contains(output, marker, description)
        contains(
            output,
            b"NORTHSTAR_TCP_USER_API_CHILD_SUCCESS cross_task_handle_denied=1 connect=1 stream_gt_mss=1 wait_all_echo=1 echo_verified=1 exit_cleanup=1",
            "cross-task handle rejection and exit-time socket cleanup test",
        )
        contains(output, b"NORTHSTAR_TCP_USER_API_ROOT_SUCCESS stream_gt_mss=1 invalid_handle=1 invalid_pointer=1 invalid_length=1 child_handle_isolation=1", "root user-mode proof")
        client_cursor, output = shell.wait_for(
            client[0], client[2],
            b"NORTHSTAR_TCP_USER_API_KERNEL_OK root_exit=0 nonroot_exit=0 child_reaped=1 socket_slots_released=1 fault_contained=0\r\n",
            client_cursor, 20,
        )
        contains(output, b"socket_slots_released=1", "kernel socket slot cleanup invariant")
        if b"NORTHSTAR_KERNEL_FAIL" in shell.serial_bytes(client[2]):
            raise RuntimeError("TCP user API guest finished with a kernel invariant failure")

        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_NET_TCP_SERVER_SUCCESS", server_cursor, 120,
        )
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_NET_TCP_SERVER_SUCCESS", server_cursor, 120,
        )
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"northstar# ", server_cursor, 30,
        )
        contains(server_output, b"slot=0", "first user socket accepted in server slot 0")
        contains(server_output, b"slot=1", "concurrent second user socket accepted in server slot 1")
        if server_output.count(b"NORTHSTAR_NET_TCP_SERVER_SUCCESS") < 2:
            raise RuntimeError("two Northstar server slots did not both complete")
        print("PASS: CPL3 OS_ROOT INIT.ELF connected to a second Northstar guest, exchanged two verified >MSS streams across simultaneous owned handles, and closed both sockets")
        print("PASS: non-root principal denied connect/send/recv/close/bind/listen/accept; invalid handle, user pointers, and >8192-byte lengths were rejected; child could not borrow parent's handle")
        print("PASS: two server slots completed in one QEMU session; FAT16 standard boot route and BIOS load-window checks passed")
        print("NORTHSTAR_TCP_USER_API_QEMU_OK cpl3_elf=1 root_principal_only=1 two_task_owned_slots=1 invalid_pointer=1 invalid_length=1 cross_task_handle=1 nonroot_denied=1 two_northstar_guests=1 host_tcp_endpoint=0")
    except Exception:
        for index, node in enumerate(nodes):
            output = shell.serial_bytes(node[2])
            modified = node[2].stat().st_mtime if node[2].exists() else 0
            print(f"GUEST_{index}_SERIAL_MTIME={modified:.6f}")
            print(f"GUEST_{index}_SERIAL_TAIL:\n{output[-4500:].decode(errors='replace')}")
        print("RELAY_ARP_TRACE:", relay.arp_events)
        raise
    finally:
        shell.stop(nodes)
        relay.close()


if __name__ == "__main__":
    main()
