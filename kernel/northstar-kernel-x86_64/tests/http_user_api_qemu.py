#!/usr/bin/env python3
"""Run a FAT16 CPL3 HTTP/1.0 client against a second Northstar guest."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

QEMU, BUILD_DIR_S = sys.argv[1:]
BUILD_DIR = Path(BUILD_DIR_S)
KERNEL_DIR = Path(__file__).resolve().parent.parent
TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR))
sys.argv = [str(TESTS_DIR / "tcp_two_guest_qemu.py"), QEMU, str(BUILD_DIR)]
import tcp_two_guest_qemu as tcp_pair  # noqa: E402

shell = tcp_pair.shell


def contains(output: bytes, marker: bytes, description: str) -> None:
    if marker not in output:
        raise RuntimeError(f"missing {description}: {marker!r}; serial tail={output[-6000:]!r}")


def build_c_elf(name: str, source_names: tuple[str, ...]) -> Path:
    build_dir = BUILD_DIR / f"http-{name}-elf-build"
    build_dir.mkdir(parents=True, exist_ok=True)
    flags = [
        "-m64", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-pic",
        "-fno-pie", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        "-mno-red-zone", "-mno-mmx", "-mno-sse", "-mno-sse2",
        "-I", str(KERNEL_DIR / "src"),
    ]
    objects: list[Path] = []
    for source_name in source_names:
        source = KERNEL_DIR / "src" / source_name
        object_file = build_dir / f"{source.stem}.o"
        subprocess.run(["gcc", *flags, "-c", str(source), "-o", str(object_file)], check=True)
        objects.append(object_file)
    elf_path = build_dir / f"{name}.elf"
    subprocess.run([
        "ld", "-m", "elf_x86_64", "-s", "-z", "max-page-size=0x200",
        "-T", str(KERNEL_DIR / "user_elf.ld"), "--build-id=none",
        "-o", str(elf_path), *(str(item) for item in objects),
    ], check=True)
    contents = elf_path.read_bytes()
    if not contents.startswith(b"\x7fELF") or len(contents) > 120 * 512:
        raise RuntimeError(f"{name} ELF is invalid or exceeds BIOS/FAT16 INIT.ELF limit")
    return elf_path


def build_guest(name: str, user_elf: Path) -> tuple[Path, Path, bytes]:
    build_dir = BUILD_DIR / f"http-{name}-image-build"
    build_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    for key in tuple(env):
        if key.startswith("NORTHSTAR_"):
            env.pop(key, None)
    env.update({
        "NORTHSTAR_KERNEL_BUILD_DIR": str(build_dir),
        "NORTHSTAR_SERIAL_SHELL": "1",
        "NORTHSTAR_USER_ELF": str(user_elf),
    })
    log_path = BUILD_DIR / f"http-{name}-build.log"
    with log_path.open("wb") as log:
        subprocess.run(["sh", str(KERNEL_DIR / "build.sh")], env=env,
                       cwd=KERNEL_DIR, stdout=log, stderr=subprocess.STDOUT,
                       check=True)
    log = log_path.read_bytes()
    match = re.search(rb"BIOS payload sectors: (\d+) \(kernel=(\d+), user_elf=(\d+)\)", log)
    if not match:
        raise RuntimeError(f"{name} image omitted BIOS load-window report")
    payload_sectors, _, staged_user = map(int, match.groups())
    if not 1 <= payload_sectors <= 896 or staged_user != 0:
        raise RuntimeError(f"{name} image violates BIOS/FAT16 staging bounds: {match.groups()!r}")
    if b"files=INIT    ELF,CHILD   ELF,README  TXT" not in log:
        raise RuntimeError(f"{name} FAT16 disk omitted custom INIT.ELF")
    return build_dir / "northstar-kernel.img", build_dir / "northstar-fat16-root.img", log


def main() -> None:
    client_elf = build_c_elf("client", ("user_http_get.c", "user_http_response.c"))
    server_elf = build_c_elf("server", ("user_http_responder.c",))
    client_image, client_disk, _ = build_guest("client", client_elf)
    server_image, server_disk, _ = build_guest("server", server_elf)

    test_dir = BUILD_DIR / "http-user-api-qemu"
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
                              server_disk, server_image, server_network)
        nodes.append(server)
        client = shell.launch(test_dir / "client.serial", test_dir / "client.qmp",
                              client_disk, client_image, client_network)
        nodes.append(client)

        shell.qmp_call(server[1], "cont")
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_HTTP_SERVER_READY port=8088", 0, 90,
        )
        contains(server_output, b"NORTHSTAR_NET_TCP_USER_LISTEN local=192.0.2.2 port=8088 backlog=1",
                 "CPL3 OS_ROOT TCP listener on the responder guest")

        shell.qmp_call(client[1], "cont")
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_HTTP_GET_START", 0, 90,
        )
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_HTTP_GET_SUCCESS status=200 content_length=22 body=",
            client_cursor, 180,
        )
        contains(client_output, b"Northstar says hello.\n", "exact bounded HTTP response body")
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_HTTP_SERVER_SUCCESS", server_cursor, 120,
        )
        response_tx = re.search(
            rb"NORTHSTAR_NET_TCP_USER_TX bytes=(\d+) segments=(\d+) mss=64 acknowledged=all",
            server_output,
        )
        if response_tx is None or int(response_tx.group(2)) < 2:
            raise RuntimeError("CPL3 responder did not transmit the HTTP response across TCP segments")

        for output, marker, description in (
            (client_output, b"NORTHSTAR_NET_TCP_USER_CONNECTED state=established checksum=valid",
             "CPL3 client TCP handshake"),
            (client_output, b"NORTHSTAR_NET_TCP_USER_TX bytes=63 segments=1 mss=64 acknowledged=all",
             "HTTP/1.0 GET request delivered over TCP"),
            (client_output, b"NORTHSTAR_NET_TCP_USER_RX bytes=", "HTTP response received by CPL3 client"),
            (server_output, b"NORTHSTAR_NET_TCP_USER_BIND task=2 local=192.0.2.2 port=8088",
             "server bind as OS_ROOT task"),
            (server_output, b"NORTHSTAR_NET_TCP_USER_ACCEPT task=2", "server accept as OS_ROOT task"),
            (server_output, b"NORTHSTAR_HTTP_SERVER_SUCCESS cpl3_os_root=1 get_request_verified=1 response_status=200 content_length=22 close=1",
             "Northstar user-mode responder validation and close"),
        ):
            contains(output, marker, description)
        if b"NORTHSTAR_HTTP_GET_FAIL" in client_output or b"NORTHSTAR_HTTP_SERVER_FAIL" in server_output:
            raise RuntimeError("HTTP CPL3 guest reported an application failure")
        if b"NORTHSTAR_KERNEL_FAIL" in client_output or b"NORTHSTAR_KERNEL_FAIL" in server_output:
            raise RuntimeError("HTTP QEMU guest reported a kernel invariant failure")

        print("PASS: BIOS/FAT16 booted two independent Northstar guests with CPL3 OS_ROOT C ELFs")
        print("PASS: client issued GET /northstar HTTP/1.0, parsed status/Content-Length/body, and closed its task-owned TCP socket")
        print("PASS: second Northstar guest accepted the request in CPL3 and returned HTTP/1.0 200 with a bounded body")
        print(f"PASS: Northstar CPL3 responder split the HTTP response across {response_tx.group(2).decode()} TCP segments")
        print("NORTHSTAR_HTTP_USER_API_QEMU_OK cpl3_client=1 cpl3_server=1 two_northstar_guests=1 fat16=1 host_tcp_endpoint=0 status=200 content_length=22 close=1")
    except Exception:
        for index, node in enumerate(nodes):
            output = shell.serial_bytes(node[2])
            print(f"GUEST_{index}_SERIAL_TAIL:\n{output[-6000:].decode(errors='replace')}")
        print("RELAY_ARP_TRACE:", relay.arp_events)
        raise
    finally:
        shell.stop(nodes)
        relay.close()


if __name__ == "__main__":
    main()
