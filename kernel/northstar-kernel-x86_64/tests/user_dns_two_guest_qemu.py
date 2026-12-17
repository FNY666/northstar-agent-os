#!/usr/bin/env python3
"""Exercise CPL3 user-space DNS over UDP between two Northstar QEMU guests."""
from __future__ import annotations

import os
import re
import shutil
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


def build_c_elf(name: str) -> Path:
    build_dir = BUILD_DIR / "user-dns-elf-build"
    build_dir.mkdir(parents=True, exist_ok=True)
    source = KERNEL_DIR / "src" / f"user_dns_{name}.c"
    wire_source = KERNEL_DIR / "src" / "user_dns_wire.c"
    wire_object = build_dir / "user_dns_wire.o"
    app_object = build_dir / f"user_dns_{name}.o"
    elf_path = build_dir / f"user_dns_{name}.elf"
    flags = [
        "-m64", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-pic",
        "-fno-pie", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        "-mno-red-zone",
    ]
    subprocess.run(["gcc", *flags, "-c", str(wire_source), "-o", str(wire_object)], check=True)
    subprocess.run(["gcc", *flags, "-c", str(source), "-o", str(app_object)], check=True)
    subprocess.run([
        "ld", "-m", "elf_x86_64", "-s", "-z", "max-page-size=0x200",
        "-T", str(KERNEL_DIR / "user_elf.ld"), "--build-id=none",
        "-o", str(elf_path), str(app_object), str(wire_object),
    ], check=True)
    if not elf_path.read_bytes().startswith(b"\x7fELF"):
        raise RuntimeError(f"{name} user program is not an ELF")
    if elf_path.stat().st_size > 120 * 512:
        raise RuntimeError(f"{name} user ELF exceeds BIOS/FAT16 INIT limit")
    return elf_path


def build_guest(name: str, user_elf: Path) -> tuple[Path, Path, bytes]:
    build_dir = BUILD_DIR / "northstar-image-build"
    build_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    for key in tuple(env):
        if key.startswith("NORTHSTAR_"):
            env.pop(key, None)
    env.update({
        "NORTHSTAR_KERNEL_BUILD_DIR": str(build_dir),
        "NORTHSTAR_UDP_USER_API_TEST": "1",
        "NORTHSTAR_SERIAL_SHELL": "1",
        "NORTHSTAR_USER_ELF": str(user_elf),
    })
    build_log = BUILD_DIR / f"{name}-build.log"
    with build_log.open("wb") as log:
        subprocess.run(["sh", str(KERNEL_DIR / "build.sh")], env=env,
                       cwd=KERNEL_DIR, stdout=log, stderr=subprocess.STDOUT,
                       check=True)
    log_data = build_log.read_bytes()
    match = re.search(rb"BIOS payload sectors: (\d+) \(kernel=(\d+), user_elf=(\d+)\)", log_data)
    if not match:
        raise RuntimeError(f"{name} build omitted BIOS load-window report")
    total_sectors, _, staged_user = map(int, match.groups())
    if not 1 <= total_sectors <= 896 or staged_user != 0:
        raise RuntimeError(f"{name} BIOS physical load window invalid: {match.groups()!r}")
    if b"files=INIT    ELF,CHILD   ELF,UDPCHILDELF,README  TXT" not in log_data:
        raise RuntimeError(f"{name} FAT16 image omitted the custom INIT.ELF or non-root UDP child fixture")
    image = BUILD_DIR / f"{name}-northstar-kernel.img"
    disk = BUILD_DIR / f"{name}-northstar-fat16-root.img"
    shutil.copy2(build_dir / "northstar-kernel.img", image)
    shutil.copy2(build_dir / "northstar-fat16-root.img", disk)
    return image, disk, log_data


def run_pair(resolver_image: Path, resolver_disk: Path,
             responder_image: Path, responder_disk: Path) -> None:
    test_dir = BUILD_DIR / "user-dns-two-guest-qemu"
    test_dir.mkdir(parents=True, exist_ok=True)
    relay = tcp_pair.EthernetRelay()
    nodes = []
    try:
        resolver_network = [
            "-netdev", f"socket,id=net0,connect=127.0.0.1:{relay.ports[0]}",
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:01",
        ]
        responder_network = [
            "-netdev", f"socket,id=net0,connect=127.0.0.1:{relay.ports[1]}",
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:02",
        ]
        resolver = shell.launch(test_dir / "resolver.serial", test_dir / "resolver.qmp",
                                resolver_disk, resolver_image, resolver_network)
        nodes.append(resolver)
        responder = shell.launch(test_dir / "responder.serial", test_dir / "responder.qmp",
                                 responder_disk, responder_image, responder_network)
        nodes.append(responder)

        shell.qmp_call(responder[1], "cont")
        responder_cursor, responder_output = shell.wait_for(
            responder[0], responder[2], b"NORTHSTAR_CPL3_DNS_RESPONDER_READY port=53 kernel_udp=1", 0, 90,
        )
        contains(responder_output,
                 b"NORTHSTAR_ELF_LOAD_OK format=ELF64 type=ET_EXEC source=fat16_root",
                 "CPL3 DNS responder loaded from FAT16 INIT.ELF")

        shell.qmp_call(resolver[1], "cont")
        resolver_cursor, resolver_output = shell.wait_for(
            resolver[0], resolver[2], b"NORTHSTAR_CPL3_DNS_RESOLVER_START", 0, 90,
        )
        resolver_cursor, resolver_output = shell.wait_for(
            resolver[0], resolver[2], b"NORTHSTAR_CPL3_DNS_RESOLVER_SUCCESS", resolver_cursor, 150,
        )
        responder_cursor, responder_output = shell.wait_for(
            responder[0], responder[2], b"NORTHSTAR_CPL3_DNS_RESPONDER_SUCCESS",
            responder_cursor, 90,
        )
        resolver_cursor, resolver_output = shell.wait_for(
            resolver[0], resolver[2],
            b"NORTHSTAR_UDP_USER_API_KERNEL_OK root_exit=0 udp_slots_released=1 fault_contained=0",
            resolver_cursor, 60,
        )
        responder_cursor, responder_output = shell.wait_for(
            responder[0], responder[2],
            b"NORTHSTAR_UDP_USER_API_KERNEL_OK root_exit=0 udp_slots_released=1 fault_contained=0",
            responder_cursor, 60,
        )
        for marker, description in (
            (b"NORTHSTAR_CPL3_DNS_BOUNDARY_OK invalid_handle=1 nonroot_denied=1",
             "invalid handle rejected and child lost root-only UDP access"),
            (b"NORTHSTAR_CPL3_DNS_CASE_OK direct_A=10.55.0.42", "synthetic A record result"),
            (b"NORTHSTAR_CPL3_DNS_CASE_OK NXDOMAIN=error_-68", "NXDOMAIN error mapping"),
            (b"NORTHSTAR_CPL3_DNS_CASE_OK xid_mismatch=rejected", "transaction ID mismatch rejection"),
            (b"NORTHSTAR_CPL3_DNS_CASE_OK question_mismatch=rejected", "question mismatch rejection"),
            (b"NORTHSTAR_CPL3_DNS_CASE_OK malformed_compression=rejected", "out-of-bounds compression rejection"),
            (b"NORTHSTAR_CPL3_DNS_CASE_OK malformed_record=rejected", "invalid A record length rejection"),
            (b"NORTHSTAR_CPL3_DNS_CASE_OK timeout=finite", "bounded UDP timeout and socket closure"),
            (b"NORTHSTAR_CPL3_UDP_CHILD_DENIED open=1 bind=1 sendto=1 recvfrom=1 close=1 root_task_boundary=1",
             "real non-root task denied all five UDP syscalls"),
        ):
            contains(resolver_output, marker, description)
        contains(responder_output,
                 b"NORTHSTAR_CPL3_DNS_RESPONDER_SUCCESS cpl3=1 port=53 seven_queries=1 nxdomain=1 bad_xid=1 bad_question=1 bad_compression=1 bad_record=1 timeout_drop=1 kernel_udp_only=1",
                 "Northstar CPL3 responder handled seven queries")

        if not any(event[2] == 1 and event[7:] == ("192.0.2.1", "192.0.2.2")
                   for event in relay.arp_events):
            raise RuntimeError("L2 relay did not observe resolver-to-responder ARP")
        if not any(event[2] == 2 and event[7:] == ("192.0.2.2", "192.0.2.1")
                   for event in relay.arp_events):
            raise RuntimeError("L2 relay did not observe responder-to-resolver ARP")
        for guest_output in (resolver_output, responder_output):
            if b"NORTHSTAR_CPL3_DNS_RESOLVER_FAIL" in guest_output \
                    or b"NORTHSTAR_CPL3_DNS_RESPONDER_FAIL" in guest_output \
                    or b"NORTHSTAR_CPL3_UDP_NONROOT_FAIL" in guest_output \
                    or b"NORTHSTAR_KERNEL_FAIL" in guest_output:
                raise RuntimeError("a Northstar guest reported a user ELF or kernel invariant failure")
        print("PASS: two BIOS/FAT16 Northstar guests loaded separate CPL3 DNS ELF programs and exchanged DNS solely through kernel UDP API over an L2-only relay")
        print("PASS: A=10.55.0.42, NXDOMAIN, mismatched XID/question, malformed compression/A RDLENGTH and finite timeout all validated in userland")
        print("PASS: invalid handle, non-root denial across syscalls 38–42, task exit and socket-slot cleanup verified")
        print("NORTHSTAR_CPL3_USER_DNS_QEMU_OK two_northstar_guests=1 cpl3_resolver=1 cpl3_responder=1 kernel_udp_api=38-42 host_udp_endpoint=0 A=10.55.0.42 NXDOMAIN=1 xid=1 question=1 compression=1 record=1 timeout=1 cleanup=1 nonroot_denied=1")
    except Exception:
        for index, node in enumerate(nodes):
            output = shell.serial_bytes(node[2])
            print(f"GUEST_{index}_SERIAL_TAIL:\n{output[-7000:].decode(errors='replace')}")
        print("RELAY_ARP_TRACE:", relay.arp_events)
        raise
    finally:
        shell.stop(nodes)
        relay.close()


def main() -> None:
    resolver_elf = build_c_elf("resolver")
    responder_elf = build_c_elf("responder")
    resolver_image, resolver_disk, _ = build_guest("resolver", resolver_elf)
    responder_image, responder_disk, _ = build_guest("responder", responder_elf)
    print("PASS: host-compiled DNS query encoder and response parser tests are separate from the QEMU responder")
    run_pair(resolver_image, resolver_disk, responder_image, responder_disk)


if __name__ == "__main__":
    main()
