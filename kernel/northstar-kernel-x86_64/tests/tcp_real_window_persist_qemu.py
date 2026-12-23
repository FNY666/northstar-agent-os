#!/usr/bin/env python3
"""Verify persist probes against a real full 512-byte Northstar receive buffer."""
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
SERVER_PORT = 8088


def contains(output: bytes, marker: bytes, description: str) -> None:
    if marker not in output:
        raise RuntimeError(f"missing {description}: {marker!r}; serial tail={output[-4500:]!r}")


def build_persist_client() -> tuple[Path, Path, bytes]:
    build_dir = DEFAULT_BUILD_DIR / "tcp-real-window-persist-build"
    build_dir.mkdir(parents=True, exist_ok=True)
    object_file = build_dir / "tcp-real-window-persist.o"
    user_elf = build_dir / "tcp-real-window-persist.elf"
    subprocess.run([
        "as", "--64", str(KERNEL_DIR / "src/user_task_tcp_persist.S"),
        "-o", str(object_file),
    ], check=True)
    subprocess.run([
        "ld", "-m", "elf_x86_64", "-T", str(KERNEL_DIR / "user_elf.ld"),
        "--build-id=none", "-o", str(user_elf), str(object_file),
    ], check=True)
    env = os.environ.copy()
    for key in list(env):
        if key.startswith("NORTHSTAR_"):
            env.pop(key, None)
    env.update({
        "NORTHSTAR_KERNEL_BUILD_DIR": str(build_dir),
        "NORTHSTAR_TCP_USER_API_TEST": "1",
        "NORTHSTAR_SERIAL_SHELL": "1",
        "NORTHSTAR_USER_ELF": str(user_elf),
    })
    build_log = build_dir / "build.log"
    with build_log.open("wb") as output:
        subprocess.run(
            ["sh", str(KERNEL_DIR / "build.sh")], env=env, cwd=KERNEL_DIR,
            stdout=output, stderr=subprocess.STDOUT, check=True,
        )
    log = build_log.read_bytes()
    match = re.search(rb"BIOS payload sectors: (\d+) \(kernel=(\d+), user_elf=(\d+)\)", log)
    if not match:
        raise RuntimeError("real-window persist build omitted BIOS sector report")
    payload_sectors, _, staged_user = map(int, match.groups())
    if not 1 <= payload_sectors <= 896 or staged_user != 0:
        raise RuntimeError(f"real-window persist BIOS layout invalid: {match.groups()!r}")
    if b"files=INIT    ELF,CHILD   ELF,TCPCHILDELF,README  TXT" not in log:
        raise RuntimeError("real-window persist FAT16 disk did not stage the TCP child test ELF")
    return build_dir / "northstar-kernel.img", build_dir / "northstar-fat16-root.img", log


def assert_real_full_window_probe(relay: tcp_pair.EthernetRelay, client_output: bytes) -> None:
    with relay.lock:
        events = list(relay.tcp_events)
        probes = list(relay.persist_probe_observations)
        reset_injections = relay.persist_reset_injections

    if len(probes) != 3:
        raise RuntimeError(f"expected exactly three real-window probes, got {len(probes)}")
    if reset_injections != 1:
        raise RuntimeError(f"expected one test RST after probe three, got {reset_injections}")
    probe_sequence = probes[0]["sequence"]
    client_port = probes[0]["source_port"]
    if any(
        item["source_side"] != 1
        or item["destination_port"] != SERVER_PORT
        or item["source_port"] != client_port
        or item["sequence"] != probe_sequence
        or item["payload"] != b"\x00"
        or not item["ip_checksum_valid"]
        or not item["tcp_checksum_valid"]
        for item in probes
    ):
        raise RuntimeError(f"persist probes changed tuple, sequence, byte, or checksum: {probes!r}")

    client_data = [
        event for event in events
        if event["source_side"] == 1
        and event["destination_port"] == SERVER_PORT
        and event["payload"]
        and event["forwarded"]
        and not event["injected"]
    ]
    initial_data = {}
    for event in client_data:
        if event["sequence"] != probe_sequence:
            initial_data.setdefault(event["sequence"], event["payload"])
    base_sequence = (probe_sequence - 512) & 0xFFFFFFFF
    expected_sequences = {
        (base_sequence + offset) & 0xFFFFFFFF for offset in range(0, 512, 64)
    }
    if set(initial_data) != expected_sequences:
        raise RuntimeError(
            f"sender did not fill exactly the real 512-byte receive capacity: "
            f"sequences={sorted(initial_data)!r} expected={sorted(expected_sequences)!r}"
        )
    if any(len(payload) != 64 or payload != bytes(64) for payload in initial_data.values()):
        raise RuntimeError("pre-probe stream was not the exact 512-byte zero-filled test payload")

    zero_window_acks = [
        event for event in events
        if event["source_side"] == 0
        and event["source_port"] == SERVER_PORT
        and event["destination_port"] == client_port
        and event["flags"] == 0x10
        and not event["payload"]
        and event["acknowledgement"] == probe_sequence
        and event["window"] == 0
        and event["forwarded"]
        and event["ip_checksum_valid"]
        and event["tcp_checksum_valid"]
    ]
    if len(zero_window_acks) < 3:
        raise RuntimeError(
            f"receiver did not return a valid same-ACK zero-window response after buffer fill "
            f"and before the third-probe reset: {len(zero_window_acks)} ACKs"
        )
    if not any(event["timestamp"] < probes[0]["timestamp"] for event in zero_window_acks):
        raise RuntimeError("no real zero-window ACK followed the 512-byte fill before the first probe")

    reset_frames = [
        event for event in events
        if event["source_side"] == 0
        and event["source_port"] == SERVER_PORT
        and event["destination_port"] == client_port
        and event["injected"]
        and event["flags"] == 0x14
        and event["acknowledgement"] == probe_sequence
        and event["window"] == 0
        and not event["payload"]
        and event["ip_checksum_valid"]
        and event["tcp_checksum_valid"]
    ]
    if len(reset_frames) != 1:
        raise RuntimeError(f"expected one checksum-valid injected reset at the rejected byte, got {reset_frames!r}")

    intervals = re.findall(
        rb"NORTHSTAR_NET_TCP_PERSIST_PROBE side=client seq=(\d+) interval_polls=(\d+)",
        client_output,
    )
    if [int(item[1]) for item in intervals] != [10_000_000, 20_000_000, 40_000_000]:
        raise RuntimeError(f"client persist backoff log is incomplete or incorrect: {intervals!r}")
    if any(int(item[0]) != probe_sequence for item in intervals):
        raise RuntimeError(f"client advanced sequence while receiver window stayed closed: {intervals!r}")
    first = probes[1]["timestamp"] - probes[0]["timestamp"]
    second = probes[2]["timestamp"] - probes[1]["timestamp"]
    if first <= 0 or not 1.5 <= second / first <= 3.0:
        raise RuntimeError(f"actual-buffer persist intervals did not exponentially back off: {first:.6f}s, {second:.6f}s")


def main() -> None:
    server_image = DEFAULT_BUILD_DIR / "northstar-kernel.img"
    server_disk = DEFAULT_BUILD_DIR / "northstar-fat16-root.img"
    for path in (server_image, server_disk):
        if not path.is_file():
            raise SystemExit(f"missing default Northstar guest artifact: {path}")
    client_image, client_disk, _ = build_persist_client()

    test_dir = DEFAULT_BUILD_DIR / "tcp-real-window-persist-qemu"
    test_dir.mkdir(parents=True, exist_ok=True)
    relay = tcp_pair.EthernetRelay()
    relay.set_faults(
        server_port=SERVER_PORT,
        persist_probe_side=1,
        persist_reset_after_probes=3,
    )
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
        server = shell.launch(
            test_dir / "server.serial", test_dir / "server.qmp",
            server_disk, server_image, server_network,
        )
        nodes.append(server)
        client = shell.launch(
            test_dir / "client.serial", test_dir / "client.qmp",
            client_disk, client_image, client_network,
        )
        nodes.append(client)

        shell.qmp_call(server[1], "cont")
        server_cursor = shell.wait_shell(server[0], server[2])
        shell.type_text(server[1], f"tcp-serve {SERVER_PORT} 1\n")
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_NET_TCP_LISTEN", server_cursor, 20,
        )
        contains(server_output, b"max_stream=512", "real 512-byte server receive capacity")

        shell.qmp_call(client[1], "cont")
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_CPL3_TCP_PERSIST_START", 0, 60,
        )
        client_cursor, client_output = shell.wait_for(
            client[0], client[2],
            b"NORTHSTAR_CPL3_TCP_PERSIST_RESET_OK send_513=1 receiver_capacity=512 reset_errno=104",
            client_cursor, 120,
        )
        contains(
            client_output,
            b"NORTHSTAR_CPL3_TCP_PERSIST_RESET_OK send_513=1 receiver_capacity=512 reset_errno=104",
            "user client observed reset only after the persist probe sequence",
        )
        assert_real_full_window_probe(relay, client_output)
        if b"NORTHSTAR_KERNEL_FAIL" in shell.serial_bytes(client[2]):
            raise RuntimeError("real-window persist client guest finished with a kernel invariant failure")

        print("PASS: two Northstar QEMU guests filled the server's actual 512-byte receive buffer, observed zero-window ACKs, and sent three same-sequence persist probes")
        print("PASS: probe intervals were 10M/20M/40M polls; the relay injected one checksum-valid RST only after confirming the real receiver rejected the byte")
        print("NORTHSTAR_TCP_REAL_WINDOW_PERSIST_QEMU_OK two_guests=1 actual_receive_capacity=512 probe_rejected=1 same_sequence=1 exponential_backoff=1")
    except Exception:
        for index, node in enumerate(nodes):
            output = shell.serial_bytes(node[2])
            print(f"GUEST_{index}_SERIAL_TAIL:\n{output[-4500:].decode(errors='replace')}")
        with relay.lock:
            print("RELAY_PERSIST_PROBES:", relay.persist_probe_observations)
            print("RELAY_EVENTS:", [
                (event["source_side"], event["source_port"], event["destination_port"],
                 hex(event["flags"]), event["sequence"], event["acknowledgement"],
                 event["window"], len(event["payload"]), event["forwarded"], event["injected"])
                for event in relay.tcp_events
            ])
        raise
    finally:
        shell.stop(nodes)
        relay.close()


if __name__ == "__main__":
    main()
