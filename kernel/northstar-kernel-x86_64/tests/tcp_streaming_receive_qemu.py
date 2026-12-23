#!/usr/bin/env python3
"""Verify CPL3 TCP streaming receive and a real zero-to-open ACK in two guests."""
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
    build_dir = DEFAULT_BUILD_DIR / f"tcp-streaming-{name}-build"
    build_dir.mkdir(parents=True, exist_ok=True)
    object_file = build_dir / f"{name}.o"
    user_elf = build_dir / f"{name}.elf"
    subprocess.run(
        ["as", "--64", str(KERNEL_DIR / "src" / source_name), "-o", str(object_file)],
        check=True,
    )
    subprocess.run(
        [
            "ld", "-m", "elf_x86_64", "-s", "-z", "max-page-size=0x200",
            "-T", str(KERNEL_DIR / "user_elf_compact.ld"), "--build-id=none",
            "-o", str(user_elf), str(object_file),
        ],
        check=True,
    )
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
        subprocess.run(
            ["sh", str(KERNEL_DIR / "build.sh")], env=env, cwd=KERNEL_DIR,
            stdout=output, stderr=subprocess.STDOUT, check=True,
        )
    log = build_log.read_bytes()
    match = re.search(rb"BIOS payload sectors: (\d+) \(kernel=(\d+), user_elf=(\d+)\)", log)
    if not match:
        raise RuntimeError(f"{name} custom guest build omitted BIOS sector report")
    payload_sectors, _, staged_user = map(int, match.groups())
    if not 1 <= payload_sectors <= 896 or staged_user != 0:
        raise RuntimeError(f"{name} custom guest exceeds the BIOS load window: {match.groups()!r}")
    if b"files=INIT    ELF,CHILD   ELF,README  TXT" not in log:
        raise RuntimeError(f"{name} FAT16 guest did not stage its custom INIT.ELF")
    return build_dir / "northstar-kernel.img", build_dir / "northstar-fat16-root.img", log


def assert_wire_window_reopen(relay, server_output: bytes) -> None:
    with relay.lock:
        events = list(relay.tcp_events)
    client_data = [
        (index, event)
        for index, event in enumerate(events)
        if event["source_side"] == 1
        and event["forwarded"]
        and not event["injected"]
        and event["source_ip"] == bytes((192, 0, 2, 1))
        and event["destination_ip"] == bytes((192, 0, 2, 2))
        and event["destination_port"] == 8088
        and event["payload"]
    ]
    if not client_data:
        raise RuntimeError("relay captured no client TCP payload for the streaming flow")
    client_port = client_data[0][1]["source_port"]
    flow_data = [
        (index, event)
        for index, event in client_data
        if event["source_port"] == client_port
    ]
    first_index, first_event = flow_data[0]
    initial_sequence = first_event["sequence"]

    initial_by_offset: dict[int, bytes] = {}
    for _, event in flow_data:
        offset = (event["sequence"] - initial_sequence) & 0xFFFFFFFF
        if offset < 8192 and offset + len(event["payload"]) <= 8192:
            previous = initial_by_offset.setdefault(offset, event["payload"])
            if previous != event["payload"]:
                raise RuntimeError(
                    f"retransmitted initial sequence offset {offset} changed payload bytes"
                )
    expected_offsets = list(range(0, 8192, 64))
    if sorted(initial_by_offset) != expected_offsets:
        raise RuntimeError(
            f"initial stream was not 128 contiguous MSS-sized frames: offsets={sorted(initial_by_offset)!r}"
        )
    if any(payload != bytes((0x5A,)) * 64 for payload in initial_by_offset.values()):
        raise RuntimeError("captured initial 8 KiB stream does not match the guest payload")

    expected_ack = (initial_sequence + 8192) & 0xFFFFFFFF
    server_acks = [
        (index, event)
        for index, event in enumerate(events)
        if event["source_side"] == 0
        and event["forwarded"]
        and not event["injected"]
        and event["source_ip"] == bytes((192, 0, 2, 2))
        and event["destination_ip"] == bytes((192, 0, 2, 1))
        and event["source_port"] == 8088
        and event["destination_port"] == client_port
        and event["flags"] == 0x10
        and not event["payload"]
        and event["ip_checksum_valid"]
        and event["tcp_checksum_valid"]
    ]
    zero = next(
        ((index, event) for index, event in server_acks
         if index > first_index and event["window"] == 0
         and event["acknowledgement"] == expected_ack),
        None,
    )
    if zero is None:
        raise RuntimeError(
            "relay did not capture a checksum-valid server ACK advertising a true zero window "
            f"at ACK={expected_ack}; server_acks={server_acks[-8:]!r}"
        )
    zero_index, zero_event = zero
    reopen = next(
        ((index, event) for index, event in server_acks
         if index > zero_index
         and event["window"] > 0
         and ((event["acknowledgement"] - expected_ack) & 0xFFFFFFFF) <= 64),
        None,
    )
    if reopen is None:
        raise RuntimeError(
            "relay did not capture a later checksum-valid ACK reopening the same receive window "
            f"after the zero-window ACK: {server_acks[-12:]!r}"
        )
    reopen_index, reopen_event = reopen

    extra_coverage: dict[int, int] = {}
    post_reopen_extra = []
    for index, event in flow_data:
        if index <= zero_index:
            continue
        offset = (event["sequence"] - expected_ack) & 0xFFFFFFFF
        if 0 <= offset < 64 and offset + len(event["payload"]) <= 64:
            for byte_index, value in enumerate(event["payload"]):
                old = extra_coverage.setdefault(offset + byte_index, value)
                if old != value:
                    raise RuntimeError("client sent conflicting bytes after the zero-window ACK")
            if index > reopen_index:
                post_reopen_extra.append(event)
    if sorted(extra_coverage) != list(range(64)) or any(value != 0x42 for value in extra_coverage.values()):
        raise RuntimeError(
            f"relay did not capture all 64 exact post-window client bytes: {extra_coverage!r}"
        )
    if not post_reopen_extra:
        raise RuntimeError("client sent no additional data after the real positive-window ACK")

    if not re.search(
        rb"NORTHSTAR_NET_TCP_USER_WINDOW_UPDATE consumed=512 advertised=[1-9][0-9]* ack=[0-9]+ fin=0",
        server_output,
    ):
        raise RuntimeError("server kernel log lacks a successful post-copy positive-window ACK")
    if not re.search(
        rb"NORTHSTAR_NET_TCP_USER_WINDOW_UPDATE consumed=64 advertised=[1-9][0-9]* ack=[0-9]+ fin=0",
        server_output,
    ):
        raise RuntimeError("ordinary recv did not commit the extra bytes before peer FIN")
    print(
        "PASS: real TCP ACK-only frames on the same flow advertised window 0 then a positive value "
        f"(zero_ack={zero_event['acknowledgement']} reopen_window={reopen_event['window']} "
        f"reopen_ack={reopen_event['acknowledgement']}); all 64 extra bytes followed reopening"
    )


def main() -> None:
    for path in (
        DEFAULT_BUILD_DIR / "northstar-kernel.img",
        DEFAULT_BUILD_DIR / "northstar-fat16-root.img",
    ):
        if not path.is_file():
            raise SystemExit(f"missing default Northstar guest artifact: {path}")
    server_image, server_disk, _ = build_guest("server", "user_task_tcp_stream_server.S")
    peer_image, peer_disk, _ = build_guest("peer", "user_task_tcp_stream_peer.S")

    test_dir = DEFAULT_BUILD_DIR / "tcp-streaming-receive-qemu"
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
        server = shell.launch(
            test_dir / "server.serial", test_dir / "server.qmp", server_disk,
            server_image, server_network,
        )
        nodes.append(server)
        peer = shell.launch(
            test_dir / "peer.serial", test_dir / "peer.qmp", peer_disk,
            peer_image, peer_network,
        )
        nodes.append(peer)

        shell.qmp_call(server[1], "cont")
        server_cursor, _ = shell.wait_for(
            server[0], server[2],
            b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=640", 0, 60,
        )
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_CPL3_TCP_STREAM_SERVER_START", server_cursor, 60,
        )
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_NET_TCP_USER_LISTEN", server_cursor, 60,
        )
        contains(server_output, b"backlog=1", "single-slot streaming receiver listener")

        shell.qmp_call(peer[1], "cont")
        peer_cursor, _ = shell.wait_for(
            peer[0], peer[2], b"NORTHSTAR_CPL3_TCP_STREAM_PEER_START", 0, 60,
        )
        peer_cursor, peer_output = shell.wait_for(
            peer[0], peer[2], b"NORTHSTAR_CPL3_TCP_STREAM_PEER_SUCCESS", peer_cursor, 300,
        )
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_CPL3_TCP_STREAM_SERVER_SUCCESS", server_cursor, 120,
        )
        contains(server_output, b"NORTHSTAR_CPL3_TCP_STREAM_SERVER_WAIT bytes=8192", "server waited for a full 8 KiB receive stream")
        contains(server_output, b"NORTHSTAR_CPL3_TCP_STREAM_SERVER_DRAINED bytes=8192 payload_verified=1", "server copied and verified the first 8 KiB before FIN")
        contains(server_output, b"NORTHSTAR_CPL3_TCP_STREAM_SERVER_EXTRA bytes=64 payload_verified=1", "server copied and verified subsequent stream bytes")
        contains(server_output, b"NORTHSTAR_CPL3_TCP_STREAM_SERVER_NORMAL_RECV bytes=64 before_peer_fin=1", "ordinary recv returned while the peer write side remained open")
        contains(server_output, b"NORTHSTAR_NET_TCP_USER_WINDOW_UPDATE", "kernel committed user receive and sent a window update")
        contains(peer_output, b"NORTHSTAR_CPL3_TCP_STREAM_PEER_INITIAL bytes=8192 acknowledged=all", "peer completed the initial 8 KiB send")
        contains(peer_output, b"NORTHSTAR_CPL3_TCP_STREAM_PEER_EXTRA bytes=64 acknowledged=all", "peer completed the post-window extra send")
        contains(peer_output, b"NORTHSTAR_CPL3_TCP_STREAM_PEER_REPLY bytes=1 before_write_fin=1", "peer received the server reply before half-closing its write side")
        contains(peer_output, b"NORTHSTAR_NET_TCP_USER_TX bytes=8192 segments=128 mss=64 acknowledged=all", "peer sent the full 8 KiB stream in 128 MSS64 segments")
        contains(peer_output, b"NORTHSTAR_NET_TCP_USER_TX bytes=64 segments=1 mss=64 acknowledged=all", "peer sent a second bounded chunk on the same socket")
        if b"NORTHSTAR_KERNEL_FAIL" in shell.serial_bytes(server[2]) + shell.serial_bytes(peer[2]):
            raise RuntimeError("streaming receive guest ended with a kernel invariant failure")
        assert_wire_window_reopen(relay, server_output)
        print("PASS: CPL3 app read and validated 8192 bytes before FIN, then ordinary recv committed 64 more bytes before peer write-half-close")
        print("NORTHSTAR_TCP_STREAMING_RECEIVE_QEMU_OK cpl3=1 full_8k=1 true_zero_window=1 real_window_update_ack=1 post_update_data=1 exact_payload=1 ordinary_recv_before_fin=1 two_northstar_guests=1")
    except Exception:
        for index, node in enumerate(nodes):
            output = shell.serial_bytes(node[2])
            print(f"GUEST_{index}_SERIAL_TAIL:\n{output[-6000:].decode(errors='replace')}")
        with relay.lock:
            print("RELAY_TCP_EVENTS:", relay.tcp_events[-40:])
        raise
    finally:
        shell.stop(nodes)
        relay.close()


if __name__ == "__main__":
    main()
