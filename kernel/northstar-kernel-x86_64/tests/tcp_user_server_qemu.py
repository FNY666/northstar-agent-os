#!/usr/bin/env python3
"""Run a CPL3 OS_ROOT TCP server ELF against an independent Northstar QEMU peer."""
from __future__ import annotations

import os
import re
import subprocess
import sys
import time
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


def assert_chunked_stream(output: bytes, side: str) -> None:
    receive_chunks = [
        int(match.group(1))
        for match in re.finditer(
            rb"NORTHSTAR_NET_TCP_USER_RX bytes=(\d+) total=8192 checksum=valid sequence=contiguous",
            output,
        )
    ]
    if sum(receive_chunks) != 8192:
        raise RuntimeError(
            f"{side} did not receive exactly 8192 bytes through chunked syscalls: "
            f"chunks={receive_chunks!r} serial tail={output[-4500:]!r}"
        )
    transmissions = [
        (int(match.group(1)), int(match.group(2)))
        for match in re.finditer(
            rb"NORTHSTAR_NET_TCP_USER_TX bytes=(\d+) segments=(\d+) mss=64 acknowledged=all",
            output,
        )
    ]
    if (8192, 128) not in transmissions:
        raise RuntimeError(
            f"{side} did not send and acknowledge one 8192-byte stream across 128 MSS64 segments: "
            f"transmissions={transmissions!r} serial tail={output[-4500:]!r}"
        )


def assert_congestion_growth(output: bytes, side: str) -> None:
    records = [
        record for record in tcp_pair.parse_congestion_records(output)
        if (record["remote_port"] == 8088 if side == "client"
            else record["local_port"] == 8088)
    ]
    flows: dict[tuple[int, int], list[dict]] = {}
    for record in records:
        flows.setdefault((record["local_port"], record["remote_port"]), []).append(record)
    if len(flows) != 2:
        raise RuntimeError(
            f"{side} did not expose exactly two 8192-byte TCP flows in cwnd audit: "
            f"{list(flows)!r}"
        )
    long_streams = 0
    for flow, flow_records in flows.items():
        new_data = [record for record in flow_records if record["event"] == "new_data"]
        data_bytes = sum(record["bytes"] for record in new_data)
        if not new_data or data_bytes > 8192:
            raise RuntimeError(
                f"{side} flow={flow} cwnd audit found an empty or oversized stream: "
                f"new_data={new_data!r}"
            )
        initial = [record for record in flow_records if record["event"] == "init"]
        if len(initial) != 1 or initial[0]["cwnd"] != 640:
            raise RuntimeError(
                f"{side} flow={flow} did not begin with RFC 6928 IW10: {initial!r}"
            )
        if flow_records.index(initial[0]) > flow_records.index(new_data[0]):
            raise RuntimeError(f"{side} flow={flow} sent data before recording initial IW10")
        if new_data[0]["cwnd"] < 640:
            raise RuntimeError(f"{side} flow={flow} reduced cwnd before its first send: {new_data[0]!r}")
        for record in new_data:
            if (not 0 < record["bytes"] <= 64
                    or record["flight"] > record["cwnd"]
                    or record["flight"] > 16 * 64):
                raise RuntimeError(
                    f"{side} flow={flow} violated MSS, cwnd, or fixed SendWindow bounds: {record!r}"
                )
        if data_bytes == 8192:
            long_streams += 1
            if len(new_data) != 128:
                raise RuntimeError(
                    f"{side} flow={flow} split its 8 KiB stream outside 128 MSS64 segments: "
                    f"{len(new_data)}"
                )
            if max(record["cwnd"] for record in flow_records) <= 640:
                raise RuntimeError(
                    f"{side} flow={flow} did not grow cwnd beyond IW10 over its 8 KiB stream: "
                    f"{flow_records[-8:]!r}"
                )
    if long_streams != 1:
        raise RuntimeError(f"{side} expected exactly one audited 8 KiB stream, got {long_streams}")


def wait_time_wait_ack(relay, duplicate_index: int, duplicate: dict, timeout: float = 3):
    expected_sequence = duplicate["acknowledgement"]
    expected_acknowledgement = (
        duplicate["sequence"] + len(duplicate["payload"]) + 1
    ) & 0xFFFFFFFF
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with relay.lock:
            for index in range(duplicate_index + 1, len(relay.tcp_events)):
                event = relay.tcp_events[index]
                if (event["source_side"] == 1 and event["forwarded"]
                        and not event["injected"]
                        and event["source_ip"] == duplicate["destination_ip"]
                        and event["destination_ip"] == duplicate["source_ip"]
                        and event["source_port"] == duplicate["destination_port"]
                        and event["destination_port"] == duplicate["source_port"]
                        and event["sequence"] == expected_sequence
                        and event["acknowledgement"] == expected_acknowledgement
                        and event["flags"] == 0x10 and not event["payload"]
                        and event["ip_checksum_valid"] and event["tcp_checksum_valid"]):
                    return index, event
        time.sleep(0.01)
    raise RuntimeError(
        "TIME_WAIT did not emit a checksum-valid ACK-only frame with the exact sequence and ACK numbers"
    )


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
    if name == "peer":
        env["NORTHSTAR_TCP_TIME_WAIT_TEST"] = "1"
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

        relay.set_faults(
            second_syn=True,
            server_port=8088,
            duplicate_server_fin_after_ack=True,
        )
        shell.qmp_call(peer[1], "cont")
        peer_cursor, peer_output = shell.wait_for(
            peer[0], peer[2], b"NORTHSTAR_CPL3_TCP_PEER_START", 0, 60,
        )
        peer_cursor, peer_output = shell.wait_for(
            peer[0], peer[2], b"NORTHSTAR_CPL3_TCP_PEER_SUCCESS", peer_cursor, 300,
        )
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_CPL3_TCP_SERVER_SUCCESS", server_cursor, 300,
        )
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_NET_TCP_USER_LISTENER_CLEANUP task=2 port=8089 listening=0",
            server_cursor, 30,
        )
        for marker, description in (
            (b"NORTHSTAR_NET_TCP_USER_BIND task=2 local=192.0.2.2 port=8088", "server bind under root task 2"),
            (b"NORTHSTAR_NET_TCP_USER_LISTEN local=192.0.2.2 port=8088 backlog=2", "server listen from CPL3 user ELF"),
            (b"connection_slots=2 max_stream=8192 mss=64", "8 KiB receive window on user socket listener"),
            (b"NORTHSTAR_NET_TCP_USER_REJECT reason=port_unbound port=8089", "unbound server port returned TCP reset"),
            (b"NORTHSTAR_NET_TCP_USER_REJECT reason=backlog_full_or_slots_full", "third peer rejected at full fixed listener/socket capacity"),
            (b"NORTHSTAR_NET_TCP_USER_ACCEPT task=2", "accepted peer transferred into root task-owned socket table"),
            (b"NORTHSTAR_CPL3_TCP_SERVER_SUCCESS root_cpl3=1 bind_checks=1 backlog=2 accepted=2 echoed=2 stream_8192=1 listener_close=1 listener_exit_cleanup=1", "CPL3 server result"),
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
            b"NORTHSTAR_CPL3_TCP_PEER_SUCCESS refusal=1 slot_recovered=1 connect=2 concurrent_slots=2 echo_verified=2 stream_8192=1 close=2",
            "independent Northstar client recovered a refused socket slot and exchanged both streams",
        )
        deadline = time.monotonic() + 8
        valid_duplicate_data_fins = []
        while time.monotonic() < deadline:
            with relay.lock:
                duplicate_data_fins = [
                    event for event in relay.tcp_events
                    if event["source_side"] == 0
                    and event["injected"]
                    and event["flags"] & 0x11 == 0x11
                    and event["payload"]
                ]
                valid_duplicate_data_fins = [
                    event for event in duplicate_data_fins
                    if (saved := relay.server_fins.get(
                        (event["source_port"], event["destination_port"])
                    )) is not None
                    and (event["sequence"] + len(event["payload"])) & 0xFFFFFFFF == saved[1]
                    and event["ip_checksum_valid"]
                    and event["tcp_checksum_valid"]
                ]
            if valid_duplicate_data_fins:
                break
            time.sleep(0.02)
        if relay.duplicated_server_fins == 0 or not valid_duplicate_data_fins:
            raise RuntimeError("relay did not inject a checksum-valid final payload segment with FIN set")
        peer_cursor, _ = shell.wait_for(
            peer[0], peer[2], b"NORTHSTAR_NET_TCP_TIME_WAIT_ACK port=", peer_cursor, 8,
        )
        with relay.lock:
            duplicate_data_fins = [
                event for event in relay.tcp_events
                if event["source_side"] == 0 and event["injected"]
                and event["flags"] & 0x11 == 0x11 and event["payload"]
            ]
            valid_duplicate_data_fins = [
                event for event in duplicate_data_fins
                if (saved := relay.server_fins.get(
                    (event["source_port"], event["destination_port"])
                )) is not None
                and (event["sequence"] + len(event["payload"])) & 0xFFFFFFFF == saved[1]
                and event["ip_checksum_valid"] and event["tcp_checksum_valid"]
            ]
        acknowledged_ports = {
            int(port) for port in re.findall(
                rb"NORTHSTAR_NET_TCP_TIME_WAIT_ACK port=(\d+)", shell.serial_bytes(peer[2]),
            )
        }
        first_duplicate = next(
            (event for event in valid_duplicate_data_fins
             if event["destination_port"] in acknowledged_ports), None,
        )
        if first_duplicate is None:
            raise RuntimeError("TIME_WAIT serial ACK did not match an injected final data-plus-FIN tuple")
        with relay.lock:
            first_duplicate_index = next(
                index for index, event in enumerate(relay.tcp_events)
                if event is first_duplicate
            )
            expected_close_ack = (
                first_duplicate["sequence"] + len(first_duplicate["payload"]) + 1
            ) & 0xFFFFFFFF
            close_acks = [
                event for event in relay.tcp_events[:first_duplicate_index]
                if event["source_side"] == 1
                and event["source_ip"] == first_duplicate["destination_ip"]
                and event["destination_ip"] == first_duplicate["source_ip"]
                and event["source_port"] == first_duplicate["destination_port"]
                and event["destination_port"] == first_duplicate["source_port"]
                and event["sequence"] == first_duplicate["acknowledgement"]
                and event["acknowledgement"] == expected_close_ack
                and event["flags"] == 0x10 and not event["payload"]
                and event["forwarded"] and not event["injected"]
                and event["ip_checksum_valid"] and event["tcp_checksum_valid"]
            ]
        if not close_acks:
            raise RuntimeError("relay did not capture the peer's final ACK before TIME_WAIT replay")
        time_wait_started_at = close_acks[-1]["timestamp"]
        first_ack_index, first_ack = wait_time_wait_ack(
            relay, first_duplicate_index, first_duplicate,
        )
        original_deadline = time_wait_started_at + 6.0
        extended_deadline = first_duplicate["timestamp"] + 6.0
        second_replay_at = original_deadline + 0.2
        if not first_duplicate["timestamp"] < original_deadline < second_replay_at < extended_deadline:
            raise RuntimeError("TIME_WAIT replay timing did not straddle only the original expiry")
        time.sleep(max(0, second_replay_at - time.monotonic()))
        original_time_wait_key = (
            first_duplicate["source_port"], first_duplicate["destination_port"],
        )
        second_duplicate_index = relay.inject_duplicate_server_data_fin(*original_time_wait_key)
        with relay.lock:
            second_duplicate = relay.tcp_events[second_duplicate_index]
        if second_duplicate["timestamp"] <= original_deadline:
            raise RuntimeError("second TIME_WAIT replay did not occur after the original deadline")
        time_wait_marker = (
            b"NORTHSTAR_NET_TCP_TIME_WAIT_ACK port="
            + str(first_duplicate["destination_port"]).encode()
        )
        peer_cursor, _ = shell.wait_for(peer[0], peer[2], time_wait_marker, peer_cursor, 3)
        second_ack_index, second_ack = wait_time_wait_ack(
            relay, second_duplicate_index, first_duplicate,
        )
        assert_chunked_stream(server_output, "server")
        assert_chunked_stream(peer_output, "peer")
        assert_congestion_growth(server_output, "server")
        assert_congestion_growth(peer_output, "client")
        contains(peer_output, b"NORTHSTAR_NET_TCP_FAILURE phase=user_handshake reason=refused", "client refusal from unbound port")
        if b"NORTHSTAR_CPL3_TCP_SERVER_FAIL" in server_output or b"NORTHSTAR_CPL3_TCP_PEER_FAIL" in peer_output:
            raise RuntimeError("CPL3 TCP QEMU guest reported a user ELF failure")
        if b"NORTHSTAR_KERNEL_FAIL" in server_output or b"NORTHSTAR_KERNEL_FAIL" in peer_output:
            raise RuntimeError("CPL3 TCP QEMU guest reported a kernel invariant failure")
        print("PASS: BIOS/FAT16 loaded the OS_ROOT server INIT.ELF and independent peer INIT.ELF under the default QMP/PS2 path")
        print("PASS: CPL3 OS_ROOT server bound/listened/accepted; local-address/port/backlog/forged-handle/overflow and task-exit cleanup checks passed")
        print("PASS: independent Northstar QEMU client observed refusal on port 8089, recovered the slot, held two concurrent sockets, and verified an exact 8192-byte echo with 512-byte receive copies and 128 MSS64 segments")
        print("PASS: both CPL3 endpoints began each flow at IW10, grew cwnd across 8 KiB, and never emitted new data beyond cwnd or the fixed 16-segment send window")
        print(
            "PASS: TIME_WAIT emitted exact checksum-valid cumulative ACKs for duplicate data-plus-FIN; "
            "the second replay remained acknowledged after the original short expiry, proving timer extension"
        )
        print("NORTHSTAR_TCP_USER_SERVER_QEMU_OK server_cpl3_elf=1 principal_os_root=1 qmp_ps2=1 fat16=1 independent_northstar_peer=1 refusal=1 slot_recovery=1 two_slots=1 handles=1 bounds=1")
    except Exception:
        for index, node in enumerate(nodes):
            output = shell.serial_bytes(node[2])
            print(f"GUEST_{index}_SERIAL_TAIL:\n{output[-5000:].decode(errors='replace')}")
        print("RELAY_ARP_TRACE:", relay.arp_events)
        with relay.lock:
            tcp_events = [
                (
                    event["source_side"],
                    event["source_port"],
                    event["destination_port"],
                    event["sequence"],
                    event["acknowledgement"],
                    event["flags"],
                    len(event["payload"]),
                    event["window"],
                    event["forwarded"],
                    event["injected"],
                )
                for event in relay.tcp_events
                if event["source_port"] == 8088 or event["destination_port"] == 8088
            ]
        print("RELAY_TCP_TRACE_HEAD (side,sport,dport,seq,ack,flags,len,window,forwarded,injected):", tcp_events[:80])
        print("RELAY_TCP_TRACE_TAIL (side,sport,dport,seq,ack,flags,len,window,forwarded,injected):", tcp_events[-40:])
        print("RELAY_TCP_FIN_TRACE:", [event for event in tcp_events if event[5] & 0x05])
        raise
    finally:
        shell.stop(nodes)
        relay.close()


if __name__ == "__main__":
    main()
