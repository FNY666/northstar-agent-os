#!/usr/bin/env python3
"""Exercise the default OS_ROOT shell network path with real QMP PS/2 input."""
from __future__ import annotations
import json
import shutil
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from dhcp_qemu_support import (
    BROADCAST_IP, BROADCAST_MAC, CLIENT_IP, SERVER_IP, SERVER_MAC,
    DhcpSocketPeer, checksum,
)

QEMU, BUILD_DIR_S = sys.argv[1:]
BUILD_DIR = Path(BUILD_DIR_S)
IMAGE = BUILD_DIR / "northstar-kernel.img"
DISK = BUILD_DIR / "northstar-fat16-root.img"
RUNS = BUILD_DIR / "network-shell-qemu"
RUNS.mkdir(parents=True, exist_ok=True)
TIMEOUT = 55


def qmp_connect(proc: subprocess.Popen, path: Path, timeout: float = 30.0):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            error = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
            raise RuntimeError(f"QEMU exited before QMP became ready: {proc.returncode}; stderr={error}")
        try:
            connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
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
            try:
                connection.close()
            except UnboundLocalError:
                pass
            time.sleep(0.05)
    raise TimeoutError(f"QMP did not become ready: {last_error}")


def qmp_call(client, execute: str, arguments: dict | None = None):
    connection, stream, request_id = client
    request_id += 1
    client[2] = request_id
    request = {"execute": execute, "id": request_id}
    if arguments is not None:
        request["arguments"] = arguments
    stream.write((json.dumps(request) + "\r\n").encode())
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
        elif char == ".":
            send_key(client, "dot")
        elif char == "-":
            send_key(client, "minus")
        elif char == " ":
            send_key(client, "spc")
        else:
            send_key(client, char)


def qemu_args(serial: Path, qmp: Path, disk: Path, image: Path, network: list[str] | None = None):
    args = [
        QEMU, "-machine", "pc", "-accel", "tcg,thread=multi", "-cpu", "max", "-m", "64M",
        "-drive", f"file={image},format=raw,if=floppy",
        "-drive", f"file={disk},format=raw,if=ide,index=0",
        "-boot", "order=a", "-serial", f"file:{serial}",
        "-qmp", f"unix:{qmp},server=on,wait=off", "-monitor", "none",
        "-display", "none", "-no-reboot", "-no-shutdown", "-S",
    ]
    if network:
        args += network
    else:
        args += ["-nic", "none"]
    return args


def launch(serial: Path, qmp: Path, disk: Path, image: Path, network: list[str] | None = None):
    proc = subprocess.Popen(qemu_args(serial, qmp, disk, image, network), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    client = qmp_connect(proc, qmp)
    return proc, client, serial


def serial_bytes(serial: Path) -> bytes:
    try:
        return serial.read_bytes() if serial.exists() else b""
    except OSError:
        return b""


def wait_for(proc: subprocess.Popen, serial: Path, marker: bytes, start: int = 0, seconds: float = TIMEOUT):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        output = serial_bytes(serial)
        found = output.find(marker, start)
        if found >= 0:
            return found + len(marker), output
        if proc.poll() is not None:
            raise RuntimeError(f"QEMU exited with {proc.returncode}; serial tail={output[-2500:]!r}")
        time.sleep(0.03)
    raise TimeoutError(f"timed out waiting for {marker!r}; serial tail={serial_bytes(serial)[-3500:]!r}")


def wait_shell(proc: subprocess.Popen, serial: Path, cursor: int = 0):
    cursor, _ = wait_for(proc, serial, b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=640", cursor, 45)
    cursor, _ = wait_for(proc, serial, b"northstar# ", cursor, 45)
    return cursor


def send_command(client, proc, serial, cursor: int, command: str, marker: bytes):
    type_text(client, command + "\n")
    cursor, output = wait_for(proc, serial, marker, cursor)
    cursor, output = wait_for(proc, serial, b"northstar# ", cursor)
    return cursor, output


def choose_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def internet_checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    total = sum((data[index] << 8) | data[index + 1] for index in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def raw_udp_frame(payload: bytes, destination_port: int, *, corrupt_checksum: bool = False,
                  declared_udp_length: int | None = None) -> bytes:
    source_ip = bytes((192, 0, 2, 2))
    destination_ip = bytes((192, 0, 2, 1))
    source_mac = bytes.fromhex("525400123402")
    destination_mac = bytes.fromhex("525400123401")
    udp_length = 8 + len(payload)
    udp = bytearray(struct.pack("!HHHH", 13000, destination_port, udp_length, 0) + payload)
    pseudo = source_ip + destination_ip + struct.pack("!BBH", 0, 17, udp_length)
    checksum = internet_checksum(pseudo + udp)
    struct.pack_into("!H", udp, 6, checksum if checksum else 0xffff)
    if corrupt_checksum:
        udp[6] ^= 0x80
    if declared_udp_length is not None:
        struct.pack_into("!H", udp, 4, declared_udp_length)
    total_length = 20 + len(udp)
    ip = bytearray(20)
    ip[0] = 0x45
    struct.pack_into("!H", ip, 2, total_length)
    struct.pack_into("!H", ip, 4, 7)
    struct.pack_into("!H", ip, 6, 0x4000)
    ip[8] = 64
    ip[9] = 17
    ip[12:16] = source_ip
    ip[16:20] = destination_ip
    struct.pack_into("!H", ip, 10, internet_checksum(ip))
    frame = destination_mac + source_mac + struct.pack("!H", 0x0800) + ip + udp
    return frame + bytes(max(0, 60 - len(frame)))


def send_socket_frame(connection: socket.socket, frame: bytes):
    connection.sendall(struct.pack("!I", len(frame)) + frame)


def stop(items):
    for item in items:
        if not item:
            continue
        proc, client, _ = item
        try:
            client[1].close()
            client[0].close()
        except (OSError, IndexError, TypeError):
            pass
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def assert_contains(output: bytes, marker: bytes, description: str):
    if marker not in output:
        raise RuntimeError(f"missing {description}: {marker!r}; serial tail={output[-2500:]!r}")


def assert_protocol_unreachable(frame: bytes, original_frame: bytes, client_mac: bytes):
    if len(frame) < 14 + 20 + 8:
        raise RuntimeError(f"ICMP error frame is too short: {frame.hex()}")
    if frame[:6] != SERVER_MAC or frame[6:12] != client_mac or frame[12:14] != b"\x08\x00":
        raise RuntimeError(f"ICMP error Ethernet addresses/type are wrong: {frame[:14].hex()}")
    ip = frame[14:]
    ihl = (ip[0] & 0x0f) * 4
    total_length = int.from_bytes(ip[2:4], "big")
    if ip[0] >> 4 != 4 or ihl < 20 or total_length < ihl + 8 or len(ip) < total_length:
        raise RuntimeError(f"invalid outer IPv4 lengths in ICMP error: {ip[:20].hex()}")
    if checksum(ip[:ihl]) != 0:
        raise RuntimeError("ICMP error IPv4 header checksum is invalid")
    if ip[9] != 1 or ip[12:16] != CLIENT_IP or ip[16:20] != SERVER_IP:
        raise RuntimeError(f"ICMP error outer IPv4 tuple is wrong: {ip[9]}, {ip[12:20].hex()}")
    icmp = ip[ihl:total_length]
    if len(icmp) < 8 or icmp[:2] != b"\x03\x02" or icmp[4:8] != bytes(4):
        raise RuntimeError(f"ICMP error type/code/unused field is wrong: {icmp[:8].hex()}")
    if checksum(icmp) != 0:
        raise RuntimeError("ICMP error checksum is invalid")
    original_ip = original_frame[14:]
    original_ihl = (original_ip[0] & 0x0f) * 4
    expected_quote = original_ip[:original_ihl + 8]
    if icmp[8:] != expected_quote:
        raise RuntimeError(
            f"ICMP quote differs from original IPv4 header + 8 bytes: "
            f"got={icmp[8:].hex()} expected={expected_quote.hex()}"
        )


def run_pair():
    cases = RUNS / "pair"
    cases.mkdir(exist_ok=True)
    port = choose_port()
    nodes = []
    disk_a = cases / "node-a-fat16.img"
    disk_b = cases / "node-b-fat16.img"
    image_a = cases / "node-a-boot.img"
    image_b = cases / "node-b-boot.img"
    shutil.copyfile(DISK, disk_a)
    shutil.copyfile(DISK, disk_b)
    shutil.copyfile(IMAGE, image_a)
    shutil.copyfile(IMAGE, image_b)
    try:
        nodes.append(launch(
            cases / "node-a.serial", cases / "node-a.qmp", disk_a, image_a,
            ["-netdev", f"socket,id=net0,listen=127.0.0.1:{port}",
             "-device", "e1000,netdev=net0,mac=52:54:00:12:34:01",
             "-object", f"filter-dump,id=dump0,netdev=net0,file={cases / 'node-a.pcap'}"],
        ))
        nodes.append(launch(
            cases / "node-b.serial", cases / "node-b.qmp", disk_b, image_b,
            ["-netdev", f"socket,id=net0,connect=127.0.0.1:{port}",
             "-device", "e1000,netdev=net0,mac=52:54:00:12:34:02",
             "-object", f"filter-dump,id=dump0,netdev=net0,file={cases / 'node-b.pcap'}"],
        ))
        for proc, client, _ in nodes:
            qmp_call(client, "cont")
        cursors = [wait_shell(node[0], node[2]) for node in nodes]

        cursors[0], out_a = send_command(
            nodes[0][1], nodes[0][0], nodes[0][2], cursors[0],
            "ping 192.0.2.2", b"reply from 192.0.2.2: ICMP echo reply received",
        )
        out_b = serial_bytes(nodes[1][2])
        assert_contains(out_a, b"NORTHSTAR_NET_PING_START src=192.0.2.1 dst=192.0.2.2", "node A outbound ping evidence")
        assert_contains(out_a, b"NORTHSTAR_NET_PING_REPLY from=192.0.2.2", "node A validated reply evidence")
        assert_contains(out_b, b"NORTHSTAR_NET_ECHO_SERVED", "idle node B automatic echo responder evidence")
        print("PASS: PS/2/QMP ping A(192.0.2.1) -> B(192.0.2.2); B replied while its shell was idle")

        cursors[1], out_b = send_command(
            nodes[1][1], nodes[1][0], nodes[1][2], cursors[1],
            "ping 192.0.2.1", b"reply from 192.0.2.1: ICMP echo reply received",
        )
        out_a = serial_bytes(nodes[0][2])
        assert_contains(out_b, b"NORTHSTAR_NET_PING_START src=192.0.2.2 dst=192.0.2.1", "node B outbound ping evidence")
        assert_contains(out_b, b"NORTHSTAR_NET_PING_REPLY from=192.0.2.1", "node B validated reply evidence")
        assert_contains(out_a, b"NORTHSTAR_NET_ECHO_SERVED", "idle node A automatic echo responder evidence")
        print("PASS: PS/2/QMP ping B(192.0.2.2) -> A(192.0.2.1); A replied while its shell was idle")

        cursors[0], out_a = send_command(
            nodes[0][1], nodes[0][0], nodes[0][2], cursors[0],
            "ping 192.0.2.254", b"request timed out from 192.0.2.254",
        )
        assert_contains(out_a, b"NORTHSTAR_NET_PING_TIMEOUT dst=192.0.2.254 next_hop=192.0.2.254 arp_requests=4", "bounded unresolved-peer timeout")
        print("PASS: unresolved same-link peer timed out after the bounded ARP retries")

        type_text(nodes[1][1], "udp-recv 9000\n")
        cursors[1], _ = wait_for(nodes[1][0], nodes[1][2], b"NORTHSTAR_NET_UDP_RECV_START port=9000", cursors[1])
        cursors[0], out_a = send_command(
            nodes[0][1], nodes[0][0], nodes[0][2], cursors[0],
            "udp-send 192.0.2.2 12000 9000 hello-from-a",
            b"UDP datagram sent (no delivery acknowledgement)",
        )
        cursors[1], out_b = wait_for(nodes[1][0], nodes[1][2], b"UDP datagram received: hello-from-a", cursors[1])
        cursors[1], out_b = wait_for(nodes[1][0], nodes[1][2], b"northstar# ", cursors[1])
        assert_contains(out_a, b"NORTHSTAR_NET_UDP_SENT bytes=12 checksum=valid", "node A UDP send and checksum")
        assert_contains(out_b, b"NORTHSTAR_NET_UDP_RX src=192.0.2.1 src_port=12000 dst_port=9000 bytes=12 checksum=valid", "node B validated UDP ingress")
        print("PASS: Northstar OS_ROOT shell sent and received UDP payload A(192.0.2.1) -> B(192.0.2.2)")

        type_text(nodes[0][1], "udp-recv 9001\n")
        cursors[0], _ = wait_for(nodes[0][0], nodes[0][2], b"NORTHSTAR_NET_UDP_RECV_START port=9001", cursors[0])
        cursors[1], out_b = send_command(
            nodes[1][1], nodes[1][0], nodes[1][2], cursors[1],
            "udp-send 192.0.2.1 13000 9001 reply-from-b",
            b"UDP datagram sent (no delivery acknowledgement)",
        )
        cursors[0], out_a = wait_for(nodes[0][0], nodes[0][2], b"UDP datagram received: reply-from-b", cursors[0])
        cursors[0], out_a = wait_for(nodes[0][0], nodes[0][2], b"northstar# ", cursors[0])
        assert_contains(out_b, b"NORTHSTAR_NET_UDP_SENT bytes=12 checksum=valid", "node B UDP send and checksum")
        assert_contains(out_a, b"NORTHSTAR_NET_UDP_RX src=192.0.2.2 src_port=13000 dst_port=9001 bytes=12 checksum=valid", "node A validated UDP ingress")
        print("PASS: Northstar OS_ROOT shell sent and received UDP payload B(192.0.2.2) -> A(192.0.2.1)")

        cursors[0], out_a = send_command(
            nodes[0][1], nodes[0][0], nodes[0][2], cursors[0],
            "udp-send 192.0.2.254 14000 9002 no-peer",
            b"error: UDP peer or receive timed out",
        )
        assert_contains(out_a, b"NORTHSTAR_NET_UDP_SEND_TIMEOUT dst=192.0.2.254 next_hop=192.0.2.254 arp_requests=4", "UDP unresolved peer timeout")
        cursors[1], out_b = send_command(
            nodes[1][1], nodes[1][0], nodes[1][2], cursors[1],
            "udp-recv 9400",
            b"error: UDP peer or receive timed out",
        )
        assert_contains(out_b, b"NORTHSTAR_NET_UDP_RECV_TIMEOUT port=9400 polls=2000000", "bounded UDP receive timeout")
        print("PASS: unresolved UDP peer and empty UDP receive both time out after finite polling")
        for index, node in enumerate(nodes):
            print(f"NODE_{index}_SERIAL_TAIL:\n{serial_bytes(node[2])[-1800:].decode(errors='replace')}")
    finally:
        stop(nodes)


def run_no_device():
    cases = RUNS / "no-device"
    cases.mkdir(exist_ok=True)
    disk = cases / "no-device-fat16.img"
    image = cases / "no-device-boot.img"
    shutil.copyfile(DISK, disk)
    shutil.copyfile(IMAGE, image)
    node = None
    try:
        node = launch(cases / "no-device.serial", cases / "no-device.qmp", disk, image)
        qmp_call(node[1], "cont")
        cursor = wait_shell(node[0], node[2])
        cursor, output = send_command(
            node[1], node[0], node[2], cursor,
            "ping 192.0.2.2", b"error: no network device is available",
        )
        assert_contains(output, b"NORTHSTAR_NET_OS_UNAVAILABLE reason=no_device", "boot-time no-device report")
        assert_contains(output, b"NORTHSTAR_NET_PING_NO_DEVICE", "no-device syscall report")
        cursor, output = send_command(
            node[1], node[0], node[2], cursor,
            "udp-send 192.0.2.2 10000 9000 no-nic",
            b"error: no network device is available",
        )
        cursor, output = send_command(
            node[1], node[0], node[2], cursor,
            "udp-recv 9000",
            b"error: no network device is available",
        )
        assert_contains(output, b"NORTHSTAR_NET_UDP_RECV_NO_DEVICE", "UDP no-device syscall report")
        cursor, output = send_command(
            node[1], node[0], node[2], cursor,
            "dhcp",
            b"error: no network device is available",
        )
        assert_contains(output, b"NORTHSTAR_NET_DHCP_NO_DEVICE", "DHCP no-device syscall report")
        cursor, output = send_command(
            node[1], node[0], node[2], cursor,
            "route", b"IPv4 network unavailable (no device)",
        )
        assert_contains(output, b"NORTHSTAR_NET_ROUTE_STATUS unavailable=no_device", "route no-device syscall report")
        print("PASS: default shell reports no network device when QEMU has no NIC")
        print(f"NO_DEVICE_SERIAL_TAIL:\n{serial_bytes(node[2])[-1600:].decode(errors='replace')}")
    finally:
        stop([node])


def run_udp_malformed_and_truncation():
    cases = RUNS / "udp-malformed"
    cases.mkdir(exist_ok=True)
    port = choose_port()
    disk = cases / "node-fat16.img"
    image = cases / "node-boot.img"
    shutil.copyfile(DISK, disk)
    shutil.copyfile(IMAGE, image)
    node = None
    peer = None
    try:
        node = launch(
            cases / "node.serial", cases / "node.qmp", disk, image,
            ["-netdev", f"socket,id=net0,listen=127.0.0.1:{port}",
             "-device", "e1000,netdev=net0,mac=52:54:00:12:34:01"],
        )
        qmp_call(node[1], "cont")
        cursor = wait_shell(node[0], node[2])
        peer = socket.create_connection(("127.0.0.1", port), timeout=10)
        peer.settimeout(5)
        send_socket_frame(peer, raw_udp_frame(b"bad-checksum", 9002, corrupt_checksum=True))
        cursor, output = wait_for(node[0], node[2], b"NORTHSTAR_NET_OS_DROP reason=malformed_or_unsupported_frame", cursor)
        send_socket_frame(peer, raw_udp_frame(b"bad-length", 9002, declared_udp_length=7))
        cursor, output = wait_for(node[0], node[2], b"NORTHSTAR_NET_OS_DROP reason=malformed_or_unsupported_frame", cursor)
        send_socket_frame(peer, raw_udp_frame(b"X" * 600, 9002))
        type_text(node[1], "udp-recv 9002\n")
        cursor, output = wait_for(node[0], node[2], b"error: received UDP datagram exceeds the shell buffer", cursor)
        cursor, output = wait_for(node[0], node[2], b"northstar# ", cursor)
        assert_contains(output, b"NORTHSTAR_NET_UDP_RECV_TRUNCATED port=9002 bytes=600 capacity=512", "oversize UDP datagram rejection")
        assert_contains(output, b"NORTHSTAR_NET_OS_DROP reason=malformed_or_unsupported_frame", "malformed UDP packets dropped before delivery")
        print("PASS: real QEMU NIC dropped malformed UDP checksum/length packets and reported a 600-byte datagram above the 512-byte shell buffer")
        print(f"UDP_MALFORMED_SERIAL_TAIL:\n{serial_bytes(node[2])[-1800:].decode(errors='replace')}")
    finally:
        if peer:
            peer.close()
        stop([node])


def launch_dhcp_case(cases: Path, label: str, mode: str, *, dns_mode: str = "normal",
                     include_dns: bool = True):
    disk = cases / f"{label}-fat16.img"
    image = cases / f"{label}-boot.img"
    shutil.copyfile(DISK, disk)
    shutil.copyfile(IMAGE, image)
    port = choose_port()
    node = launch(
        cases / f"{label}.serial", cases / f"{label}.qmp", disk, image,
        ["-netdev", f"socket,id=net0,listen=127.0.0.1:{port}",
         "-device", "e1000,netdev=net0,mac=52:54:00:12:34:01"],
    )
    connection = socket.create_connection(("127.0.0.1", port), timeout=10)
    peer = DhcpSocketPeer(connection, mode, dns_mode, include_dns)
    qmp_call(node[1], "cont")
    cursor = wait_shell(node[0], node[2])
    assert_contains(serial_bytes(node[2]), b"NORTHSTAR_NET_OS_READY device=e1000", "DHCP test e1000 initialization")
    return node, peer, cursor


def run_dhcp_protocol():
    cases = RUNS / "dhcp-protocol"
    cases.mkdir(exist_ok=True)
    node = None
    peer = None
    try:
        node, peer, cursor = launch_dhcp_case(cases, "leased", "normal")
        cursor, output = send_command(
            node[1], node[0], node[2], cursor, "dns northstar.test",
            b"error: no DNS server is configured; run dhcp first",
        )
        assert_contains(output, b"NORTHSTAR_NET_DNS_NO_SERVER reason=no_dhcp_dns_option", "DNS before DHCP lease")
        cursor, output = send_command(
            node[1], node[0], node[2], cursor, "dhcp", b"DHCP lease installed",
        )
        assert_contains(output, b"NORTHSTAR_NET_DHCP_ACK address=10.55.0.100", "installed DHCP address")
        assert_contains(output, b"netmask=255.255.255.0 broadcast=10.55.0.255 gateway=10.55.0.1 dns=10.55.0.1 lease_seconds=3600 routing=default_via_gateway", "lease mask, broadcast, gateway, DNS server and duration")
        assert_contains(output, b"NORTHSTAR_NET_DHCP_IGNORE reason=transaction_mismatch", "wrong transaction ID rejection")
        assert_contains(output, b"NORTHSTAR_NET_DHCP_IGNORE reason=invalid_option_length", "malformed option rejection")
        assert_contains(output, b"NORTHSTAR_NET_DHCP_IGNORE reason=offer_server_identity_mismatch", "server identifier/source mismatch rejection")
        assert_contains(output, b"DHCP lease acquired: address 10.55.0.100 mask 255.255.255.0 broadcast 10.55.0.255 gateway 10.55.0.1 DNS 10.55.0.1 lease 3600s (default route installed)", "shell lease display")
        if peer.discover_count < 2 or peer.request_count < 1:
            raise RuntimeError(f"DHCP retries/request were not exercised: discovers={peer.discover_count} requests={peer.request_count}")
        print("PASS: real OS_ROOT shell DHCP completed after a dropped Discover and rejected wrong-XID, malformed-option and mismatched-server replies")

        cursor, output = send_command(
            node[1], node[0], node[2], cursor, "dns northstar.test",
            b"DNS A record for northstar.test: 10.55.0.42",
        )
        assert_contains(output, b"NORTHSTAR_NET_DNS_START name=northstar.test server=10.55.0.1", "DNS query used DHCP-provided server")
        assert_contains(output, b"NORTHSTAR_NET_DNS_SUCCESS name=northstar.test address=10.55.0.42", "DNS A record resolution")
        if b"northstar.test" not in peer.dns_queries:
            raise RuntimeError(f"peer did not receive DNS query for northstar.test: {peer.dns_queries!r}")
        peer.dns_mode = "cname"
        cursor, output = send_command(
            node[1], node[0], node[2], cursor, "dns alias.northstar.test",
            b"DNS A record for alias.northstar.test: 10.55.0.42",
        )
        assert_contains(
            output,
            b"NORTHSTAR_NET_DNS_SUCCESS name=alias.northstar.test address=10.55.0.42",
            "compressed same-Answer CNAME chain resolution",
        )
        peer.dns_mode = "cname-loop"
        cursor, output = send_command(
            node[1], node[0], node[2], cursor, "dns loop.northstar.test",
            b"error: DNS response was malformed or used an unsupported response code",
        )
        assert_contains(output, b"NORTHSTAR_NET_DNS_MALFORMED reason=cname_loop", "CNAME self-loop rejection")
        peer.dns_mode = "cname-overlong"
        cursor, output = send_command(
            node[1], node[0], node[2], cursor, "dns deep.northstar.test",
            b"error: DNS response was malformed or used an unsupported response code",
        )
        assert_contains(
            output,
            b"NORTHSTAR_NET_DNS_MALFORMED reason=cname_chain_too_long",
            "CNAME hop limit rejection",
        )
        peer.dns_mode = "cname-malformed"
        cursor, output = send_command(
            node[1], node[0], node[2], cursor, "dns broken.northstar.test",
            b"error: DNS response was malformed or used an unsupported response code",
        )
        assert_contains(
            output,
            b"NORTHSTAR_NET_DNS_MALFORMED reason=invalid_cname_record",
            "CNAME RDLENGTH rejection",
        )
        peer.dns_mode = "normal"
        cursor, output = send_command(
            node[1], node[0], node[2], cursor, "dns after-cname.northstar.test",
            b"DNS A record for after-cname.northstar.test: 10.55.0.42",
        )
        assert_contains(
            output,
            b"NORTHSTAR_NET_DNS_SUCCESS name=after-cname.northstar.test address=10.55.0.42",
            "DNS query recovery after CNAME parser errors",
        )
        cursor, output = send_command(
            node[1], node[0], node[2], cursor, "dns missing.northstar.test",
            b"error: DNS name does not exist (NXDOMAIN)",
        )
        assert_contains(output, b"NORTHSTAR_NET_DNS_NOT_FOUND name=missing.northstar.test", "NXDOMAIN handling")
        print("PASS: OS_ROOT shell resolved direct A and compressed CNAME records, rejected CNAME loop/limit/RDLENGTH errors, recovered for a later query, and reported NXDOMAIN distinctly")

        cursor, output = send_command(
            node[1], node[0], node[2], cursor,
            "ping 10.55.0.1", b"reply from 10.55.0.1: ICMP echo reply received",
        )
        assert_contains(output, b"NORTHSTAR_NET_PING_START src=10.55.0.100 dst=10.55.0.1", "leased-address outbound ICMP")
        peer.send_echo_request()
        peer.wait_event("icmp_echo_reply")
        print("PASS: leased address performed outbound ICMP and answered an inbound ICMP echo request")

        type_text(node[1], "udp-recv 9001\n")
        cursor, _ = wait_for(node[0], node[2], b"NORTHSTAR_NET_UDP_RECV_START port=9001", cursor)
        peer.send_udp(CLIENT_IP, 9001, b"peer-to-lease")
        cursor, output = wait_for(node[0], node[2], b"UDP datagram received: peer-to-lease", cursor)
        cursor, output = wait_for(node[0], node[2], b"northstar# ", cursor)
        assert_contains(output, b"NORTHSTAR_NET_UDP_RX src=10.55.0.1 src_port=9000 dst_port=9001", "inbound UDP to leased address")
        cursor, output = send_command(
            node[1], node[0], node[2], cursor,
            "udp-send 10.55.0.1 13000 9000 lease-to-peer",
            b"UDP datagram sent (no delivery acknowledgement)",
        )
        peer.wait_event("udp_9000")
        if not any(item[3] == b"lease-to-peer" for item in peer.received_udp):
            raise RuntimeError(f"peer did not receive leased-address UDP payload: {peer.received_udp!r}")
        print("PASS: UDP was received by the leased OS_ROOT shell and sent back to its peer")

        type_text(node[1], "udp-recv 9002\n")
        cursor, _ = wait_for(node[0], node[2], b"NORTHSTAR_NET_UDP_RECV_START port=9002", cursor)
        peer.send_udp(BROADCAST_IP, 9002, b"broadcast-to-lease")
        cursor, output = wait_for(node[0], node[2], b"UDP datagram received: broadcast-to-lease", cursor)
        cursor, _ = wait_for(node[0], node[2], b"northstar# ", cursor)
        assert_contains(output, b"NORTHSTAR_NET_UDP_RX src=10.55.0.1", "broadcast UDP ingress")
        cursor, _ = send_command(
            node[1], node[0], node[2], cursor,
            "udp-send 255.255.255.255 13001 9003 broadcast-from-lease",
            b"UDP datagram sent (no delivery acknowledgement)",
        )
        peer.wait_event("udp_9003")
        if not any(item[0] == bytes((255, 255, 255, 255)) and item[3] == b"broadcast-from-lease" for item in peer.received_udp):
            raise RuntimeError(f"peer did not receive limited-broadcast UDP: {peer.received_udp!r}")
        print("PASS: UDP broadcast worked in both directions on the dynamically configured subnet")

        original = peer.send_unsupported_ipv4(CLIENT_IP, 99, b"unsupported-protocol-payload")
        cursor, output = wait_for(
            node[0], node[2], b"NORTHSTAR_NET_ICMP_UNREACHABLE_TX type=3 code=2", cursor,
        )
        assert_contains(output, b"NORTHSTAR_NET_OS_RX kind=unsupported_ipv4_protocol", "unknown IPv4 protocol classification")
        peer.wait_event("icmp_protocol_unreachable")
        if len(peer.received_icmp_errors) != 1:
            raise RuntimeError(f"expected exactly one protocol-unreachable reply, got {len(peer.received_icmp_errors)}")
        assert_protocol_unreachable(peer.received_icmp_errors[0], original, peer.client_mac)

        peer.send_unsupported_ipv4(
            CLIENT_IP, 99, b"link-broadcast-suppression", destination_mac=BROADCAST_MAC,
        )
        suppression_start = cursor
        cursor, output = wait_for(
            node[0], node[2], b"NORTHSTAR_NET_OS_RX kind=unsupported_ipv4_protocol", cursor,
        )
        if b"NORTHSTAR_NET_ICMP_UNREACHABLE_TX" in output[suppression_start:]:
            raise RuntimeError("link-layer broadcast elicited an ICMP error")
        peer.send_unsupported_ipv4(CLIENT_IP, 99, b"invalid-source-suppression", source_ip=bytes(4))
        suppression_start = cursor
        cursor, output = wait_for(
            node[0], node[2], b"NORTHSTAR_NET_OS_RX kind=unsupported_ipv4_protocol", cursor,
        )
        if b"NORTHSTAR_NET_ICMP_UNREACHABLE_TX" in output[suppression_start:]:
            raise RuntimeError("invalid source address elicited an ICMP error")
        peer.send_unsupported_ipv4(BROADCAST_IP, 99, b"ip-broadcast-suppression")
        time.sleep(0.25)
        if b"NORTHSTAR_NET_ICMP_UNREACHABLE_TX" in serial_bytes(node[2])[cursor:]:
            raise RuntimeError("IP broadcast elicited an ICMP error")
        if len(peer.received_icmp_errors) != 1:
            raise RuntimeError(
                f"suppressed input produced an extra ICMP error: {len(peer.received_icmp_errors)}"
            )
        print("PASS: unsupported IPv4 protocol generated one valid Type 3 Code 2 reply; link/IP broadcast and invalid-source errors were suppressed")
        print(f"DHCP_SERIAL_TAIL:\n{serial_bytes(node[2])[-2200:].decode(errors='replace')}")
    finally:
        if peer:
            peer.close()
        stop([node])


def run_dhcp_bounded_failures():
    cases = RUNS / "dhcp-failures"
    cases.mkdir(exist_ok=True)
    for label, mode in (
        ("no-server", "silent"),
        ("wrong-transaction", "mismatch"),
        ("server-nak", "nak"),
    ):
        node = None
        peer = None
        try:
            node, peer, cursor = launch_dhcp_case(cases, label, mode)
            if mode == "nak":
                cursor, output = send_command(
                    node[1], node[0], node[2], cursor, "dhcp",
                    b"error: DHCP server rejected the requested lease",
                )
                assert_contains(output, b"NORTHSTAR_NET_DHCP_NAK server=10.55.0.1", "server NAK handling")
                if peer.request_count != 1:
                    raise RuntimeError(f"DHCP NAK case did not send exactly one Request: {peer.request_count}")
                print("PASS: DHCP server NAK was reported distinctly after a valid Offer/Request exchange")
                continue
            cursor, output = send_command(
                node[1], node[0], node[2], cursor, "dhcp",
                b"error: DHCP server did not complete a lease within bounded retries",
            )
            assert_contains(output, b"NORTHSTAR_NET_DHCP_TIMEOUT phase=offer retries=3", f"bounded {label} timeout")
            if output.count(b"NORTHSTAR_NET_DHCP_DISCOVER attempt=") != 3:
                raise RuntimeError(f"DHCP did not stop after three Discover attempts for {label}")
            if mode == "mismatch":
                assert_contains(output, b"NORTHSTAR_NET_DHCP_IGNORE reason=transaction_mismatch", "wrong transaction IDs ignored")
            print(f"PASS: {label} DHCP path returned after exactly three bounded attempts")
        finally:
            if peer:
                peer.close()
            stop([node])


def run_dns_missing_server():
    cases = RUNS / "dns-no-server"
    cases.mkdir(exist_ok=True)
    node = None
    peer = None
    try:
        node, peer, cursor = launch_dhcp_case(cases, "no-dns-option", "normal", include_dns=False)
        cursor, output = send_command(
            node[1], node[0], node[2], cursor, "dhcp", b"DHCP lease installed",
        )
        assert_contains(output, b"NORTHSTAR_NET_DHCP_ACK address=10.55.0.100", "lease without DNS option")
        assert_contains(output, b"dns=0.0.0.0", "missing DHCP DNS option represented as absent")
        cursor, output = send_command(
            node[1], node[0], node[2], cursor, "dns northstar.test",
            b"error: no DNS server is configured; run dhcp first",
        )
        assert_contains(output, b"NORTHSTAR_NET_DNS_NO_SERVER reason=no_dhcp_dns_option", "missing DHCP DNS server")
        if peer.dns_queries:
            raise RuntimeError(f"DNS query sent without DHCP option 6: {peer.dns_queries!r}")
        print("PASS: DHCP lease without option 6 did not trigger a DNS packet and returned the no-server error")
    finally:
        if peer:
            peer.close()
        stop([node])


def run_dns_bounded_failures():
    cases = RUNS / "dns-failures"
    cases.mkdir(exist_ok=True)
    node = None
    peer = None
    try:
        node, peer, cursor = launch_dhcp_case(cases, "dns-errors", "normal")
        cursor, output = send_command(
            node[1], node[0], node[2], cursor, "dhcp", b"DHCP lease installed",
        )
        assert_contains(output, b"dns=10.55.0.1", "DNS failure test lease server")

        for mode, hostname, screen_text, serial_text in (
            ("malformed", "loop.northstar.test", b"error: DNS response was malformed or used an unsupported response code", b"NORTHSTAR_NET_DNS_MALFORMED"),
            ("too-large", "large.northstar.test", b"error: DNS response exceeds the 512-byte limit", b"NORTHSTAR_NET_DNS_TOO_LARGE limit=512"),
            ("unsupported-rcode", "rcode.northstar.test", b"error: DNS response was malformed or used an unsupported response code", b"NORTHSTAR_NET_DNS_IGNORE reason=unsupported_response_code"),
            ("server-failure", "servfail.northstar.test", b"error: DNS response was malformed or used an unsupported response code", b"NORTHSTAR_NET_DNS_IGNORE reason=unsupported_response_code"),
        ):
            peer.dns_mode = mode
            cursor, output = send_command(
                node[1], node[0], node[2], cursor, f"dns {hostname}", screen_text,
            )
            assert_contains(output, serial_text, f"DNS {mode} response rejection")

        peer.dns_mode = "wrong-xid"
        cursor, output = send_command(
            node[1], node[0], node[2], cursor, "dns stale.northstar.test",
            b"error: DNS query timed out after bounded retries",
        )
        assert_contains(output, b"NORTHSTAR_NET_DNS_IGNORE reason=identity_or_question_mismatch", "wrong DNS transaction ID ignored")
        assert_contains(output, b"NORTHSTAR_NET_DNS_TIMEOUT name=stale.northstar.test retries=2", "wrong-XID bounded timeout")

        peer.dns_mode = "wrong-question"
        cursor, output = send_command(
            node[1], node[0], node[2], cursor, "dns wrong-question.northstar.test",
            b"error: DNS query timed out after bounded retries",
        )
        assert_contains(output, b"NORTHSTAR_NET_DNS_IGNORE reason=identity_or_question_mismatch", "wrong DNS question ignored")
        assert_contains(output, b"NORTHSTAR_NET_DNS_TIMEOUT name=wrong-question.northstar.test retries=2", "wrong-question bounded timeout")

        peer.dns_mode = "silent"
        cursor, output = send_command(
            node[1], node[0], node[2], cursor, "dns silent.northstar.test",
            b"error: DNS query timed out after bounded retries",
        )
        assert_contains(output, b"NORTHSTAR_NET_DNS_TIMEOUT name=silent.northstar.test retries=2", "silent DNS bounded timeout")
        if any(peer.dns_queries.count(name) != 2 for name in (
            b"stale.northstar.test", b"wrong-question.northstar.test", b"silent.northstar.test",
        )):
            raise RuntimeError(f"DNS timeout cases did not perform two query attempts: {peer.dns_queries!r}")
        print("PASS: real shell rejected malformed, oversized, unsupported-RCODE, wrong-XID and wrong-question DNS replies, then bounded invalid-response and silent-server timeouts")
        print(f"DNS_FAILURE_SERIAL_TAIL:\n{serial_bytes(node[2])[-2400:].decode(errors='replace')}")
    finally:
        if peer:
            peer.close()
        stop([node])


def main():
    for required in (IMAGE, DISK):
        if not required.is_file():
            raise SystemExit(f"missing default-build artifact: {required}")
    run_pair()
    run_udp_malformed_and_truncation()
    run_dhcp_protocol()
    run_dhcp_bounded_failures()
    run_dns_missing_server()
    run_dns_bounded_failures()
    run_no_device()
    print("NORTHSTAR_ROOT_SHELL_NETWORK_QEMU_OK interactive_ps2=1 bidirectional_ping=1 bidirectional_udp=1 idle_echo=1 arp_timeout=1 udp_timeout=1 malformed_udp=1 truncation=1 dhcp_lease=1 dynamic_icmp=1 dynamic_udp=1 broadcast_udp=1 dhcp_no_server_timeout=1 dhcp_mismatch_timeout=1 dhcp_nak=1 dns_lease=1 dns_success=1 dns_cname=1 dns_cname_loop=1 dns_cname_limit=1 dns_cname_rdlength=1 dns_cname_recovery=1 dns_nxdomain=1 dns_no_server=1 dns_malformed=1 dns_oversize=1 dns_unsupported_rcode=1 dns_wrong_xid=1 dns_wrong_question=1 dns_timeout=1 no_device=1")


if __name__ == "__main__":
    main()
