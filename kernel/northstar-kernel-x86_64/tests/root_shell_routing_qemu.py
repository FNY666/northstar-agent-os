#!/usr/bin/env python3
"""Exercise Northstar IPv4 routing through a controlled two-link QEMU peer."""
from __future__ import annotations

import shutil
import socket
import struct
import sys
import threading
from pathlib import Path

# Reuse the project's QMP, shell-input, wait, and cleanup helpers.
import root_shell_network_qemu as shell
from dhcp_qemu_support import CLIENT_IP, MASK, ethernet_ipv4, udp_frame

GW_IP = bytes((10, 55, 0, 1))
ALIAS_IP = bytes((10, 55, 0, 2))
REMOTE_IP = bytes((192, 0, 2, 2))
DNS_IP = GW_IP
CLIENT_MAC = bytes.fromhex("525400123404")
GW_MAC = bytes.fromhex("525400123401")
ALIAS_MAC = bytes.fromhex("525400123402")
REMOTE_MAC = bytes.fromhex("525400123402")
ROUTER_B_MAC = bytes.fromhex("525400123403")
BROADCAST_MAC = b"\xff" * 6
COOKIE = bytes((99, 130, 83, 99))
CASES = shell.BUILD_DIR / "ipv4-routing-qemu"
CASES.mkdir(parents=True, exist_ok=True)


def internet_checksum(data: bytes | bytearray) -> int:
    if len(data) & 1:
        data = bytes(data) + b"\x00"
    total = sum((data[index] << 8) | data[index + 1] for index in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def udp_checksum(source: bytes, destination: bytes, segment: bytes) -> int:
    pseudo = source + destination + struct.pack("!BBH", 0, 17, len(segment))
    return internet_checksum(pseudo + segment)


def send_frame(connection: socket.socket, frame: bytes):
    connection.sendall(struct.pack("!I", len(frame)) + frame)


def arp_reply(source_mac: bytes, source_ip: bytes, destination_mac: bytes, destination_ip: bytes) -> bytes:
    frame = bytearray(60)
    frame[:6] = destination_mac
    frame[6:12] = source_mac
    frame[12:14] = b"\x08\x06"
    arp = memoryview(frame)[14:42]
    arp[0:2] = b"\x00\x01"
    arp[2:4] = b"\x08\x00"
    arp[4:6] = b"\x06\x04"
    arp[6:8] = b"\x00\x02"
    arp[8:14] = source_mac
    arp[14:18] = source_ip
    arp[18:24] = destination_mac
    arp[24:28] = destination_ip
    return bytes(frame)


def dhcp_packet(request: bytes, message_type: int, *, mask: bytes = MASK,
                router: bytes | None = GW_IP, dns: bytes | None = DNS_IP) -> bytes:
    packet = bytearray(300)
    packet[0:3] = bytes((2, 1, 6))
    packet[4:8] = request[4:8]
    packet[10:12] = request[10:12]
    packet[16:20] = CLIENT_IP if message_type != 6 else bytes(4)
    packet[20:24] = GW_IP
    packet[28:34] = request[28:34]
    packet[236:240] = COOKIE
    options = bytearray()

    def option(code: int, value: bytes):
        options.extend((code, len(value)))
        options.extend(value)

    option(53, bytes((message_type,)))
    option(54, GW_IP)
    if message_type != 6:
        option(1, mask)
        if router is not None:
            option(3, router)
        if dns is not None:
            option(6, dns)
        option(51, (3600).to_bytes(4, "big"))
    options.append(255)
    packet[240:240 + len(options)] = options
    return bytes(packet)


class FrameEndpoint:
    def __init__(self, connection: socket.socket, handler, label: str):
        self.connection = connection
        self.handler = handler
        self.label = label
        self.stop_event = threading.Event()
        self.send_lock = threading.Lock()
        self.error: Exception | None = None
        self.thread = threading.Thread(target=self._run, name=f"routing-{label}", daemon=True)
        self.connection.settimeout(0.2)

    def start(self):
        self.thread.start()

    def send(self, frame: bytes):
        with self.send_lock:
            send_frame(self.connection, frame)

    def _read_exact(self, size: int) -> bytes | None:
        result = bytearray()
        while len(result) < size and not self.stop_event.is_set():
            try:
                part = self.connection.recv(size - len(result))
            except socket.timeout:
                continue
            if not part:
                return None
            result.extend(part)
        return bytes(result) if len(result) == size else None

    def _run(self):
        try:
            while not self.stop_event.is_set():
                header = self._read_exact(4)
                if header is None:
                    return
                size = struct.unpack("!I", header)[0]
                if not 14 <= size <= 1514:
                    raise ValueError(f"{self.label}: invalid Ethernet frame size {size}")
                frame = self._read_exact(size)
                if frame is None:
                    return
                self.handler(frame)
        except Exception as exc:
            if not self.stop_event.is_set():
                self.error = exc

    def close(self):
        self.stop_event.set()
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.connection.close()
        except OSError:
            pass
        self.thread.join(timeout=2)


class RoutedPeer:
    """Test-only software router/DHCP/DNS peer joining client and remote QEMU links."""
    def __init__(self, client_connection: socket.socket, remote_connection: socket.socket | None,
                 *, include_router: bool = True, answer_gateway: bool = True,
                 inject_invalid_offers: bool = False):
        self.include_router = include_router
        self.answer_gateway = answer_gateway
        self.inject_invalid_offers = inject_invalid_offers
        self.client_mac: bytes | None = None
        self.gateway_arp_requests = 0
        self.alias_arp_requests = 0
        self.discover_count = 0
        self.request_count = 0
        self.forwarded: list[dict] = []
        self.returned: list[dict] = []
        self._events: dict[str, threading.Event] = {}
        self._event_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self.client = FrameEndpoint(client_connection, self._from_client, "client")
        self.remote = (FrameEndpoint(remote_connection, self._from_remote, "remote")
                       if remote_connection is not None else None)
        self.client.start()
        if self.remote:
            self.remote.start()

    def _event(self, name: str):
        with self._event_lock:
            return self._events.setdefault(name, threading.Event())

    def wait_event(self, name: str, timeout: float = 10.0):
        if not self._event(name).wait(timeout):
            raise TimeoutError(f"router peer did not observe {name}; forwards={self.forwarded!r}; "
                               f"client_error={self.client.error!r}; "
                               f"remote_error={self.remote.error if self.remote else None!r}")

    def _from_client(self, frame: bytes):
        if len(frame) < 14:
            return
        self.client_mac = frame[6:12]
        ethertype = int.from_bytes(frame[12:14], "big")
        if ethertype == 0x0806:
            self._handle_arp(frame)
        elif ethertype == 0x0800:
            self._handle_ipv4_from_client(frame)

    def _handle_arp(self, frame: bytes):
        if len(frame) < 42:
            return
        arp = frame[14:42]
        if arp[6:8] != b"\x00\x01":
            return
        source_mac, source_ip = arp[8:14], arp[14:18]
        target_ip = arp[24:28]
        self.client_mac = source_mac
        if target_ip == GW_IP:
            with self._state_lock:
                self.gateway_arp_requests += 1
            if self.answer_gateway:
                self.client.send(arp_reply(GW_MAC, GW_IP, source_mac, source_ip))
                self._event("gateway_arp_resolved").set()
        elif target_ip == ALIAS_IP:
            with self._state_lock:
                self.alias_arp_requests += 1
            self.client.send(arp_reply(ALIAS_MAC, ALIAS_IP, source_mac, source_ip))
            self._event("alias_arp_resolved").set()

    def _parse_ipv4(self, frame: bytes):
        if len(frame) < 34:
            return None
        ip = frame[14:]
        ihl = (ip[0] & 0x0f) * 4
        total = int.from_bytes(ip[2:4], "big")
        if ip[0] >> 4 != 4 or ihl < 20 or total < ihl or 14 + total > len(frame):
            return None
        if internet_checksum(ip[:ihl]) != 0:
            raise ValueError("invalid IPv4 header checksum received by router peer")
        return ip, ihl, total

    def _check_transport(self, source: bytes, destination: bytes, protocol: int, payload: bytes):
        if protocol == 1:
            if len(payload) < 8 or internet_checksum(payload) != 0:
                raise ValueError("invalid ICMP checksum received by router peer")
        elif protocol == 17:
            if len(payload) < 8:
                raise ValueError("truncated UDP packet received by router peer")
            udp_length = int.from_bytes(payload[4:6], "big")
            if udp_length < 8 or udp_length > len(payload):
                raise ValueError("invalid UDP length received by router peer")
            if int.from_bytes(payload[6:8], "big") and udp_checksum(source, destination, payload[:udp_length]) != 0:
                raise ValueError("invalid UDP checksum received by router peer")

    def _handle_ipv4_from_client(self, frame: bytes):
        parsed = self._parse_ipv4(frame)
        if parsed is None:
            return
        ip, ihl, total = parsed
        source_ip, destination_ip = ip[12:16], ip[16:20]
        protocol = ip[9]
        payload = ip[ihl:total]
        self._check_transport(source_ip, destination_ip, protocol, payload)
        if protocol == 17 and len(payload) >= 8:
            source_port, destination_port, udp_length = struct.unpack_from("!HHH", payload)
            if udp_length < 8 or udp_length > len(payload):
                return
            udp_payload = payload[8:udp_length]
            if source_port == 68 and destination_port == 67:
                self._handle_dhcp(udp_payload)
                return
            if source_port == 53000 and destination_port == 53 and destination_ip == GW_IP:
                self._handle_dns(udp_payload, source_ip)
                return
        if destination_ip == ALIAS_IP and protocol == 1 and payload[0] == 8:
            if frame[:6] != ALIAS_MAC:
                raise ValueError("on-link ICMP request did not use the destination host MAC")
            self._event("onlink_icmp_egress").set()
            reply = bytearray(payload)
            reply[0] = 0
            reply[2:4] = b"\x00\x00"
            reply[2:4] = internet_checksum(reply).to_bytes(2, "big")
            assert self.client_mac is not None
            self.client.send(ethernet_ipv4(ALIAS_MAC, self.client_mac, ALIAS_IP, source_ip, 1, reply))
            self._event("onlink_icmp_reply").set()
            return
        if destination_ip == REMOTE_IP:
            if self.remote is None:
                return
            if frame[:6] != GW_MAC:
                raise ValueError(f"off-subnet egress used MAC {frame[:6].hex()}, expected gateway {GW_MAC.hex()}")
            if ip[8] <= 1:
                raise ValueError("IPv4 TTL exhausted at test router")
            with self._state_lock:
                self.forwarded.append({
                    "source": source_ip, "destination": destination_ip, "destination_mac": frame[:6],
                    "protocol": protocol, "ttl_before": ip[8], "l3_checksum_before": internet_checksum(ip[:ihl]),
                    "transport_checksum": internet_checksum(payload) if protocol == 1 else
                        udp_checksum(source_ip, destination_ip, payload[:int.from_bytes(payload[4:6], 'big')]),
                })
            routed = bytearray(frame[:14 + total])
            routed[0:6] = REMOTE_MAC
            routed[6:12] = ROUTER_B_MAC
            routed_ip = memoryview(routed)[14:]
            routed_ip[8] -= 1
            routed_ip[10:12] = b"\x00\x00"
            routed_ip[10:12] = internet_checksum(routed_ip[:ihl]).to_bytes(2, "big")
            if internet_checksum(routed_ip[:ihl]) != 0:
                raise ValueError("router failed to recompute IPv4 checksum")
            self._check_transport(source_ip, destination_ip, protocol, bytes(routed_ip[ihl:total]))
            self.remote.send(bytes(routed) + bytes(max(0, 60 - len(routed))))
            if protocol == 1:
                self._event("remote_icmp_forwarded").set()
            elif protocol == 17:
                self._event("remote_udp_forwarded").set()

    def _handle_dhcp(self, request: bytes):
        if len(request) < 240:
            return
        options = {}
        cursor = 240
        while cursor < len(request):
            code = request[cursor]
            cursor += 1
            if code == 0:
                continue
            if code == 255:
                break
            if cursor >= len(request):
                return
            length = request[cursor]
            cursor += 1
            if cursor + length > len(request):
                return
            options[code] = request[cursor:cursor + length]
            cursor += length
        kind = options.get(53, b"\x00")
        if kind == b"\x01":
            self.discover_count += 1
            if self.inject_invalid_offers and self.discover_count == 1:
                replies = [
                    dhcp_packet(request, 2, mask=bytes((255, 0, 255, 0))),
                    dhcp_packet(request, 2, router=bytes((10, 55, 1, 1))),
                    dhcp_packet(request, 2, router=GW_IP if self.include_router else None),
                ]
            else:
                replies = [dhcp_packet(request, 2, router=GW_IP if self.include_router else None)]
            for reply in replies:
                self._send_dhcp(reply)
        elif kind == b"\x03":
            self.request_count += 1
            self._send_dhcp(dhcp_packet(request, 5, router=GW_IP if self.include_router else None))
            self._event("dhcp_ack_sent").set()

    def _send_dhcp(self, packet: bytes):
        assert self.client_mac is not None
        frame = udp_frame(GW_MAC, BROADCAST_MAC, GW_IP, bytes((255, 255, 255, 255)), 67, 68, packet)
        self.client.send(frame)

    def _handle_dns(self, query: bytes, source_ip: bytes):
        if len(query) < 17:
            return
        cursor = 12
        while cursor < len(query) and query[cursor] != 0:
            label = query[cursor]
            if label & 0xC0 or cursor + 1 + label > len(query):
                return
            cursor += 1 + label
        if cursor + 5 > len(query):
            return
        question_end = cursor + 5
        response = bytearray(query[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + query[12:question_end])
        response.extend(b"\xc0\x0c")
        response.extend(struct.pack("!HHIH", 1, 1, 60, 4))
        response.extend(bytes((10, 55, 0, 42)))
        assert self.client_mac is not None
        self.client.send(udp_frame(GW_MAC, self.client_mac, GW_IP, source_ip, 53, 53000, bytes(response)))
        self._event("dns_answered").set()

    def _from_remote(self, frame: bytes):
        if len(frame) < 14 or int.from_bytes(frame[12:14], "big") != 0x0800:
            return
        parsed = self._parse_ipv4(frame)
        if parsed is None:
            return
        ip, ihl, total = parsed
        source_ip, destination_ip = ip[12:16], ip[16:20]
        protocol = ip[9]
        payload = ip[ihl:total]
        self._check_transport(source_ip, destination_ip, protocol, payload)
        if destination_ip != CLIENT_IP:
            return
        if self.client_mac is None:
            raise ValueError("remote reply arrived before DHCP/ARP learned the client MAC")
        if ip[8] <= 1:
            raise ValueError("IPv4 return TTL exhausted at test router")
        returned = bytearray(frame[:14 + total])
        returned[:6] = self.client_mac
        returned[6:12] = GW_MAC
        returned_ip = memoryview(returned)[14:]
        returned_ip[8] -= 1
        returned_ip[10:12] = b"\x00\x00"
        returned_ip[10:12] = internet_checksum(returned_ip[:ihl]).to_bytes(2, "big")
        if internet_checksum(returned_ip[:ihl]) != 0:
            raise ValueError("router failed to recompute return IPv4 checksum")
        self._check_transport(source_ip, destination_ip, protocol, bytes(returned_ip[ihl:total]))
        with self._state_lock:
            self.returned.append({"source": source_ip, "destination": destination_ip,
                                  "source_mac": GW_MAC, "destination_mac": self.client_mac,
                                  "protocol": protocol, "ttl_after": returned_ip[8]})
        self.client.send(bytes(returned) + bytes(max(0, 60 - len(returned))))
        if protocol == 1:
            self._event("remote_icmp_returned").set()

    def close(self):
        self.client.close()
        if self.remote:
            self.remote.close()


def launch_guest(cases: Path, name: str, mac: str, port: int):
    disk = cases / f"{name}-fat16.img"
    image = cases / f"{name}-boot.img"
    shutil.copyfile(shell.DISK, disk)
    shutil.copyfile(shell.IMAGE, image)
    node = shell.launch(
        cases / f"{name}.serial", cases / f"{name}.qmp", disk, image,
        ["-netdev", f"socket,id=net0,listen=127.0.0.1:{port}",
         "-device", f"e1000,netdev=net0,mac={mac}",
         "-object", f"filter-dump,id=dump0,netdev=net0,file={cases / (name + '.pcap')}"],
    )
    try:
        connection = socket.create_connection(("127.0.0.1", port), timeout=10)
    except Exception:
        shell.stop([node])
        raise
    return node, connection


def choose_two_ports() -> tuple[int, int]:
    while True:
        first, second = shell.choose_port(), shell.choose_port()
        if first != second:
            return first, second


def start_guest(cases: Path, name: str, mac: str, *, include_router: bool,
                answer_gateway: bool, inject_invalid_offers: bool):
    node = None
    peer = None
    port = shell.choose_port()
    try:
        node, connection = launch_guest(cases, name, mac, port)
        peer = RoutedPeer(connection, None, include_router=include_router,
                          answer_gateway=answer_gateway,
                          inject_invalid_offers=inject_invalid_offers)
        shell.qmp_call(node[1], "cont")
        cursor = shell.wait_shell(node[0], node[2])
        return node, peer, cursor
    except Exception:
        if peer:
            peer.close()
        shell.stop([node])
        raise


def run_routed_topology():
    cases = CASES / "forwarded-two-subnets"
    cases.mkdir(exist_ok=True)
    nodes = []
    peer = None
    cursor_a = cursor_b = 0
    try:
        port_a, port_b = choose_two_ports()
        node_a, client_connection = launch_guest(cases, "client-a", "52:54:00:12:34:04", port_a)
        nodes.append(node_a)
        node_b, remote_connection = launch_guest(cases, "remote-b", "52:54:00:12:34:02", port_b)
        nodes.append(node_b)
        peer = RoutedPeer(client_connection, remote_connection, inject_invalid_offers=True)
        for node in nodes:
            shell.qmp_call(node[1], "cont")
        cursor_a = shell.wait_shell(node_a[0], node_a[2])
        cursor_b = shell.wait_shell(node_b[0], node_b[2])

        cursor_a, output = shell.send_command(
            node_a[1], node_a[0], node_a[2], cursor_a, "dhcp", b"DHCP lease installed",
        )
        shell.assert_contains(output, b"NORTHSTAR_NET_DHCP_ACK address=10.55.0.100 netmask=255.255.255.0 broadcast=10.55.0.255 gateway=10.55.0.1 dns=10.55.0.1 lease_seconds=3600 routing=default_via_gateway", "DHCP-installed address, connected route, gateway and DNS")
        shell.assert_contains(output, b"NORTHSTAR_NET_DHCP_IGNORE reason=invalid_subnet_mask", "non-contiguous DHCP subnet mask rejected")
        shell.assert_contains(output, b"NORTHSTAR_NET_DHCP_IGNORE reason=invalid_router_option", "off-subnet DHCP gateway rejected")
        if peer.request_count != 1:
            raise RuntimeError(f"DHCP lease did not complete one Request/ACK exchange: requests={peer.request_count}")
        print("PASS: DHCP accepted the valid lease and rejected a non-contiguous mask and off-subnet gateway")

        cursor_a, output = shell.send_command(
            node_a[1], node_a[0], node_a[2], cursor_a, "route",
            b"NORTHSTAR_NET_ROUTE_STATUS local=10.55.0.100 netmask=255.255.255.0 gateway=10.55.0.1 dns=10.55.0.1",
        )
        shell.assert_contains(output, b"IPv4 address 10.55.0.100 mask 255.255.255.0; default via 10.55.0.1; DNS 10.55.0.1", "OS_ROOT route status command")

        cursor_a, output = shell.send_command(
            node_a[1], node_a[0], node_a[2], cursor_a, "dns northstar.test",
            b"DNS A record for northstar.test: 10.55.0.42",
        )
        shell.assert_contains(output, b"NORTHSTAR_NET_DNS_SUCCESS name=northstar.test address=10.55.0.42", "DNS still uses the DHCP-provided DNS server")
        peer.wait_event("dns_answered")

        cursor_a, output = shell.send_command(
            node_a[1], node_a[0], node_a[2], cursor_a, "ping 192.0.2.2",
            b"reply from 192.0.2.2: ICMP echo reply received",
        )
        peer.wait_event("remote_icmp_forwarded")
        peer.wait_event("remote_icmp_returned")
        shell.assert_contains(output, b"NORTHSTAR_NET_PING_START src=10.55.0.100 dst=192.0.2.2", "routed ICMP retained remote IP destination")
        shell.assert_contains(output, b"NORTHSTAR_NET_PING_REPLY from=192.0.2.2", "routed ICMP reply validated by Northstar")
        with peer._state_lock:
            routed_echo = [item for item in peer.forwarded if item["protocol"] == 1]
            returned_echo = [item for item in peer.returned if item["protocol"] == 1]
        if not routed_echo or routed_echo[-1]["destination_mac"] != GW_MAC or routed_echo[-1]["destination"] != REMOTE_IP:
            raise RuntimeError(f"routed ICMP did not use gateway MAC with remote IP destination: {routed_echo!r}")
        if not returned_echo or returned_echo[-1]["destination_mac"] != CLIENT_MAC or returned_echo[-1]["source_mac"] != GW_MAC:
            raise RuntimeError(f"ICMP reply was not returned through the router peer: {returned_echo!r}")
        print("PASS: QEMU client pinged remote QEMU through gateway MAC; controlled router forwarded both directions with valid IPv4/ICMP checksums")

        shell.type_text(node_b[1], "udp-recv 9000\n")
        cursor_b, _ = shell.wait_for(node_b[0], node_b[2], b"NORTHSTAR_NET_UDP_RECV_START port=9000", cursor_b)
        cursor_a, output = shell.send_command(
            node_a[1], node_a[0], node_a[2], cursor_a,
            "udp-send 192.0.2.2 12000 9000 routed-udp",
            b"UDP datagram sent (no delivery acknowledgement)",
        )
        peer.wait_event("remote_udp_forwarded")
        cursor_b, output_b = shell.wait_for(node_b[0], node_b[2], b"UDP datagram received: routed-udp", cursor_b)
        cursor_b, output_b = shell.wait_for(node_b[0], node_b[2], b"northstar# ", cursor_b)
        shell.assert_contains(output, b"NORTHSTAR_NET_UDP_SEND_START src=10.55.0.100 dst=192.0.2.2 via=10.55.0.1", "UDP selected DHCP default gateway")
        shell.assert_contains(output_b, b"NORTHSTAR_NET_UDP_RX src=10.55.0.100 src_port=12000 dst_port=9000 bytes=10 checksum=valid", "remote QEMU received routed UDP and validated its checksum")
        with peer._state_lock:
            routed_udp = [item for item in peer.forwarded if item["protocol"] == 17]
        if not routed_udp or routed_udp[-1]["destination_mac"] != GW_MAC or routed_udp[-1]["destination"] != REMOTE_IP:
            raise RuntimeError(f"routed UDP did not use gateway MAC with remote IP destination: {routed_udp!r}")
        print("PASS: routed UDP reached the remote QEMU with end-to-end UDP checksum validation")

        cursor_a, output = shell.send_command(
            node_a[1], node_a[0], node_a[2], cursor_a, "ping 10.55.0.2",
            b"reply from 10.55.0.2: ICMP echo reply received",
        )
        peer.wait_event("onlink_icmp_egress")
        peer.wait_event("onlink_icmp_reply")
        shell.assert_contains(output, b"NORTHSTAR_NET_PING_START src=10.55.0.100 dst=10.55.0.2", "on-link ICMP destination")
        print("PASS: on-link ICMP used the destination host MAC, not the default gateway MAC")
        print("ROUTING_TOPOLOGY: QEMU Northstar client 10.55.0.100/24 <-> test software router 10.55.0.1/24, 192.0.2.1/24 <-> QEMU Northstar host 192.0.2.2/24")
    finally:
        if peer:
            peer.close()
        shell.stop(nodes)


def run_no_gateway():
    cases = CASES / "no-default-gateway"
    cases.mkdir(exist_ok=True)
    node = peer = None
    try:
        node, peer, cursor = start_guest(
            cases, "client", "52:54:00:12:34:04", include_router=False,
            answer_gateway=True, inject_invalid_offers=False,
        )
        cursor, output = shell.send_command(node[1], node[0], node[2], cursor, "dhcp", b"DHCP lease installed")
        shell.assert_contains(output, b"gateway=0.0.0.0 dns=10.55.0.1", "valid DHCP lease without a router option")
        shell.assert_contains(output, b"routing=no_default_gateway", "DHCP omitted default route")
        cursor, output = shell.send_command(
            node[1], node[0], node[2], cursor, "route",
            b"NORTHSTAR_NET_ROUTE_STATUS local=10.55.0.100 netmask=255.255.255.0 gateway=0.0.0.0 dns=10.55.0.1",
        )
        cursor, output = shell.send_command(
            node[1], node[0], node[2], cursor, "ping 192.0.2.2",
            b"error: no IPv4 route to destination",
        )
        shell.assert_contains(output, b"NORTHSTAR_NET_PING_UNREACHABLE dst=192.0.2.2 reason=no_route", "off-link ping rejected without default route")
        cursor, output = shell.send_command(
            node[1], node[0], node[2], cursor,
            "udp-send 192.0.2.2 12000 9000 no-route",
            b"error: no IPv4 route to destination",
        )
        shell.assert_contains(output, b"NORTHSTAR_NET_UDP_SEND_UNREACHABLE dst=192.0.2.2 reason=no_route", "off-link UDP rejected without default route")
        if peer.gateway_arp_requests or peer.forwarded:
            raise RuntimeError(f"no-gateway traffic incorrectly attempted gateway ARP/egress: arp={peer.gateway_arp_requests} forwarded={peer.forwarded!r}")
        print("PASS: a valid lease without option 3 kept on-link configuration but rejected off-link ICMP/UDP before ARP")
    finally:
        if peer:
            peer.close()
        shell.stop([node])


def run_gateway_arp_timeout():
    cases = CASES / "gateway-arp-timeout"
    cases.mkdir(exist_ok=True)
    node = peer = None
    try:
        node, peer, cursor = start_guest(
            cases, "client", "52:54:00:12:34:04", include_router=True,
            answer_gateway=False, inject_invalid_offers=False,
        )
        cursor, output = shell.send_command(node[1], node[0], node[2], cursor, "dhcp", b"DHCP lease installed")
        shell.assert_contains(output, b"gateway=10.55.0.1", "DHCP-installed gateway for neighbor timeout test")
        cursor, output = shell.send_command(
            node[1], node[0], node[2], cursor, "ping 192.0.2.2",
            b"request timed out from 192.0.2.2",
        )
        shell.assert_contains(output, b"NORTHSTAR_NET_PING_TIMEOUT dst=192.0.2.2 next_hop=10.55.0.1 arp_requests=4", "bounded gateway ARP failure")
        if peer.gateway_arp_requests != 4 or peer.forwarded:
            raise RuntimeError(f"gateway resolution was not bounded to four requests: arp={peer.gateway_arp_requests} forwarded={peer.forwarded!r}")
        print("PASS: unresolved DHCP gateway stopped after four ARP requests and a bounded ping timeout")
    finally:
        if peer:
            peer.close()
        shell.stop([node])


def main():
    if not shell.IMAGE.is_file() or not shell.DISK.is_file():
        raise SystemExit("missing default-build Northstar BIOS/FAT16 artifacts")
    run_routed_topology()
    run_no_gateway()
    run_gateway_arp_timeout()
    print("NORTHSTAR_IPV4_ROUTING_QEMU_OK default_route=1 dhcp_invalid_mask=1 dhcp_invalid_gateway=1 route_status=1 icmp_forward_and_return=1 udp_forward=1 onlink_direct_mac=1 no_gateway=1 gateway_arp_timeout=1 dns=1")


if __name__ == "__main__":
    main()
