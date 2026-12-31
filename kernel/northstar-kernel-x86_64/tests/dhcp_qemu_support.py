#!/usr/bin/env python3
"""Independent bounded DHCP/network peer for the real-QEMU OS_ROOT shell test."""
from __future__ import annotations

import socket
import struct
import threading
import time

SERVER_MAC = bytes.fromhex("525400aabb01")
CLIENT_IP = bytes((10, 55, 0, 100))
SERVER_IP = bytes((10, 55, 0, 1))
MASK = bytes((255, 255, 255, 0))
BROADCAST_IP = bytes((10, 55, 0, 255))
BROADCAST_MAC = b"\xff" * 6


def checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    total = sum((data[index] << 8) | data[index + 1] for index in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def ethernet_ipv4(source_mac: bytes, destination_mac: bytes, source_ip: bytes,
                  destination_ip: bytes, protocol: int, payload: bytes, ident: int = 17) -> bytes:
    ip = bytearray(20)
    ip[0] = 0x45
    struct.pack_into("!H", ip, 2, 20 + len(payload))
    struct.pack_into("!H", ip, 4, ident)
    struct.pack_into("!H", ip, 6, 0x4000)
    ip[8] = 64
    ip[9] = protocol
    ip[12:16] = source_ip
    ip[16:20] = destination_ip
    struct.pack_into("!H", ip, 10, checksum(ip))
    frame = destination_mac + source_mac + struct.pack("!H", 0x0800) + ip + payload
    return frame + bytes(max(0, 60 - len(frame)))


def udp_frame(source_mac: bytes, destination_mac: bytes, source_ip: bytes,
              destination_ip: bytes, source_port: int, destination_port: int,
              payload: bytes) -> bytes:
    length = 8 + len(payload)
    udp = bytearray(struct.pack("!HHHH", source_port, destination_port, length, 0) + payload)
    pseudo = source_ip + destination_ip + struct.pack("!BBH", 0, 17, length)
    value = checksum(pseudo + udp)
    struct.pack_into("!H", udp, 6, value or 0xffff)
    return ethernet_ipv4(source_mac, destination_mac, source_ip, destination_ip, 17, udp)


def dhcp_options(packet: bytes) -> dict[int, bytes]:
    result: dict[int, bytes] = {}
    cursor = 240
    while cursor < len(packet):
        code = packet[cursor]
        cursor += 1
        if code == 0:
            continue
        if code == 255:
            break
        if cursor >= len(packet):
            return result
        length = packet[cursor]
        cursor += 1
        if cursor + length > len(packet):
            return result
        result[code] = packet[cursor:cursor + length]
        cursor += length
    return result


def make_dhcp_reply(request: bytes, kind: int, *, xid_delta: int = 0,
                    server_identifier: bytes = SERVER_IP,
                    malformed_mask: bool = False,
                    include_dns: bool = True,
                    lease_seconds: int = 3600,
                    renewal_seconds: int | None = None,
                    rebinding_seconds: int | None = None,
                    gateway: bytes = SERVER_IP,
                    dns_server: bytes = SERVER_IP) -> bytes:
    packet = bytearray(300)
    packet[0:3] = bytes((2, 1, 6))
    xid = (int.from_bytes(request[4:8], "big") + xid_delta) & 0xffffffff
    packet[4:8] = xid.to_bytes(4, "big")
    packet[10:12] = request[10:12]
    packet[16:20] = bytes(4) if kind == 6 else CLIENT_IP
    packet[20:24] = SERVER_IP
    packet[28:34] = request[28:34]
    packet[236:240] = bytes((99, 130, 83, 99))
    options = bytearray()
    def option(code: int, value: bytes):
        options.extend((code, len(value)))
        options.extend(value)
    requested_options = set(dhcp_options(request).get(55, b""))
    option(53, bytes((kind,)))
    option(54, server_identifier)
    if kind != 6:
        option(1, bytes((255, 255, 0)) if malformed_mask else MASK)
        if not malformed_mask:
            option(3, gateway)
        if include_dns:
            option(6, dns_server + bytes((8, 8, 8, 8)))
        option(51, lease_seconds.to_bytes(4, "big"))
        if renewal_seconds is not None and 58 in requested_options:
            option(58, renewal_seconds.to_bytes(4, "big"))
        if rebinding_seconds is not None and 59 in requested_options:
            option(59, rebinding_seconds.to_bytes(4, "big"))
    options.append(255)
    packet[240:240 + len(options)] = options
    return bytes(packet)


class DhcpSocketPeer:
    """Frame-oriented peer attached to QEMU's -netdev socket backend.

    Modes: normal drops the first Discover and injects three invalid Offers plus an
    invalid-XID ACK before valid messages; mismatch replies with a wrong XID only;
    nak returns a valid Offer followed by a protocol-correct DHCPNAK; silent never replies.
    """

    def __init__(self, connection: socket.socket, mode: str = "normal", dns_mode: str = "normal",
                 include_dns: bool = True, *, lease_seconds: int = 3600,
                 renewal_seconds: int | None = None,
                 rebinding_seconds: int | None = None):
        self.connection = connection
        self.mode = mode
        self.dns_mode = dns_mode
        self.include_dns = include_dns
        self.lease_seconds = lease_seconds
        self.renewal_seconds = renewal_seconds
        self.rebinding_seconds = rebinding_seconds
        self.connection.settimeout(0.5)
        self._stop = threading.Event()
        self._send_lock = threading.Lock()
        self._events: dict[str, threading.Event] = {}
        self._event_lock = threading.Lock()
        self.discover_count = 0
        self.request_count = 0
        self.dhcp_lifecycle_requests: list[dict[str, object]] = []
        self.dora_option_traces: list[dict[str, object]] = []
        self.lifecycle_ack_count = 0
        self.client_mac: bytes | None = None
        self.received_udp: list[tuple[bytes, int, int, bytes]] = []
        self.received_icmp_errors: list[bytes] = []
        self.dns_queries: list[bytes] = []
        self.error: Exception | None = None
        self._thread = threading.Thread(target=self._run, name="northstar-dhcp-peer", daemon=True)
        self._thread.start()

    def _event(self, name: str) -> threading.Event:
        with self._event_lock:
            return self._events.setdefault(name, threading.Event())

    def wait_event(self, name: str, timeout: float = 8.0):
        if not self._event(name).wait(timeout):
            raise TimeoutError(f"QEMU network peer did not observe {name}; discovers={self.discover_count} requests={self.request_count} error={self.error!r}")

    def _read_exact(self, count: int) -> bytes | None:
        data = bytearray()
        while len(data) < count and not self._stop.is_set():
            try:
                part = self.connection.recv(count - len(data))
            except socket.timeout:
                continue
            if not part:
                return None
            data.extend(part)
        return bytes(data) if len(data) == count else None

    def _run(self):
        try:
            while not self._stop.is_set():
                header = self._read_exact(4)
                if header is None:
                    return
                length = struct.unpack("!I", header)[0]
                if length < 14 or length > 1514:
                    raise ValueError(f"invalid Ethernet frame length {length}")
                frame = self._read_exact(length)
                if frame is None:
                    return
                self._handle_frame(frame)
        except (OSError, ValueError) as exc:
            if not self._stop.is_set():
                self.error = exc

    def send_frame(self, frame: bytes):
        with self._send_lock:
            self.connection.sendall(struct.pack("!I", len(frame)) + frame)

    def _handle_frame(self, frame: bytes):
        if len(frame) < 14:
            return
        ethertype = int.from_bytes(frame[12:14], "big")
        if ethertype == 0x0806:
            self._handle_arp(frame)
        elif ethertype == 0x0800:
            self._handle_ipv4(frame)

    def _handle_arp(self, frame: bytes):
        arp = frame[14:]
        if len(arp) < 28 or arp[6:8] != b"\x00\x01" or arp[24:28] != SERVER_IP:
            return
        source_mac = arp[8:14]
        source_ip = arp[14:18]
        self.client_mac = source_mac
        response = bytearray(60)
        response[0:6] = source_mac
        response[6:12] = SERVER_MAC
        response[12:14] = b"\x08\x06"
        body = memoryview(response)[14:42]
        body[0:2] = b"\x00\x01"
        body[2:4] = b"\x08\x00"
        body[4:6] = b"\x06\x04"
        body[6:8] = b"\x00\x02"
        body[8:14] = SERVER_MAC
        body[14:18] = SERVER_IP
        body[18:24] = source_mac
        body[24:28] = source_ip
        self.send_frame(bytes(response))

    def _handle_ipv4(self, frame: bytes):
        if len(frame) < 34:
            return
        ip = frame[14:]
        ihl = (ip[0] & 0x0f) * 4
        total = int.from_bytes(ip[2:4], "big")
        if ip[0] >> 4 != 4 or ihl < 20 or total < ihl or 14 + total > len(frame):
            return
        source_ip, destination_ip = ip[12:16], ip[16:20]
        protocol = ip[9]
        payload = ip[ihl:total]
        source_mac = frame[6:12]
        self.client_mac = source_mac
        if protocol == 17 and len(payload) >= 8:
            source_port, destination_port, udp_length = struct.unpack_from("!HHH", payload)
            if udp_length < 8 or udp_length > len(payload):
                return
            udp_payload = payload[8:udp_length]
            if source_port == 68 and destination_port == 67:
                self._handle_dhcp(udp_payload, source_ip, destination_ip, source_mac, frame[:6])
            elif source_port == 53000 and destination_port == 53:
                self._handle_dns(udp_payload, source_ip, destination_ip, source_mac)
            elif destination_port in (9000, 9003):
                self.received_udp.append((destination_ip, source_port, destination_port, udp_payload))
                self._event(f"udp_{destination_port}").set()
            return
        if protocol == 1 and len(payload) >= 8:
            if payload[0] == 8 and payload[1] == 0:
                reply = bytearray(payload)
                reply[0] = 0
                reply[2:4] = b"\x00\x00"
                reply[2:4] = checksum(reply).to_bytes(2, "big")
                self.send_frame(ethernet_ipv4(SERVER_MAC, source_mac, SERVER_IP, source_ip, 1, reply))
                self._event("icmp_ping_request").set()
            elif payload[0] == 0 and payload[1] == 0:
                self._event("icmp_echo_reply").set()
            elif payload[0] == 3 and payload[1] == 2:
                self.received_icmp_errors.append(frame)
                self._event("icmp_protocol_unreachable").set()

    def _handle_dhcp(self, request: bytes, source_ip: bytes,
                     destination_ip: bytes, source_mac: bytes,
                     destination_mac: bytes):
        if len(request) < 240:
            return
        options = dhcp_options(request)
        kind = options.get(53, b"\x00")
        if self.mode in ("lifecycle-ack-nak", "lifecycle-silent"):
            if kind == b"\x01":
                self.discover_count += 1
                self._event("discover").set()
                self._send_dhcp(
                    request,
                    make_dhcp_reply(
                        request, 2, include_dns=self.include_dns,
                        lease_seconds=self.lease_seconds,
                        renewal_seconds=self.renewal_seconds,
                        rebinding_seconds=self.rebinding_seconds,
                    ),
                )
            elif kind == b"\x03":
                self.request_count += 1
                self._event("request").set()
                if request[12:16] == bytes(4):
                    self._send_dhcp(
                        request,
                        make_dhcp_reply(
                            request, 5, include_dns=self.include_dns,
                            lease_seconds=self.lease_seconds,
                            renewal_seconds=self.renewal_seconds,
                            rebinding_seconds=self.rebinding_seconds,
                        ),
                    )
                else:
                    broadcast = destination_ip == bytes((255, 255, 255, 255))
                    event = {
                        "time": time.monotonic(),
                        "phase": "rebind" if broadcast else "renew",
                        "source_ip": source_ip,
                        "destination_ip": destination_ip,
                        "source_mac": source_mac,
                        "destination_mac": destination_mac,
                        "ciaddr": request[12:16],
                        "flags": int.from_bytes(request[10:12], "big"),
                        "xid": int.from_bytes(request[4:8], "big"),
                        "options": options,
                    }
                    self.dhcp_lifecycle_requests.append(event)
                    self._event(f"lifecycle_{event['phase']}").set()
                    self.send_udp(CLIENT_IP, 9001, b"lifecycle-tick")
                    if self.mode == "lifecycle-ack-nak":
                        if event["phase"] == "renew" and self.lifecycle_ack_count == 0:
                            self.lifecycle_ack_count += 1
                            time.sleep(0.08)
                            packet = make_dhcp_reply(
                                request, 5, include_dns=True, lease_seconds=600,
                                renewal_seconds=4, rebinding_seconds=30,
                                gateway=bytes((10, 55, 0, 2)),
                                dns_server=bytes((10, 55, 0, 2)),
                            )
                            self._send_dhcp(
                                request, packet, destination_ip=CLIENT_IP,
                                destination_mac=source_mac,
                            )
                            self.send_udp(CLIENT_IP, 9001, b"renewal-ack-tick")
                            self._event("lifecycle_ack").set()
                        elif event["phase"] == "rebind":
                            time.sleep(0.08)
                            self._send_dhcp(
                                request,
                                make_dhcp_reply(request, 6),
                            )
                            self._event("lifecycle_nak").set()
            return
        if kind == b"\x01":
            self.discover_count += 1
            self._event("discover").set()
            if self.mode == "silent":
                return
            if self.mode == "mismatch":
                self._send_dhcp(request, make_dhcp_reply(request, 2, xid_delta=1, include_dns=self.include_dns))
                return
            # Simulate a lost first Discover; exercise retries before valid exchange.
            if self.discover_count == 1:
                return
            self._send_dhcp(request, make_dhcp_reply(request, 2, xid_delta=1, include_dns=self.include_dns))
            self._send_dhcp(request, make_dhcp_reply(request, 2, malformed_mask=True, include_dns=self.include_dns))
            self._send_dhcp(request, make_dhcp_reply(request, 2, server_identifier=bytes((10, 55, 0, 2)), include_dns=self.include_dns))
            self._send_dhcp(request, make_dhcp_reply(request, 2, include_dns=self.include_dns))
        elif kind == b"\x03":
            self.request_count += 1
            self._event("request").set()
            if self.mode == "normal":
                self._send_dhcp(request, make_dhcp_reply(request, 5, xid_delta=1, include_dns=self.include_dns))
                self._send_dhcp(request, make_dhcp_reply(request, 5, include_dns=self.include_dns))
            elif self.mode == "nak":
                self._send_dhcp(request, make_dhcp_reply(request, 6, include_dns=self.include_dns))

    def _handle_dns(self, query: bytes, source_ip: bytes, _destination_ip: bytes, source_mac: bytes):
        if len(query) < 17:
            return
        cursor = 12
        labels = []
        while cursor < len(query):
            size = query[cursor]
            cursor += 1
            if size == 0:
                break
            if size & 0xc0 or cursor + size > len(query):
                return
            labels.append(query[cursor:cursor + size])
            cursor += size
        if cursor + 4 > len(query):
            return
        question_name = b".".join(labels).lower()
        question = query[12:cursor + 4]
        self.dns_queries.append(question_name)
        self._event("dns_query").set()
        if self.dns_mode == "silent":
            return

        mode = self.dns_mode
        missing = question_name.startswith(b"missing.")
        response_code = 3 if mode == "nxdomain" or (mode == "normal" and missing) else 0
        answer_records = []

        def encode_name(name: bytes) -> bytes:
            labels = name.split(b".")
            return b"".join(bytes((len(label),)) + label for label in labels) + b"\x00"

        def make_rr(owner: bytes, record_type: int, data: bytes) -> bytes:
            return owner + struct.pack("!HHIH", record_type, 1, 60, len(data)) + data

        if not response_code:
            if mode == "malformed":
                answer_start = 12 + len(question)
                owner = bytes((0xc0 | (answer_start >> 8), answer_start & 0xff))
                answer_records.append(make_rr(owner, 1, bytes((10, 55, 0, 42))))
            elif mode == "cname":
                first_label_end = 12 + 1 + len(labels[0])
                target = b"canonical." + b".".join(labels[1:])
                compressed_target = b"\x09canonical" + bytes((0xc0 | (first_label_end >> 8), first_label_end & 0xff))
                answer_records.append(make_rr(b"\xc0\x0c", 5, compressed_target))
                answer_records.append(make_rr(encode_name(target), 1, bytes((10, 55, 0, 42))))
            elif mode == "cname-loop":
                answer_records.append(make_rr(b"\xc0\x0c", 5, b"\xc0\x0c"))
            elif mode == "cname-malformed":
                answer_records.append(make_rr(b"\xc0\x0c", 5, b"\xc0"))
            elif mode == "cname-overlong":
                current = question_name
                for index in range(5):
                    target = f"node{index}.".encode() + question_name
                    owner = b"\xc0\x0c" if index == 0 else encode_name(current)
                    answer_records.append(make_rr(owner, 5, encode_name(target)))
                    current = target
                answer_records.append(make_rr(encode_name(current), 1, bytes((10, 55, 0, 42))))
            else:
                answer_records.append(make_rr(b"\xc0\x0c", 1, bytes((10, 55, 0, 42))))
        answer_count = len(answer_records)
        transaction_id = query[:2]
        flags = 0x8180 | response_code
        if mode == "unsupported-rcode":
            flags = 0x8185
            answer_count = 0
            answer_records = []
        if mode == "server-failure":
            flags = 0x8182
            answer_count = 0
            answer_records = []
        if mode == "wrong-xid":
            transaction_id = ((int.from_bytes(transaction_id, "big") + 1) & 0xffff).to_bytes(2, "big")
        if mode == "wrong-question":
            question = b"\x03bad\x04test\x00" + struct.pack("!HH", 1, 1)
        response = bytearray(
            transaction_id + struct.pack("!HHHHH", flags, 1, answer_count, 0, 0) + question
        )
        for record in answer_records:
            response.extend(record)
        if mode == "too-large":
            response.extend(bytes(max(0, 513 - len(response))))
        frame = udp_frame(SERVER_MAC, source_mac, SERVER_IP, source_ip, 53, 53000, bytes(response))
        self.send_frame(frame)

    def _send_dhcp(self, request: bytes, packet: bytes, *,
                   destination_ip: bytes | None = None,
                   destination_mac: bytes | None = None):
        request_options = dhcp_options(request)
        request_type = request_options.get(53)
        if request_type in (b"\x01", b"\x03") and request[12:16] == bytes(4):
            response_options = dhcp_options(packet)
            self.dora_option_traces.append({
                "message_type": request_type[0],
                "parameter_request_list": request_options.get(55, b""),
                "reply_timers": tuple(code for code in (58, 59) if code in response_options),
            })
        destination_ip = destination_ip or bytes((255, 255, 255, 255))
        destination_mac = destination_mac or BROADCAST_MAC
        frame = udp_frame(
            SERVER_MAC, destination_mac, SERVER_IP, destination_ip, 67, 68, packet,
        )
        # DHCP broadcast is link-layer broadcast regardless of whether packet body was valid.
        self.send_frame(frame)

    def send_udp(self, destination_ip: bytes, destination_port: int, payload: bytes,
                 *, destination_mac: bytes | None = None):
        if self.client_mac is None:
            raise RuntimeError("client MAC has not been learned from DHCP or ARP")
        mac = destination_mac or (BROADCAST_MAC if destination_ip in (BROADCAST_IP, bytes((255, 255, 255, 255))) else self.client_mac)
        self.send_frame(udp_frame(SERVER_MAC, mac, SERVER_IP, destination_ip, 9000, destination_port, payload))

    def send_echo_request(self):
        if self.client_mac is None:
            raise RuntimeError("client MAC has not been learned from DHCP")
        icmp = bytearray(struct.pack("!BBHHH", 8, 0, 0, 0x4e53, 1) + b"peer-echo-request")
        struct.pack_into("!H", icmp, 2, checksum(icmp))
        self.send_frame(ethernet_ipv4(SERVER_MAC, self.client_mac, SERVER_IP, CLIENT_IP, 1, icmp))

    def send_unsupported_ipv4(self, destination_ip: bytes, protocol: int, payload: bytes,
                              *, source_ip: bytes = SERVER_IP,
                              destination_mac: bytes | None = None) -> bytes:
        if self.client_mac is None:
            raise RuntimeError("client MAC has not been learned from DHCP or ARP")
        mac = destination_mac or (
            BROADCAST_MAC if destination_ip in (BROADCAST_IP, bytes((255, 255, 255, 255)))
            else self.client_mac
        )
        frame = ethernet_ipv4(SERVER_MAC, mac, source_ip, destination_ip, protocol, payload)
        self.send_frame(frame)
        return frame

    def close(self):
        self._stop.set()
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.connection.close()
        except OSError:
            pass
        self._thread.join(timeout=2)
