#!/usr/bin/env python3
"""Exercise Northstar's bounded TCP client in QEMU with an explicit host raw-frame peer."""
from __future__ import annotations

import json
import socket
import struct
import sys
import threading
import time
from pathlib import Path

TESTS = Path(__file__).resolve().parent
QEMU, BUILD_DIR = sys.argv[1:]
sys.path.insert(0, str(TESTS))
# Reuse the existing QMP, shell, and QEMU helpers without invoking that runner's main().
sys.argv = [str(TESTS / "root_shell_network_qemu.py"), QEMU, BUILD_DIR]
import root_shell_network_qemu as shell  # noqa: E402

CLIENT_IP = bytes((192, 0, 2, 1))
SERVER_IP = bytes((192, 0, 2, 2))
CLIENT_MAC = bytes.fromhex("525400123401")
SERVER_MAC = bytes.fromhex("525400123402")
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_FIN = 0x01


def checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    total = sum((data[index] << 8) | data[index + 1] for index in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_arp_reply(client_mac: bytes, client_ip: bytes) -> bytes:
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2)
    arp += SERVER_MAC + SERVER_IP + client_mac + client_ip
    frame = client_mac + SERVER_MAC + struct.pack("!H", 0x0806) + arp
    return frame + bytes(max(0, 60 - len(frame)))


def build_tcp_frame(client_mac: bytes, client_ip: bytes, client_port: int, server_port: int,
                    sequence: int, acknowledgement: int, flags: int, payload: bytes = b"",
                    corrupt_checksum: bool = False) -> bytes:
    tcp = bytearray(20 + len(payload))
    struct.pack_into("!HHII", tcp, 0, server_port, client_port, sequence, acknowledgement)
    tcp[12] = 5 << 4
    tcp[13] = flags
    struct.pack_into("!H", tcp, 14, 96)
    tcp[20:] = payload
    pseudo = SERVER_IP + client_ip + struct.pack("!BBH", 0, 6, len(tcp))
    struct.pack_into("!H", tcp, 16, checksum(pseudo + tcp))
    if corrupt_checksum:
        tcp[16] ^= 0x40

    ip = bytearray(20)
    ip[0] = 0x45
    struct.pack_into("!H", ip, 2, len(ip) + len(tcp))
    ip[8] = 64
    ip[9] = 6
    ip[12:16] = SERVER_IP
    ip[16:20] = client_ip
    struct.pack_into("!H", ip, 10, checksum(ip))
    frame = client_mac + SERVER_MAC + struct.pack("!H", 0x0800) + ip + tcp
    return frame + bytes(max(0, 60 - len(frame)))


class TcpPeer:
    """One Python test peer on QEMU's framed socket netdev; never a Northstar component."""

    def __init__(self, port: int):
        self.connection = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.connection.settimeout(0.2)
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.mode = "echo-retry-checks"
        self.errors: list[str] = []
        self.syn_counts: dict[int, int] = {}
        self.received_payloads: list[bytes] = []
        self._active_port = 0
        self._active_peer_port = 0
        self._client_ip = CLIENT_IP
        self._client_mac = CLIENT_MAC
        self._client_next = 0
        self._server_next = 0
        self._isn_counter = 0
        self._data_answered = False
        self._pending_reassembly = None
        self._expected_reassembly_ack = None
        self.reassembly_start_sequence = None
        self.reassembly_gap_ack = None
        self.reassembly_fill_ack = None
        self._pending_fin: tuple[int, bytes] | None = None
        self._deferred_fin: tuple[bytes, bytes, int, int] | None = None
        self._fin_timer: threading.Timer | None = None
        self.thread = threading.Thread(target=self._run, name="northstar-tcp-peer", daemon=True)
        self.thread.start()

    def set_mode(self, mode: str):
        with self.lock:
            self.mode = mode

    def advertise_neighbor(self):
        """Seed the guest ARP cache while its shell is idle, before a synchronous syscall."""
        self._send(build_arp_reply(CLIENT_MAC, CLIENT_IP))

    def _read_exact(self, length: int) -> bytes | None:
        result = bytearray()
        while len(result) < length and not self.stop_event.is_set():
            try:
                part = self.connection.recv(length - len(result))
            except socket.timeout:
                continue
            except OSError:
                return None
            if not part:
                return None
            result.extend(part)
        return bytes(result) if len(result) == length else None

    def _send(self, frame: bytes):
        if len(frame) < 60 or len(frame) > 1514:
            raise ValueError(f"invalid Ethernet frame size {len(frame)}")
        with self.lock:
            self.connection.sendall(struct.pack("!I", len(frame)) + frame)

    def _run(self):
        try:
            while not self.stop_event.is_set():
                size_bytes = self._read_exact(4)
                if size_bytes is None:
                    break
                size = struct.unpack("!I", size_bytes)[0]
                if size < 14 or size > 1514:
                    raise ValueError(f"invalid socket-netdev frame length {size}")
                frame = self._read_exact(size)
                if frame is None:
                    break
                self._handle(frame)
        except Exception as exc:  # surface peer failures in the main test thread
            self.errors.append(repr(exc))

    def _handle(self, frame: bytes):
        if len(frame) < 14:
            return
        ethertype = int.from_bytes(frame[12:14], "big")
        if ethertype == 0x0806:
            self._handle_arp(frame)
        elif ethertype == 0x0800:
            self._handle_ipv4(frame)

    def _handle_arp(self, frame: bytes):
        if len(frame) < 42:
            return
        arp = frame[14:42]
        if int.from_bytes(arp[6:8], "big") != 1 or arp[24:28] != SERVER_IP:
            return
        client_mac = arp[8:14]
        client_ip = arp[14:18]
        self._send(build_arp_reply(client_mac, client_ip))

    def _handle_ipv4(self, frame: bytes):
        if len(frame) < 34:
            return
        ip = frame[14:]
        ihl = (ip[0] & 0x0F) * 4
        total = int.from_bytes(ip[2:4], "big")
        if ip[0] >> 4 != 4 or ihl < 20 or total < ihl or 14 + total > len(frame):
            raise ValueError("Northstar emitted malformed IPv4 frame")
        if checksum(ip[:ihl]) != 0:
            raise ValueError("Northstar emitted invalid IPv4 header checksum")
        if ip[9] != 6:
            return
        tcp = ip[ihl:total]
        if len(tcp) < 20:
            raise ValueError("Northstar emitted truncated TCP segment")
        source_port, destination_port = struct.unpack_from("!HH", tcp)
        sequence, acknowledgement = struct.unpack_from("!II", tcp, 4)
        header_length = (tcp[12] >> 4) * 4
        if header_length < 20 or header_length > len(tcp):
            raise ValueError("Northstar emitted invalid TCP data offset")
        pseudo = ip[12:16] + ip[16:20] + struct.pack("!BBH", 0, 6, len(tcp))
        if checksum(pseudo + tcp) != 0:
            raise ValueError("Northstar emitted invalid TCP pseudo-header checksum")
        flags = tcp[13]
        payload = tcp[header_length:]
        client_ip = ip[12:16]
        client_mac = frame[6:12]
        if flags & TCP_SYN and not flags & TCP_ACK:
            self._on_syn(client_mac, client_ip, source_port, destination_port, sequence)
        elif flags & TCP_RST:
            return
        elif payload:
            self._on_data(client_mac, client_ip, source_port, destination_port,
                          sequence, acknowledgement, payload)
            if flags & TCP_FIN:
                self._on_fin(
                    client_mac, client_ip, source_port, destination_port,
                    (sequence + len(payload)) & 0xFFFFFFFF,
                )
        elif flags & TCP_FIN:
            self._on_fin(client_mac, client_ip, source_port, destination_port, sequence)
        elif flags & TCP_ACK:
            if self._pending_reassembly is not None:
                pending = self._pending_reassembly
                expected_gap_ack = pending[4]
                if acknowledgement == expected_gap_ack:
                    self.reassembly_gap_ack = acknowledgement
                    self._pending_reassembly = None
                    (client_mac, client_ip, client_port, server_port,
                     server_sequence, payload, client_next) = pending
                    # Preserve bad-ACK and checksum rejection coverage after the
                    # gap ACK is observed, then fill it with the original bytes.
                    self._send(build_tcp_frame(
                        client_mac, client_ip, client_port, server_port,
                        server_sequence, (client_next + 3) & 0xFFFFFFFF,
                        TCP_ACK | TCP_PSH, b"bad-ack",
                    ))
                    self._send(build_tcp_frame(
                        client_mac, client_ip, client_port, server_port,
                        server_sequence, client_next, TCP_ACK | TCP_PSH,
                        b"bad-checksum", corrupt_checksum=True,
                    ))
                    self._expected_reassembly_ack = (
                        server_sequence + len(payload)
                    ) & 0xFFFFFFFF
                    self._send(build_tcp_frame(
                        client_mac, client_ip, client_port, server_port,
                        server_sequence, client_next, TCP_ACK | TCP_PSH, payload,
                    ))
                    self._server_next = self._expected_reassembly_ack
            elif (self._expected_reassembly_ack is not None
                  and acknowledgement == self._expected_reassembly_ack):
                self.reassembly_fill_ack = acknowledgement
                if self._deferred_fin is not None:
                    deferred_fin = self._deferred_fin
                    self._deferred_fin = None
                    self._send_server_fin(*deferred_fin)
            with self.lock:
                pending_fin = self._pending_fin
                if pending_fin is not None and acknowledgement == pending_fin[0]:
                    self._pending_fin = None
                    if self._fin_timer is not None:
                        self._fin_timer.cancel()
                        self._fin_timer = None
            # This third handshake ACK and subsequent data ACKs are expected.
            return

    def _on_syn(self, client_mac: bytes, client_ip: bytes, client_port: int,
                server_port: int, sequence: int):
        new_tuple = client_port != self._active_port or sequence + 1 != self._client_next
        if new_tuple:
            with self.lock:
                mode = self.mode
                self._pending_fin = None
                if self._fin_timer is not None:
                    self._fin_timer.cancel()
                    self._fin_timer = None
            self._deferred_fin = None
            self._active_port = client_port
            self._active_peer_port = server_port
            self._client_ip = client_ip
            self._client_mac = client_mac
            self._client_next = (sequence + 1) & 0xFFFFFFFF
            self._isn_counter += 1
            self._server_next = (0x70000000 + self._isn_counter * 0x1000) & 0xFFFFFFFF
            self._data_answered = False
            self._pending_reassembly = None
            self._expected_reassembly_ack = None
            self.reassembly_start_sequence = None
            self.reassembly_gap_ack = None
            self.reassembly_fill_ack = None
            self.syn_counts[client_port] = 0
        self.syn_counts[client_port] = self.syn_counts.get(client_port, 0) + 1
        count = self.syn_counts[client_port]
        with self.lock:
            mode = self.mode
        if mode == "silent":
            return
        if mode == "refuse":
            self._send(build_tcp_frame(client_mac, client_ip, client_port, server_port,
                                       0, self._client_next, TCP_RST | TCP_ACK))
            return
        if mode == "echo-retry-checks" and count == 1:
            return  # deliberately drop the first SYN; Northstar must retransmit it
        server_sequence = (self._server_next - 1) & 0xFFFFFFFF
        self._send(build_tcp_frame(client_mac, client_ip, client_port, server_port,
                                   server_sequence, self._client_next, TCP_SYN | TCP_ACK))

    def _on_data(self, client_mac: bytes, client_ip: bytes, client_port: int,
                 server_port: int, sequence: int, acknowledgement: int, payload: bytes):
        if sequence != self._client_next:
            # Do not answer unexpected client data; the kernel must keep its send state bounded.
            return
        self._client_next = (self._client_next + len(payload)) & 0xFFFFFFFF
        self.received_payloads.append(payload)
        with self.lock:
            mode = self.mode
        if mode != "echo-retry-checks" or self._data_answered:
            return
        self._data_answered = True
        server_sequence = self._server_next
        self.reassembly_start_sequence = server_sequence
        # A valid one-byte gap carries only the identical suffix of the eventual
        # echo. Wait for the guest's cumulative ACK at the gap before filling it.
        if len(payload) < 2:
            raise ValueError("QEMU reassembly probe needs at least two payload bytes")
        self._pending_reassembly = (
            client_mac, client_ip, client_port, server_port,
            server_sequence, payload, self._client_next,
        )
        self._send(build_tcp_frame(client_mac, client_ip, client_port, server_port,
                                   (server_sequence + 1) & 0xFFFFFFFF, self._client_next,
                                   TCP_ACK | TCP_PSH, payload[1:]))

    def _on_fin(self, client_mac: bytes, client_ip: bytes, client_port: int,
                server_port: int, sequence: int):
        if sequence != self._client_next:
            return
        self._client_next = (self._client_next + 1) & 0xFFFFFFFF
        server_sequence = self._server_next
        self._send(build_tcp_frame(client_mac, client_ip, client_port, server_port,
                                   server_sequence, self._client_next, TCP_ACK))
        if self._pending_reassembly is not None:
            pending = self._pending_reassembly
            self._pending_reassembly = (*pending[:6], self._client_next)
            self._deferred_fin = (client_mac, client_ip, client_port, server_port)
            return
        self._send_server_fin(client_mac, client_ip, client_port, server_port)

    def _send_server_fin(self, client_mac: bytes, client_ip: bytes,
                         client_port: int, server_port: int):
        server_sequence = self._server_next
        fin_frame = build_tcp_frame(client_mac, client_ip, client_port, server_port,
                                    server_sequence, self._client_next, TCP_FIN | TCP_ACK)
        with self.lock:
            self._pending_fin = ((server_sequence + 1) & 0xFFFFFFFF, fin_frame)
        self._send(fin_frame)
        self._server_next = (self._server_next + 1) & 0xFFFFFFFF
        self._schedule_fin_retry()

    def _schedule_fin_retry(self):
        with self.lock:
            if self._pending_fin is None or self.stop_event.is_set():
                return
            timer = threading.Timer(0.2, self._retry_fin)
            timer.daemon = True
            self._fin_timer = timer
        timer.start()

    def _retry_fin(self):
        with self.lock:
            pending_fin = self._pending_fin
        if pending_fin is None or self.stop_event.is_set():
            return
        self._send(pending_fin[1])
        self._schedule_fin_retry()

    def close(self):
        self.stop_event.set()
        with self.lock:
            self._pending_fin = None
            if self._fin_timer is not None:
                self._fin_timer.cancel()
                self._fin_timer = None
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.connection.close()
        self.thread.join(timeout=2)


def tcp_command(node, cursor: int, command: str, marker: bytes, timeout: float = 130.0):
    proc, client, serial = node
    shell.type_text(client, command + "\n")
    cursor, output = shell.wait_for(proc, serial, marker, cursor, seconds=timeout)
    cursor, output = shell.wait_for(proc, serial, b"northstar# ", cursor, seconds=timeout)
    return cursor, output


def run_matrix():
    cases = shell.RUNS / "tcp-host-peer"
    cases.mkdir(parents=True, exist_ok=True)
    image = shell.IMAGE
    disk = shell.DISK
    if not image.is_file() or not disk.is_file():
        raise SystemExit(f"missing default-build artifact: {image} or {disk}")
    port = shell.choose_port()
    node = None
    peer = None
    try:
        node = shell.launch(
            cases / "node.serial", cases / "node.qmp", disk, image,
            ["-netdev", f"socket,id=net0,listen=127.0.0.1:{port}",
             "-device", "e1000,netdev=net0,mac=52:54:00:12:34:01",
             "-object", f"filter-dump,id=dump0,netdev=net0,file={cases / 'tcp.pcap'}"],
        )
        peer = TcpPeer(port)
        shell.qmp_call(node[1], "cont")
        cursor = shell.wait_shell(node[0], node[2])
        peer.advertise_neighbor()
        cursor, _ = shell.wait_for(
            node[0], node[2], b"NORTHSTAR_NET_OS_RX kind=arp_reply", cursor, seconds=15,
        )

        peer.set_mode("echo-retry-checks")
        command_text = "northstar byte stream"
        cursor, output = tcp_command(
            node, cursor, f"tcp-echo 192.0.2.2 8080 {command_text}",
            b"TCP echo verified and connection closed", timeout=150,
        )
        shell.assert_contains(output, b"NORTHSTAR_NET_TCP_CONNECTED state=established", "completed TCP three-way handshake")
        shell.assert_contains(output, b"NORTHSTAR_NET_TCP_TX bytes=21 segments=1 mss=64 acknowledged=all", "segmented TCP application bytes cumulatively acknowledged")
        shell.assert_contains(output, b"NORTHSTAR_NET_TCP_RX bytes=21 checksum=valid sequence=contiguous", "validated contiguous echo byte stream")
        shell.assert_contains(output, b"NORTHSTAR_NET_TCP_SUCCESS bytes=21 close=fin_ack_fin_ack", "four-way FIN close")
        shell.assert_contains(output, b"NORTHSTAR_NET_TCP_RETRANSMIT retry=1 flags=2", "SYN retransmission after deliberate packet loss")
        for reason in (b"checksum", b"acknowledgement"):
            shell.assert_contains(output, b"NORTHSTAR_NET_TCP_DROP reason=" + reason, f"rejected TCP {reason.decode()} violation")
        shell.assert_contains(
            output, b"NORTHSTAR_NET_TCP_REASSEMBLY action=buffered",
            "client buffered out-of-order echo bytes",
        )
        shell.assert_contains(
            output, b"NORTHSTAR_NET_TCP_REASSEMBLY action=overlap duplicate=20 conflicting=0",
            "client filled the gap with identical overlapping echo bytes",
        )
        expected_echo_ack = (peer.reassembly_start_sequence + len(command_text)) & 0xFFFFFFFF
        if peer.reassembly_gap_ack != peer.reassembly_start_sequence:
            raise RuntimeError(
                f"client cumulative ACK advanced during the gap: {peer.reassembly_gap_ack!r}"
            )
        if peer.reassembly_fill_ack != expected_echo_ack:
            raise RuntimeError(
                f"client did not advance cumulative ACK after filling the gap: "
                f"{peer.reassembly_fill_ack!r} != {expected_echo_ack:#x}"
            )
        if not any(item == command_text.encode() for item in peer.received_payloads):
            raise RuntimeError(f"Python peer did not receive the exact application byte stream: {peer.received_payloads!r}")
        if peer.syn_counts.get(49153, 0) < 2 and not any(count >= 2 for count in peer.syn_counts.values()):
            raise RuntimeError(f"the peer did not observe retransmitted SYN: {peer.syn_counts!r}")
        print("PASS: QEMU e1000 raw frames completed SYN/SYN-ACK/ACK, byte-stream echo, ACK validation, and FIN close")
        print("PASS: host Python peer dropped SYN, then observed kernel retransmission; kernel rejected bad checksum/ACK and reassembled the valid overlapping sequence")

        peer.set_mode("refuse")
        cursor, output = tcp_command(
            node, cursor, "tcp-echo 192.0.2.2 8081 refused",
            b"error: TCP connection was refused by the peer", timeout=60,
        )
        shell.assert_contains(output, b"NORTHSTAR_NET_TCP_FAILURE phase=handshake reason=refused", "refused TCP port RST handling")
        print("PASS: a real RST|ACK from the Python peer made the shell report connection refused")

        peer.set_mode("silent")
        cursor, output = tcp_command(
            node, cursor, "tcp-echo 192.0.2.2 8082 timeout",
            b"error: TCP peer timed out or did not complete the bounded exchange", timeout=150,
        )
        shell.assert_contains(output, b"NORTHSTAR_NET_TCP_FAILURE phase=handshake reason=timeout", "bounded silent-peer timeout")
        shell.assert_contains(output, b"NORTHSTAR_NET_TCP_RETRANSMIT retry=3 flags=2", "maximum three TCP retransmissions")
        if not any(count >= 4 for count in peer.syn_counts.values()):
            raise RuntimeError(f"silent peer did not observe initial SYN plus three retransmissions: {peer.syn_counts!r}")
        if peer.errors:
            raise RuntimeError(f"Python TCP test peer errors: {peer.errors!r}")
        print("PASS: silent peer caused exactly bounded SYN retries and timeout; no unbounded wait")
        print("NORTHSTAR_TCP_QEMU_OK host_python_peer=1 handshake=1 payload=1 retransmit=1 bad_checksum=1 bad_sequence=1 bad_ack=1 refused=1 timeout=1 fin_close=1")
    finally:
        if peer:
            peer.close()
        shell.stop([node])


if __name__ == "__main__":
    run_matrix()
