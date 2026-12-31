#!/usr/bin/env python3
"""Exercise two concurrent Northstar TCP peers in three real QEMU guests.

The test switch only forwards Ethernet frames and applies explicit fault probes;
it does not route IP or terminate TCP.
"""
from __future__ import annotations
import json
import shutil
import socket
import struct
import sys
import threading
import time
from pathlib import Path

TESTS = Path(__file__).resolve().parent
QEMU, BUILD_DIR_S = sys.argv[1:]
BUILD_DIR = Path(BUILD_DIR_S)
IMAGE = BUILD_DIR / "northstar-kernel.img"
DISK = BUILD_DIR / "northstar-fat16-root.img"
RUNS = BUILD_DIR / "tcp-three-guest-qemu"
RUNS.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(TESTS))
sys.argv = [str(TESTS / "root_shell_network_qemu.py"), QEMU, str(BUILD_DIR)]
import root_shell_network_qemu as shell  # noqa: E402

SERVER_IP = "192.0.2.2"
CLIENT_A_IP = "192.0.2.1"
CLIENT_B_IP = "192.0.2.3"
SERVER_MAC = bytes.fromhex("525400123402")
CLIENT_A_MAC = bytes.fromhex("525400123401")
CLIENT_B_MAC = bytes.fromhex("525400123403")
THIRD_PROBE_PORT = 45_678
THIRD_PROBE_SEQUENCE = 0x1357_2468


def checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    total = sum((data[i] << 8) | data[i + 1] for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def tcp_view(frame: bytes):
    if len(frame) < 54 or frame[12:14] != b"\x08\x00":
        return None
    ip = 14
    ihl = (frame[ip] & 0x0F) * 4
    tcp = ip + ihl
    ip_len = int.from_bytes(frame[ip + 2:ip + 4], "big")
    if ihl < 20 or ip_len < ihl + 20 or len(frame) < tcp + 20 or frame[ip + 9] != 6:
        return None
    tcp_len = ip_len - ihl
    hdr_len = (frame[tcp + 12] >> 4) * 4
    if hdr_len < 20 or tcp_len < hdr_len:
        return None
    return ip, ihl, tcp, tcp_len, hdr_len


def metadata(frame: bytes):
    view = tcp_view(frame)
    if view is None:
        return None
    ip, _, tcp, tcp_len, hdr = view
    return {
        "source_ip": socket.inet_ntoa(frame[ip + 12:ip + 16]),
        "destination_ip": socket.inet_ntoa(frame[ip + 16:ip + 20]),
        "source_port": int.from_bytes(frame[tcp:tcp + 2], "big"),
        "destination_port": int.from_bytes(frame[tcp + 2:tcp + 4], "big"),
        "sequence": int.from_bytes(frame[tcp + 4:tcp + 8], "big"),
        "acknowledgement": int.from_bytes(frame[tcp + 8:tcp + 12], "big"),
        "flags": frame[tcp + 13],
        "window": int.from_bytes(frame[tcp + 14:tcp + 16], "big"),
        "payload": bytes(frame[tcp + hdr:tcp + tcp_len]),
    }


def tcp_checksum_valid(frame: bytes) -> bool:
    view = tcp_view(frame)
    if view is None:
        return False
    ip, _, tcp, tcp_len, _ = view
    pseudo = frame[ip + 12:ip + 20] + b"\x00\x06" + tcp_len.to_bytes(2, "big")
    return checksum(pseudo + frame[tcp:tcp + tcp_len]) == 0


def rewrite(frame: bytes, *, source_port: int | None = None,
            sequence: int | None = None, acknowledgement: int | None = None,
            flags: int | None = None) -> bytes:
    changed = bytearray(frame)
    view = tcp_view(changed)
    if view is None:
        raise ValueError("cannot rewrite non-TCP frame")
    tcp = view[2]
    if source_port is not None:
        changed[tcp:tcp + 2] = source_port.to_bytes(2, "big")
    if sequence is not None:
        changed[tcp + 4:tcp + 8] = (sequence & 0xFFFFFFFF).to_bytes(4, "big")
    if acknowledgement is not None:
        changed[tcp + 8:tcp + 12] = (acknowledgement & 0xFFFFFFFF).to_bytes(4, "big")
    if flags is not None:
        changed[tcp + 13] = flags
    ip, _, tcp, tcp_len, _ = view
    changed[tcp + 16:tcp + 18] = b"\x00\x00"
    pseudo = bytes(changed[ip + 12:ip + 20]) + b"\x00\x06" + tcp_len.to_bytes(2, "big")
    value = checksum(pseudo + bytes(changed[tcp:tcp + tcp_len]))
    changed[tcp + 16:tcp + 18] = value.to_bytes(2, "big")
    return bytes(changed)


def advance_data_sequence_one_byte(frame: bytes) -> bytes:
    changed = bytearray(frame)
    view = tcp_view(changed)
    if view is None:
        raise ValueError("cannot create an out-of-order segment from non-TCP data")
    ip, ihl, tcp, tcp_len, hdr_len = view
    payload_start = tcp + hdr_len
    payload_end = tcp + tcp_len
    payload = bytes(changed[payload_start:payload_end])
    if len(payload) < 2:
        raise ValueError("out-of-order overlap probe requires at least two payload bytes")
    sequence = int.from_bytes(changed[tcp + 4:tcp + 8], "big")
    changed[tcp + 4:tcp + 8] = ((sequence + 1) & 0xFFFFFFFF).to_bytes(4, "big")
    changed[payload_start:payload_end - 1] = payload[1:]
    ip_length = int.from_bytes(changed[ip + 2:ip + 4], "big")
    changed[ip + 2:ip + 4] = (ip_length - 1).to_bytes(2, "big")
    changed[ip + 10:ip + 12] = b"\x00\x00"
    changed[ip + 10:ip + 12] = checksum(bytes(changed[ip:ip + ihl])).to_bytes(2, "big")
    tcp_length = tcp_len - 1
    changed[tcp + 16:tcp + 18] = b"\x00\x00"
    pseudo = (bytes(changed[ip + 12:ip + 20])
              + b"\x00\x06" + tcp_length.to_bytes(2, "big"))
    changed[tcp + 16:tcp + 18] = checksum(
        pseudo + bytes(changed[tcp:tcp + tcp_length])
    ).to_bytes(2, "big")
    result = bytes(changed)
    if not tcp_checksum_valid(result) or checksum(result[ip:ip + ihl]) != 0:
        raise ValueError("generated out-of-order overlap segment failed checksum validation")
    return result


def make_tcp_frame(source_ip: str, destination_ip: str, source_mac: bytes,
                   destination_mac: bytes, source_port: int, destination_port: int,
                   sequence: int, acknowledgement: int, flags: int) -> bytes:
    src = socket.inet_aton(source_ip)
    dst = socket.inet_aton(destination_ip)
    tcp = bytearray(20)
    struct.pack_into("!HHII", tcp, 0, source_port, destination_port,
                     sequence & 0xFFFFFFFF, acknowledgement & 0xFFFFFFFF)
    tcp[12] = 5 << 4
    tcp[13] = flags
    struct.pack_into("!H", tcp, 14, 512)
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp))
    struct.pack_into("!H", tcp, 16, checksum(pseudo + tcp))
    ip = bytearray(20)
    ip[0] = 0x45
    struct.pack_into("!H", ip, 2, 40)
    struct.pack_into("!H", ip, 6, 0x4000)
    ip[8] = 64
    ip[9] = 6
    ip[12:16] = src
    ip[16:20] = dst
    struct.pack_into("!H", ip, 10, checksum(ip))
    frame = destination_mac + source_mac + struct.pack("!H", 0x0800) + ip + tcp
    return frame + bytes(max(0, 60 - len(frame)))


class EthernetSwitch:
    """Three-port L2-only frame forwarder with explicit test fault controls."""
    def __init__(self):
        self.listeners = []
        for _ in range(3):
            listener = socket.socket()
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(0.2)
            self.listeners.append(listener)
        self.ports = [item.getsockname()[1] for item in self.listeners]
        self.peers: list[socket.socket | None] = [None, None, None]
        self.send_locks = [threading.Lock() for _ in range(3)]
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.threads = [threading.Thread(target=self._accept, args=(i,), daemon=True)
                        for i in range(3)]
        self.pumps_started = False
        self.events = []
        self.hold_client_sides: set[int] = set()
        self.releasing_client_sides: set[int] = set()
        self.held_client_frames: list[tuple[int, bytes]] = []
        self.hold_server_ips: set[str] = set()
        self.held_server_frames: list[tuple[str, bytes]] = []
        self.held_server_fin_ack_frames: list[tuple[str, bytes]] = []
        self.hold_fin_ack_until_window_ips: set[str] = set()
        self.hold_server_fin_ips: set[str] = set()
        self.held_server_fin_frames: list[tuple[str, bytes]] = []
        self.attack_stream = False
        self.attack_clones_sent = False
        self.drop_sequence: int | None = None
        self.dropped_data = 0
        self.bad_ack_enabled = False
        self.bad_ack_sent = False
        self.server_data_end: dict[tuple[str, int], int] = {}
        self.syn_isn: dict[tuple[str, int], int] = {}
        self.client_isn: dict[tuple[str, int], int] = {}
        self.client_data_end: dict[tuple[str, int], int] = {}
        self.client_receive_state: dict[tuple[str, int], tuple[int, int]] = {}
        for thread in self.threads:
            thread.start()

    def _accept(self, side: int):
        while not self.stop_event.is_set():
            try:
                peer, _ = self.listeners[side].accept()
            except socket.timeout:
                continue
            except OSError:
                return
            peer.settimeout(None)
            with self.lock:
                self.peers[side] = peer
                if all(item is not None for item in self.peers) and not self.pumps_started:
                    self.pumps_started = True
                    for source in range(3):
                        thread = threading.Thread(target=self._pump, args=(source,), daemon=True)
                        self.threads.append(thread)
                        thread.start()
            return

    @staticmethod
    def _read_exact(peer: socket.socket, length: int) -> bytes | None:
        data = bytearray()
        while len(data) < length:
            part = peer.recv(length - len(data))
            if not part:
                return None
            data.extend(part)
        return bytes(data)

    def _pump(self, source: int):
        peer = self.peers[source]
        if peer is None:
            return
        try:
            while not self.stop_event.is_set():
                prefix = self._read_exact(peer, 4)
                if prefix is None:
                    return
                size = struct.unpack("!I", prefix)[0]
                if not 14 <= size <= 1518:
                    raise RuntimeError(f"invalid Ethernet frame length {size}")
                frame = self._read_exact(peer, size)
                if frame is None:
                    return
                meta = metadata(frame)
                release_fins = []
                hold_frame = False
                client_ack = (
                    source in (1, 2) and meta is not None
                    and not meta["payload"] and meta["flags"] & 0x10 != 0
                )
                if meta is not None:
                    with self.lock:
                        if (meta["payload"]
                                and source in (self.hold_client_sides
                                               | self.releasing_client_sides)):
                            self.held_client_frames.append((source, frame))
                            hold_frame = True
                        if source == 0 and meta["destination_ip"] in self.hold_server_ips:
                            if meta["payload"]:
                                self.held_server_frames.append((meta["destination_ip"], frame))
                                hold_frame = True
                                if meta["destination_ip"] == CLIENT_B_IP:
                                    release_fins = self._release_held_server_fin_locked(CLIENT_A_IP)
                            elif self._is_client_fin_ack(meta):
                                self.held_server_fin_ack_frames.append(
                                    (meta["destination_ip"], frame)
                                )
                                hold_frame = True
                        elif (source == 0 and self._is_client_fin_ack(meta)
                              and meta["destination_ip"] in self.hold_fin_ack_until_window_ips):
                            if self._client_accepts_server_sequence_locked(meta):
                                self.hold_fin_ack_until_window_ips.discard(meta["destination_ip"])
                            else:
                                self.held_server_fin_ack_frames.append(
                                    (meta["destination_ip"], frame)
                                )
                                hold_frame = True
                        elif (source == 0 and meta["flags"] & 0x01
                              and meta["destination_ip"] in self.hold_server_fin_ips):
                            if any(ip == CLIENT_B_IP for ip, _ in self.held_server_frames):
                                self.hold_server_fin_ips.discard(meta["destination_ip"])
                            else:
                                self.held_server_fin_frames.append(
                                    (meta["destination_ip"], frame)
                                )
                                hold_frame = True
                for _, fin in release_fins:
                    self._route(0, fin)
                if hold_frame:
                    continue
                self._route(source, frame)
                if client_ack:
                    self._release_window_eligible_fin_acks(
                        meta["source_ip"], meta["destination_port"]
                    )
        except (OSError, RuntimeError):
            if not self.stop_event.is_set():
                raise

    def _is_client_fin_ack(self, meta) -> bool:
        client_end = self.client_data_end.get(
            (meta["destination_ip"], meta["destination_port"])
        )
        return (
            client_end is not None
            and not meta["payload"]
            and meta["flags"] & 0x10 != 0
            and meta["acknowledgement"] == ((client_end + 1) & 0xFFFFFFFF)
        )

    def _client_accepts_server_sequence_locked(self, meta) -> bool:
        receive_state = self.client_receive_state.get(
            (meta["destination_ip"], meta["source_port"])
        )
        if receive_state is None:
            return False
        acknowledgement, window = receive_state
        distance = (meta["sequence"] - acknowledgement) & 0xFFFFFFFF
        if window == 0:
            return distance == 0
        return distance < window

    def _release_window_eligible_fin_acks(self, client_ip: str, server_port: int):
        with self.lock:
            ready = []
            retained = []
            for ip, frame in self.held_server_fin_ack_frames:
                meta = metadata(frame)
                if (ip == client_ip and meta is not None
                        and meta["source_port"] == server_port
                        and self._client_accepts_server_sequence_locked(meta)):
                    ready.append((ip, frame))
                else:
                    retained.append((ip, frame))
            self.held_server_fin_ack_frames = retained
            if ready:
                self.hold_fin_ack_until_window_ips.discard(client_ip)
        for _, frame in ready:
            self._route(0, frame)

    def _release_held_server_fin_locked(self, destination_ip: str):
        if not any(ip == CLIENT_B_IP for ip, _ in self.held_server_frames):
            return []
        self.hold_server_fin_ips.discard(destination_ip)
        ready = [
            (ip, frame) for ip, frame in self.held_server_fin_frames
            if ip == destination_ip
        ]
        self.held_server_fin_frames = [
            item for item in self.held_server_fin_frames if item[0] != destination_ip
        ]
        return ready

    def _record(self, source: int, frame: bytes, *, forwarded: bool, injected: bool = False):
        meta = metadata(frame)
        if meta is None:
            return
        with self.lock:
            self.events.append({"source_side": source, "forwarded": forwarded,
                                "injected": injected,
                                "tcp_checksum_valid": tcp_checksum_valid(frame), **meta})

    def _forward(self, source: int, frame: bytes, *, injected: bool = False):
        self._record(source, frame, forwarded=True, injected=injected)
        meta = metadata(frame)
        packet = struct.pack("!I", len(frame)) + frame
        known_mac_sides = {
            SERVER_MAC: 0,
            CLIENT_A_MAC: 1,
            CLIENT_B_MAC: 2,
        }
        destination_side = known_mac_sides.get(frame[:6])
        if frame[0] & 1 or destination_side is None:
            destinations = [side for side in range(3) if side != source]
        elif destination_side == source:
            destinations = []
        else:
            destinations = [destination_side]
        for destination in destinations:
            target = self.peers[destination]
            if target is None:
                continue
            with self.send_locks[destination]:
                target.sendall(packet)

    def _route(self, source: int, frame: bytes, *, injected: bool = False):
        meta = metadata(frame)
        if meta is None:
            self._forward(source, frame, injected=injected)
            return
        with self.lock:
            if source in (1, 2) and meta["payload"] and not injected:
                key = (meta["source_ip"], meta["source_port"])
                end = (meta["sequence"] + len(meta["payload"])) & 0xFFFFFFFF
                previous = self.client_data_end.get(key)
                advance = 0 if previous is None else (end - previous) & 0xFFFFFFFF
                if previous is None or (0 < advance < (1 << 31)):
                    self.client_data_end[key] = end
            if source in (1, 2) and not injected and meta["flags"] & 0x10:
                self.client_receive_state[(meta["source_ip"], meta["destination_port"])] = (
                    meta["acknowledgement"], meta["window"],
                )
            if source in (1, 2) and meta["flags"] & 0x02 and not meta["flags"] & 0x10:
                self.client_isn[(meta["source_ip"], meta["source_port"])] = meta["sequence"]
            if source == 0 and meta["flags"] & 0x12 == 0x12:
                self.syn_isn[(meta["destination_ip"], meta["destination_port"])] = meta["sequence"]
            if source == 0 and meta["payload"]:
                key = (meta["destination_ip"], meta["destination_port"])
                self.server_data_end[key] = (meta["sequence"] + len(meta["payload"])) & 0xFFFFFFFF

            if (self.attack_stream and source == 1 and meta["payload"]
                    and not self.attack_clones_sent):
                self.attack_clones_sent = True
                self.drop_sequence = (meta["sequence"] + 128) & 0xFFFFFFFF
                wrong_tuple = rewrite(frame, source_port=(meta["source_port"] + 1000) & 0xFFFF)
                gap_tail = advance_data_sequence_one_byte(frame)
                self._forward(source, wrong_tuple, injected=True)
                self._forward(source, gap_tail, injected=True)

            if (source == 1 and meta["payload"] and self.drop_sequence is not None
                    and meta["sequence"] == self.drop_sequence and self.dropped_data == 0):
                self.dropped_data += 1
                self._record(source, frame, forwarded=False)
                return

            if (self.bad_ack_enabled and source == 1 and not meta["payload"]
                    and meta["flags"] & 0x10 and not meta["flags"] & 0x05
                    and not self.bad_ack_sent):
                key = (CLIENT_A_IP, meta["source_port"])
                end = self.server_data_end.get(key)
                server_isn = self.syn_isn.get(key)
                if end is not None and server_isn is not None:
                    first_data_ack = (server_isn + 1) & 0xFFFFFFFF
                    acknowledged = (meta["acknowledgement"] - first_data_ack) & 0xFFFFFFFF
                    sent = (end - first_data_ack) & 0xFFFFFFFF
                    if 0 < acknowledged <= sent:
                        self.bad_ack_sent = True
                        # Probe the first real response ACK while data is in flight.
                        # The 4 KiB jump exceeds this bounded 512-byte stream and
                        # the sender's 1,024-byte maximum flight, even with a FIN.
                        invalid_ack = rewrite(
                            frame, acknowledgement=meta["acknowledgement"] + 0x1000
                        )
                        self._forward(source, invalid_ack, injected=True)

        self._forward(source, frame, injected=injected)

    def release_client_frames(self, client_side: int | None = None):
        with self.lock:
            active_sides = (
                set(self.hold_client_sides)
                | {side for side, _ in self.held_client_frames}
                if client_side is None else {client_side}
            )
            self.releasing_client_sides.update(active_sides)
        while active_sides:
            with self.lock:
                held = [item for item in self.held_client_frames
                        if item[0] in active_sides]
                self.held_client_frames = [
                    item for item in self.held_client_frames
                    if item[0] not in active_sides
                ]
                if not held:
                    self.releasing_client_sides.difference_update(active_sides)
                    self.hold_client_sides.difference_update(active_sides)
                    return
            for side, frame in held:
                self._route(side, frame)
                # Preserve frame spacing while keeping any retransmission behind
                # the original batch currently being drained.
                time.sleep(0.01)

    def release_server_ip(self, destination_ip: str):
        with self.lock:
            self.hold_server_ips.discard(destination_ip)
            self.hold_server_fin_ips.discard(destination_ip)
            ready = [(ip, frame) for ip, frame in self.held_server_frames if ip == destination_ip]
            self.held_server_frames = [item for item in self.held_server_frames if item[0] != destination_ip]
            fins = [
                (ip, frame) for ip, frame in self.held_server_fin_frames
                if ip == destination_ip
            ]
            self.held_server_fin_frames = [
                item for item in self.held_server_fin_frames if item[0] != destination_ip
            ]
        for _, frame in ready:
            self._route(0, frame)
        for _, frame in fins:
            self._route(0, frame)

    def inject_third_syn(self, server_port: int):
        frame = make_tcp_frame(
            CLIENT_B_IP, SERVER_IP, CLIENT_B_MAC, SERVER_MAC,
            THIRD_PROBE_PORT, server_port, THIRD_PROBE_SEQUENCE, 0, 0x02,
        )
        self._forward(2, frame, injected=True)

    def wait_backlog_reset(self, server_port: int, timeout: float = 5):
        expected_ack = (THIRD_PROBE_SEQUENCE + 1) & 0xFFFFFFFF
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                reset = next((event for event in self.events
                              if event["source_ip"] == SERVER_IP
                              and event["destination_ip"] == CLIENT_B_IP
                              and event["source_port"] == server_port
                              and event["destination_port"] == THIRD_PROBE_PORT
                              and event["flags"] & 0x14 == 0x14
                              and event["acknowledgement"] == expected_ack
                              and not event["injected"]), None)
            if reset is not None:
                return reset
            time.sleep(0.02)
        raise TimeoutError("server did not emit the expected RST/ACK for a full listener")

    def wait_held(self, *, client_count: int = 0, client_sides: set[int] | None = None,
                  server_ips: set[str] | None = None, fin_ack_ips: set[str] | None = None,
                  timeout: float = 20):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                held_sides = {side for side, _ in self.held_client_frames}
                clients_ready = (len(self.held_client_frames) >= client_count
                                 and (not client_sides or client_sides.issubset(held_sides)))
                destinations = {ip for ip, _ in self.held_server_frames}
                fin_ack_destinations = {ip for ip, _ in self.held_server_fin_ack_frames}
                servers_ready = (
                    (not server_ips or server_ips.issubset(destinations))
                    and (not fin_ack_ips or fin_ack_ips.issubset(fin_ack_destinations))
                )
            if clients_ready and servers_ready:
                return
            time.sleep(0.02)
        with self.lock:
            raise TimeoutError(
                f"relay hold timeout: client_frames={len(self.held_client_frames)} "
                f"server_ips={[ip for ip, _ in self.held_server_frames]} "
                f"server_fin_ack_ips={[ip for ip, _ in self.held_server_fin_ack_frames]}"
            )

    def release_rst_from_client_a(self):
        with self.lock:
            item = next(((side, frame) for side, frame in self.held_client_frames
                         if side == 1 and (metadata(frame) or {}).get("payload")), None)
            if item is None:
                raise RuntimeError("no held client-A payload frame to convert to RST")
            self.held_client_frames.remove(item)
            self.hold_client_sides.discard(1)
            meta = metadata(item[1])
            server_isn = self.syn_isn.get((CLIENT_A_IP, meta["source_port"]))
            if server_isn is None:
                raise RuntimeError("missing server SYN-ACK sequence for client A")
            client_expected = meta["sequence"]
        reset = rewrite(item[1], flags=(meta["flags"] | 0x04))
        self._forward(1, reset, injected=True)
        reply = make_tcp_frame(
            SERVER_IP, CLIENT_A_IP, SERVER_MAC, CLIENT_A_MAC,
            meta["destination_port"], meta["source_port"],
            server_isn + 1, client_expected, 0x14,
        )
        self._forward(0, reply, injected=True)

    def release_remaining_client_frames(self):
        with self.lock:
            held = list(self.held_client_frames)
            self.held_client_frames.clear()
            self.hold_client_sides.clear()
        for side, frame in held:
            self._route(side, frame)

    def close(self):
        self.stop_event.set()
        for listener in self.listeners:
            try:
                listener.close()
            except OSError:
                pass
        for peer in self.peers:
            if peer is not None:
                try:
                    peer.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    peer.close()
                except OSError:
                    pass


def patterned(byte: int, count: int = 512) -> str:
    return (bytes((byte,)) * count).decode("ascii")


def wait_marker(node, marker: bytes, cursor: int, seconds: float = 30):
    return shell.wait_for(node[0], node[2], marker, cursor, seconds)


def wait_two_markers(node, marker: bytes, cursor: int, seconds: float = 40):
    cursor, first_output = wait_marker(node, marker, cursor, seconds)
    cursor, second_output = wait_marker(node, marker, cursor, seconds)
    return cursor, first_output + second_output


def launch_three(cases: Path, relay: EthernetSwitch):
    nodes = []
    configs = [
        ("server", 2, 0),
        ("client-a", 1, 1),
        ("client-b", 3, 2),
    ]
    for name, suffix, side in configs:
        disk = cases / f"{name}-fat16.img"
        image = cases / f"{name}-boot.img"
        shutil.copyfile(DISK, disk)
        shutil.copyfile(IMAGE, image)
        nodes.append(shell.launch(
            cases / f"{name}.serial", cases / f"{name}.qmp", disk, image,
            ["-netdev", f"socket,id=net0,connect=127.0.0.1:{relay.ports[side]}",
             "-device", f"e1000,netdev=net0,mac=52:54:00:12:34:{suffix:02x}"],
        ))
    for proc, qmp, _ in nodes:
        shell.qmp_call(qmp, "cont")
    cursors = [shell.wait_shell(node[0], node[2]) for node in nodes]
    return nodes, cursors


def audit_stream(relay: EthernetSwitch, source_ip: str, destination_ip: str,
                 port: int, expected: bytes):
    with relay.lock:
        events = list(relay.events)
    selected = [event for event in events
                if event["source_ip"] == source_ip
                and event["destination_ip"] == destination_ip
                and (event["source_port"] == port if source_ip == SERVER_IP
                     else event["destination_port"] == port)
                and event["payload"] and event["forwarded"] and not event["injected"]]
    unique = []
    seen = set()
    for event in selected:
        if event["sequence"] not in seen:
            seen.add(event["sequence"])
            unique.append(event)
    if not unique or any(len(item["payload"]) > 64 for item in unique):
        raise RuntimeError("stream missing or exceeded the 64-byte MSS")
    if source_ip == SERVER_IP:
        initial_sequence = relay.syn_isn.get(
            (destination_ip, unique[0]["destination_port"]),
        )
    else:
        initial_sequence = relay.client_isn.get(
            (source_ip, unique[0]["source_port"]),
        )
    if initial_sequence is None:
        raise RuntimeError("stream audit lacks the connection's initial sequence number")
    stream_start = (initial_sequence + 1) & 0xFFFFFFFF
    unique.sort(key=lambda item: (item["sequence"] - stream_start) & 0xFFFFFFFF)
    actual = b"".join(event["payload"] for event in unique)
    if actual != expected:
        raise RuntimeError(
            f"stream {source_ip}->{destination_ip}:{port} mismatch {len(actual)} != {len(expected)}"
        )
    seq = stream_start
    boundaries = []
    for item in unique:
        if item["sequence"] != seq:
            raise RuntimeError(
                "stream sequence boundaries were not contiguous after ordering by sequence space"
            )
        seq = (seq + len(item["payload"])) & 0xFFFFFFFF
        boundaries.append((seq - stream_start) & 0xFFFFFFFF)
    receiver_acks = [event for event in events
                     if event["source_ip"] == destination_ip
                     and event["destination_ip"] == source_ip
                     and (event["source_port"] == port if destination_ip == SERVER_IP
                          else event["destination_port"] == port)
                     and event["flags"] & 0x10]
    ack_offsets = [((event["acknowledgement"] - stream_start) & 0xFFFFFFFF)
                   for event in receiver_acks]
    ack_offsets = [offset for offset in ack_offsets if offset <= len(expected) + 1]
    final_fin_consumed = bool(unique[-1]["flags"] & 0x01)
    required_ack = len(expected) + int(final_fin_consumed)
    if required_ack not in ack_offsets:
        raise RuntimeError(
            f"receiver did not cumulatively ACK the complete stream through offset {required_ack}"
        )
    highest_acknowledged = max(ack_offsets, default=0)
    uncovered = [boundary for boundary in boundaries if boundary > highest_acknowledged]
    if uncovered:
        raise RuntimeError(f"cumulative ACK did not cover sequence boundaries: {uncovered}")
    return [len(item["payload"]) for item in unique]


def assert_single_fast_retransmission(relay: EthernetSwitch, port: int,
                                      expected: bytes, missing_offset: int):
    with relay.lock:
        events = list(relay.events)
    data = [(index, event) for index, event in enumerate(events)
            if event["source_ip"] == CLIENT_A_IP
            and event["destination_ip"] == SERVER_IP
            and event["destination_port"] == port
            and event["payload"] and not event["injected"]]
    dropped = [event for _, event in data if not event["forwarded"]]
    if len(dropped) != 1:
        raise RuntimeError(
            f"three-guest fast-retransmit case dropped {len(dropped)} client-A data segments; expected one"
        )
    first_sequence = data[0][1]["sequence"]
    missing_sequence = (first_sequence + missing_offset) & 0xFFFFFFFF
    if dropped[0]["sequence"] != missing_sequence:
        raise RuntimeError(
            f"three-guest relay dropped sequence {dropped[0]['sequence']}, expected {missing_sequence}"
        )

    expected_sequences = [
        (first_sequence + offset) & 0xFFFFFFFF
        for offset in range(0, len(expected), 64)
    ]
    counts = {}
    payloads = {}
    for _, event in data:
        sequence = event["sequence"]
        counts[sequence] = counts.get(sequence, 0) + 1
        previous = payloads.setdefault(sequence, event["payload"])
        if previous != event["payload"]:
            raise RuntimeError("three-guest retransmission changed payload bytes")
        if not event["tcp_checksum_valid"]:
            raise RuntimeError("three-guest client data frame had an invalid TCP checksum")
    expected_counts = {sequence: (2 if sequence == missing_sequence else 1)
                       for sequence in expected_sequences}
    if counts != expected_counts:
        raise RuntimeError(
            f"three-guest fast retransmit did not resend only the single lost segment: "
            f"observed {counts}, expected {expected_counts}"
        )
    if b"".join(payloads[sequence] for sequence in expected_sequences) != expected:
        raise RuntimeError("three-guest retransmitted frames did not preserve the exact byte stream")

    retransmission_index, _ = next(
        (index, event) for index, event in data
        if event["sequence"] == missing_sequence and event["forwarded"]
    )
    duplicate_acks = [
        (index, event) for index, event in enumerate(events)
        if event["source_ip"] == SERVER_IP
        and event["destination_ip"] == CLIENT_A_IP
        and event["source_port"] == port
        and event["destination_port"] == data[0][1]["source_port"]
        and event["flags"] == 0x10 and not event["payload"]
        and event["acknowledgement"] == missing_sequence
        and event["forwarded"] and not event["injected"]
        and index < retransmission_index
    ]
    if len(duplicate_acks) < 3:
        raise RuntimeError(
            f"three-guest fast retransmission followed only {len(duplicate_acks)} "
            "forwarded pure duplicate ACKs"
        )
    if len({event["window"] for _, event in duplicate_acks}) != 1:
        raise RuntimeError("three-guest qualifying duplicate ACKs changed the advertised window")


def primary_two_peer_case(nodes, cursors, relay: EthernetSwitch):
    server, client_a, client_b = nodes
    c_server, c_a, c_b = cursors
    port = 8080
    payload_a = patterned(ord("a")).encode()
    payload_b = patterned(ord("b")).encode()
    relay.hold_client_sides = {1, 2}
    relay.hold_server_ips = {CLIENT_B_IP}
    relay.hold_fin_ack_until_window_ips = {CLIENT_A_IP, CLIENT_B_IP}
    relay.hold_server_fin_ips = {CLIENT_A_IP}
    relay.attack_stream = True
    relay.bad_ack_enabled = True

    shell.type_text(server[1], f"tcp-serve {port} 2\n")
    c_server, listen = wait_marker(server, b"NORTHSTAR_NET_TCP_LISTEN", c_server, 15)
    shell.assert_contains(listen, b"max_connections=2 requested_peers=2", "two-slot OS_ROOT listener")
    shell.type_text(client_a[1], f"tcp-echo {SERVER_IP} {port} {payload_a.decode()}")
    shell.type_text(client_b[1], f"tcp-echo {SERVER_IP} {port} {payload_b.decode()}")
    shell.type_text(client_a[1], "\n")
    c_server, _ = wait_marker(
        server, b"NORTHSTAR_NET_TCP_SERVER_CONNECTED state=established", c_server, 20,
    )
    shell.type_text(client_b[1], "\n")
    c_server, _ = wait_marker(
        server, b"NORTHSTAR_NET_TCP_SERVER_CONNECTED state=established", c_server, 20,
    )
    relay.wait_held(client_count=16, client_sides={1, 2})

    # The two real OS clients occupy both slots; a separate raw SYN probe from
    # this L2-only switch verifies that the fixed backlog rejects a third tuple.
    relay.inject_third_syn(port)
    c_server, full_output = wait_marker(
        server, b"NORTHSTAR_NET_TCP_SERVER_REJECT reason=backlog_full", c_server, 15,
    )
    shell.assert_contains(full_output, b"reason=backlog_full",
                          "third SYN probe was reset while both Northstar peer slots were occupied")
    relay.wait_backlog_reset(port)

    # Both peers occupy server slots, but keep B's flight queued until A's
    # deliberately lost segment has proven the real duplicate-ACK recovery path.
    relay.release_client_frames(client_side=1)
    c_a, fast_retransmit_output = wait_marker(
        client_a, b"NORTHSTAR_NET_TCP_FAST_RETRANSMIT segment=oldest_unacknowledged",
        c_a, 30,
    )
    if b"NORTHSTAR_NET_TCP_RETRANSMIT retry=" in fast_retransmit_output:
        raise RuntimeError("client A used an RTO retry before the required fast retransmit")
    relay.release_client_frames(client_side=2)
    rx_start_cursor = c_server
    c_server, server_after_a = wait_marker(
        server, b"NORTHSTAR_NET_TCP_SERVER_SUCCESS bytes=512", c_server, 30,
    )
    shell.assert_contains(server_after_a, b"close=fin_ack_fin_ack",
                          "peer A completed the FIN exchange without waiting for peer B")
    shell.assert_contains(server_after_a, f"peer={CLIENT_A_IP}".encode(),
                          "the first completed server stream belongs to peer A")
    c_a, output_a = wait_marker(
        client_a, b"TCP echo verified and connection closed", c_a, 30,
    )
    c_a, output_a = wait_marker(client_a, b"northstar# ", c_a, 15)
    if b"TCP echo verified and connection closed" in shell.serial_bytes(client_b[2])[c_b:]:
        raise RuntimeError("peer B closed before its held response was released")

    try:
        # Peer B's response stays held so A's FIN close and B's slot remain
        # independently observable while the second stream is in flight.
        c_server, output_server = wait_two_markers(
            server, b"NORTHSTAR_NET_TCP_SERVER_RX bytes=512", rx_start_cursor, 600,
        )
    except TimeoutError:
        for label, node in (("SERVER", server), ("CLIENT_A", client_a), ("CLIENT_B", client_b)):
            print(f"THREE_GUEST_{label}_SERIAL_TAIL={shell.serial_bytes(node[2])[-1600:]!r}")
        with relay.lock:
            b_data = [event for event in relay.events
                      if event["source_ip"] == CLIENT_B_IP
                      and event["destination_ip"] == SERVER_IP
                      and event["payload"]]
            b_acks = [event for event in relay.events
                      if event["source_ip"] == SERVER_IP
                      and event["destination_ip"] == CLIENT_B_IP
                      and event["flags"] & 0x10]
        print("THREE_GUEST_CLIENT_B_DATA_EVENTS=" + repr([
            (event["sequence"], len(event["payload"]), event["flags"],
             event["forwarded"], event["injected"])
            for event in b_data
        ]))
        print("THREE_GUEST_CLIENT_B_ACK_EVENTS=" + repr([
            (event["acknowledgement"], event["window"], len(event["payload"]),
             event["forwarded"], event["injected"])
            for event in b_acks
        ]))
        raise
    relay.wait_held(
        server_ips={CLIENT_B_IP},
        fin_ack_ips={CLIENT_B_IP},
        timeout=20,
    )

    with relay.lock:
        if not any(ip == CLIENT_B_IP for ip, _ in relay.held_server_frames):
            raise RuntimeError("peer B response was not held after peer A closed")
    relay.release_server_ip(CLIENT_B_IP)
    c_b, output_b = wait_marker(
        client_b, b"TCP echo verified and connection closed", c_b, 150,
    )
    c_b, output_b = wait_marker(client_b, b"northstar# ", c_b, 15)
    c_server, output_server = wait_marker(
        server, b"NORTHSTAR_NET_TCP_SERVER_SUCCESS bytes=512", c_server, 60,
    )
    shell.assert_contains(output_server, f"peer={CLIENT_B_IP}".encode(),
                          "the second completed server stream belongs to peer B")
    c_server, output_server = wait_marker(server, b"northstar# ", c_server, 15)

    for output, payload, label in ((output_a, payload_a, "peer A"),
                                   (output_b, payload_b, "peer B")):
        shell.assert_contains(output, b"NORTHSTAR_NET_TCP_RX bytes=512 checksum=valid sequence=contiguous",
                              f"{label} exact echoed stream validation")
        shell.assert_contains(output, b"TCP echo response: " + payload,
                              f"{label} received its own distinct payload")
    client_a_segments = audit_stream(relay, CLIENT_A_IP, SERVER_IP, port, payload_a)
    client_b_segments = audit_stream(relay, CLIENT_B_IP, SERVER_IP, port, payload_b)
    echo_a_segments = audit_stream(relay, SERVER_IP, CLIENT_A_IP, port, payload_a)
    echo_b_segments = audit_stream(relay, SERVER_IP, CLIENT_B_IP, port, payload_b)
    if relay.dropped_data != 1:
        raise RuntimeError(f"expected exactly one client-A dropped segment, got {relay.dropped_data}")
    complete_output_a = output_a
    shell.assert_contains(
        complete_output_a, b"NORTHSTAR_NET_TCP_FAST_RETRANSMIT segment=oldest_unacknowledged",
        "client A fast-retransmitted its deliberately lost segment",
    )
    if complete_output_a.count(b"NORTHSTAR_NET_TCP_FAST_RETRANSMIT") != 1:
        raise RuntimeError("client A fast-retransmitted more than once for its single lost segment")
    if b"NORTHSTAR_NET_TCP_RETRANSMIT retry=" in complete_output_a:
        raise RuntimeError("client A used an RTO retry despite qualifying duplicate ACKs")
    assert_single_fast_retransmission(relay, port, payload_a, missing_offset=128)
    shell.assert_contains(
        output_server, b"NORTHSTAR_NET_TCP_REASSEMBLY action=buffered",
        "server buffered the valid out-of-order tail",
    )
    shell.assert_contains(
        output_server, b"NORTHSTAR_NET_TCP_REASSEMBLY action=overlap duplicate=63 conflicting=0",
        "server filled the gap with the original matching bytes",
    )
    shell.assert_contains(output_server, b"reason=acknowledgement", "server rejected wrong-ACK probe")
    shell.assert_contains(output_server, b"reason=connection_tuple", "server rejected wrong-tuple probe")
    shell.assert_contains(full_output, b"reason=backlog_full", "third connection was rejected at capacity")
    shell.assert_contains(server_after_a, b"close=fin_ack_fin_ack", "peer A completed FIN while peer B stayed open")
    if not relay.bad_ack_sent:
        raise RuntimeError("wrong-ACK probe did not reach the active peer tuple")
    print(
        "PASS: three Northstar QEMU guests; two simultaneous distinct 512-byte streams "
        f"client_segments={client_a_segments}/{client_b_segments} "
        f"echo_segments={echo_a_segments}/{echo_b_segments}; loss/retransmit, valid out-of-order reassembly, wrong tuple/ACK, "
        "backlog-full third SYN and independent FIN close verified"
    )
    print("PASS: L2-only test switch transparently forwarded/injected controlled frames; it did not route or terminate TCP")
    return c_server, c_a, c_b


def rst_and_reuse_case(nodes, cursors, relay: EthernetSwitch):
    server, client_a, client_b = nodes
    c_server, c_a, c_b = cursors
    port = 8089
    relay.hold_client_sides = {1, 2}
    relay.attack_stream = False
    relay.bad_ack_enabled = False
    shell.type_text(server[1], f"tcp-serve {port} 2\n")
    c_server, _ = wait_marker(server, b"NORTHSTAR_NET_TCP_LISTEN", c_server, 15)
    shell.type_text(client_a[1], f"tcp-echo {SERVER_IP} {port} {patterned(ord('r'), 128)}")
    shell.type_text(client_b[1], f"tcp-echo {SERVER_IP} {port} {patterned(ord('h'), 128)}")
    shell.type_text(client_a[1], "\n")
    c_server, _ = wait_marker(server, b"NORTHSTAR_NET_TCP_SERVER_CONNECTED state=established", c_server, 20)
    shell.type_text(client_b[1], "\n")
    c_server, _ = wait_marker(server, b"NORTHSTAR_NET_TCP_SERVER_CONNECTED state=established", c_server, 20)
    relay.wait_held(client_count=2, client_sides={1, 2})

    # Inject a sequence-valid RST for A at both ends of its connection. B remains
    # established with its first data segment held, so its slot must stay healthy.
    relay.release_rst_from_client_a()
    c_server, reset_slot = wait_marker(
        server, b"NORTHSTAR_NET_TCP_SERVER_SLOT_END", c_server, 20,
    )
    shell.assert_contains(reset_slot, b"reason=reset", "server isolated a peer RST to its own slot")
    c_a, reset_output = wait_marker(client_a, b"error: TCP peer reset the connection", c_a, 20)
    c_a, _ = wait_marker(client_a, b"northstar# ", c_a, 15)
    relay.release_remaining_client_frames()
    c_b, output_b = wait_marker(client_b, b"TCP echo verified and connection closed", c_b, 100)
    c_b, output_b = wait_marker(client_b, b"northstar# ", c_b, 15)
    c_server, success_b = wait_marker(server, b"NORTHSTAR_NET_TCP_SERVER_SUCCESS bytes=128", c_server, 40)
    shell.assert_contains(output_b, b"TCP echo response: " + patterned(ord("h"), 128).encode(),
                          "healthy peer B completed after peer A reset")

    # Reuse the released slot for a fresh peer; the listener is still serving its
    # second requested successful peer.
    replacement = patterned(ord("s"), 192)
    shell.type_text(client_a[1], f"tcp-echo {SERVER_IP} {port} {replacement}\n")
    c_a, replacement_output = wait_marker(
        client_a, b"TCP echo verified and connection closed", c_a, 100,
    )
    c_a, replacement_output = wait_marker(client_a, b"northstar# ", c_a, 15)
    c_server, output_server = wait_marker(server, b"NORTHSTAR_NET_TCP_SERVER_SUCCESS bytes=192", c_server, 40)
    c_server, output_server = wait_marker(server, b"northstar# ", c_server, 15)
    shell.assert_contains(reset_output, b"NORTHSTAR_NET_TCP_FAILURE phase=", "RST peer exited its client syscall")
    shell.assert_contains(success_b, b"peer=192.0.2.3", "other slot remained attached to peer B")
    shell.assert_contains(replacement_output, b"TCP echo response: " + replacement.encode(),
                          "reused slot returned the replacement peer's exact bytes")
    print("PASS: sequence-valid RST cleared only peer A; peer B completed FIN close, then the freed slot served a replacement connection")
    return c_server, c_a, c_b


def idle_timeout_and_reuse_case(nodes, cursors, relay: EthernetSwitch):
    server, client_a, client_b = nodes
    c_server, c_a, c_b = cursors
    port = 8090
    relay.hold_client_sides = {1}
    relay.attack_stream = False
    relay.bad_ack_enabled = False
    shell.type_text(server[1], f"tcp-serve {port}\n")
    c_server, _ = wait_marker(server, b"NORTHSTAR_NET_TCP_LISTEN", c_server, 15)
    shell.type_text(client_a[1], f"tcp-echo {SERVER_IP} {port} idle-held-data\n")
    c_server, _ = wait_marker(server, b"NORTHSTAR_NET_TCP_SERVER_CONNECTED state=established", c_server, 20)
    relay.wait_held(client_count=1)
    # The server's monotonic idle timeout is 61 seconds; retain extra QEMU
    # scheduling slack after the preceding multi-guest loss/retransmit workload.
    c_server, timeout_output = wait_marker(
        server, b"NORTHSTAR_NET_TCP_SERVER_SLOT_END", c_server, 180,
    )
    shell.assert_contains(timeout_output, b"reason=timeout", "an idle established slot timed out independently")
    c_a, client_timeout = wait_marker(
        client_a, b"error: TCP peer timed out or did not complete the bounded exchange", c_a, 5,
    )
    c_a, _ = wait_marker(client_a, b"northstar# ", c_a, 5)
    shell.assert_contains(client_timeout, b"bounded exchange", "client's bounded send timed out while data was held")
    with relay.lock:
        stale_segment = next((metadata(frame) for side, frame in relay.held_client_frames
                              if side == 1), None)
    if stale_segment is None:
        raise RuntimeError("idle-timeout scenario lost the held client segment")
    server_isn = relay.syn_isn.get((CLIENT_A_IP, stale_segment["source_port"]))
    if server_isn is None:
        raise RuntimeError("idle-timeout scenario lacks the server SYN-ACK sequence")
    expected_reset_sequence = (server_isn + 1) & 0xFFFFFFFF
    relay.release_remaining_client_frames()
    deadline = time.monotonic() + 5
    stale_reset = None
    while time.monotonic() < deadline:
        with relay.lock:
            stale_reset = next((event for event in relay.events
                                if event["source_side"] == 0 and event["forwarded"]
                                and not event["injected"]
                                and event["source_ip"] == SERVER_IP
                                and event["destination_ip"] == CLIENT_A_IP
                                and event["source_port"] == port
                                and event["destination_port"] == stale_segment["source_port"]
                                and event["sequence"] == expected_reset_sequence
                                and event["acknowledgement"] == 0
                                and event["flags"] == 0x04
                                and not event["payload"]
                                and event["tcp_checksum_valid"]), None)
        if stale_reset is not None:
            break
        time.sleep(0.02)
    if stale_reset is None:
        raise RuntimeError("server did not checksum-validly reset the stale idle-timeout segment")

    reuse = patterned(ord("i"), 96)
    shell.type_text(client_b[1], f"tcp-echo {SERVER_IP} {port} {reuse}\n")
    c_b, output_b = wait_marker(client_b, b"TCP echo verified and connection closed", c_b, 90)
    c_b, output_b = wait_marker(client_b, b"northstar# ", c_b, 15)
    c_server, output_server = wait_marker(server, b"NORTHSTAR_NET_TCP_SERVER_SUCCESS bytes=96", c_server, 40)
    c_server, output_server = wait_marker(server, b"northstar# ", c_server, 15)
    shell.assert_contains(output_b, b"TCP echo response: " + reuse.encode(),
                          "a new peer reused the idle-timeout slot")
    print("PASS: idle peer and client timed out; server emitted a valid RST for stale data and reused the bounded slot")
    return c_server, c_a, c_b


def main():
    for artifact in (IMAGE, DISK):
        if not artifact.is_file():
            raise SystemExit(f"missing default build artifact: {artifact}")
    cases = RUNS / "three-guests"
    cases.mkdir(parents=True, exist_ok=True)
    relay = EthernetSwitch()
    nodes = []
    try:
        nodes, cursors = launch_three(cases, relay)
        for index, expected_ip in ((0, SERVER_IP), (1, CLIENT_A_IP), (2, CLIENT_B_IP)):
            serial = shell.serial_bytes(nodes[index][2])
            if f"ipv4={expected_ip}".encode() not in serial:
                raise RuntimeError(f"guest {index} did not boot with expected test address {expected_ip}")
        # launch_three starts all three real QEMU guests and waits for their shells.
    except Exception:
        shell.stop(nodes)
        relay.close()
        raise
    try:
        cursors = primary_two_peer_case(nodes, cursors, relay)
        cursors = rst_and_reuse_case(nodes, cursors, relay)
        cursors = idle_timeout_and_reuse_case(nodes, cursors, relay)
        print("NORTHSTAR_TCP_THREE_GUEST_QEMU_OK northstar_guests=3 simultaneous_peers=2 distinct_512_byte_streams=1 interleaved_polling=1 loss_retransmit=1 wrong_tuple=1 out_of_order_reassembly=1 wrong_ack=1 third_rejected=1 rst_isolation=1 fin_independence=1 slot_reuse=1 idle_timeout=1 l2_router=0 python_tcp_endpoint=0")
    finally:
        shell.stop(nodes)
        relay.close()


if __name__ == "__main__":
    main()
