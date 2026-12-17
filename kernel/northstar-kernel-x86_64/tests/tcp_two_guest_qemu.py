#!/usr/bin/env python3
"""Exercise Northstar TCP client/server in two QEMU guests over an L2-only relay."""
from __future__ import annotations

import shutil
import socket
import struct
import sys
import threading
from pathlib import Path

TESTS = Path(__file__).resolve().parent
QEMU, BUILD_DIR_S = sys.argv[1:]
BUILD_DIR = Path(BUILD_DIR_S)
IMAGE = BUILD_DIR / "northstar-kernel.img"
DISK = BUILD_DIR / "northstar-fat16-root.img"
RUNS = BUILD_DIR / "tcp-two-guest-qemu"
RUNS.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(TESTS))
sys.argv = [str(TESTS / "root_shell_network_qemu.py"), QEMU, str(BUILD_DIR)]
import root_shell_network_qemu as shell  # noqa: E402


class EthernetRelay:
    """Forward QEMU socket-netdev Ethernet frames; never terminates TCP."""

    def __init__(self):
        self.listeners = []
        for _ in range(2):
            listener = socket.socket()
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(0.2)
            self.listeners.append(listener)
        self.ports = [listener.getsockname()[1] for listener in self.listeners]
        self.peers: list[socket.socket | None] = [None, None]
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.drop_synack_limit = 0
        self.dropped_synacks = 0
        self.corrupt_next_syn_checksum = False
        self.urg_next_syn = False
        self.inject_second_syn = False
        self.server_port = 0
        self.pumps_started = False
        self.threads = [
            threading.Thread(target=self._accept, args=(side,), daemon=True)
            for side in range(2)
        ]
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
                    for direction in range(2):
                        thread = threading.Thread(
                            target=self._pump, args=(direction,), daemon=True,
                        )
                        self.threads.append(thread)
                        thread.start()
            return

    def set_faults(self, *, drop_synacks: int = 0, corrupt_syn: bool = False,
                   urg_syn: bool = False, second_syn: bool = False,
                   server_port: int = 0):
        with self.lock:
            self.drop_synack_limit = drop_synacks
            self.dropped_synacks = 0
            self.corrupt_next_syn_checksum = corrupt_syn
            self.urg_next_syn = urg_syn
            self.inject_second_syn = second_syn
            self.server_port = server_port

    @staticmethod
    def _read_exact(peer: socket.socket, length: int) -> bytes | None:
        result = bytearray()
        while len(result) < length:
            part = peer.recv(length - len(result))
            if not part:
                return None
            result.extend(part)
        return bytes(result)

    @staticmethod
    def _tcp_view(frame: bytes):
        if len(frame) < 54 or frame[12:14] != b"\x08\x00":
            return None
        ip_start = 14
        ihl = (frame[ip_start] & 0x0F) * 4
        tcp_start = ip_start + ihl
        ip_length = int.from_bytes(frame[ip_start + 2:ip_start + 4], "big")
        if (ihl < 20 or ip_length < ihl + 20 or len(frame) < tcp_start + 20
                or frame[ip_start + 9] != 6):
            return None
        tcp_length = ip_length - ihl
        tcp_header_length = (frame[tcp_start + 12] >> 4) * 4
        if tcp_header_length < 20 or tcp_length < tcp_header_length:
            return None
        return ip_start, ihl, tcp_start, tcp_length, tcp_header_length

    @classmethod
    def _is_syn_ack(cls, frame: bytes) -> bool:
        view = cls._tcp_view(frame)
        if view is None:
            return False
        flags = frame[view[2] + 13]
        return flags & 0x12 == 0x12

    @classmethod
    def _is_syn(cls, frame: bytes) -> bool:
        view = cls._tcp_view(frame)
        if view is None:
            return False
        flags = frame[view[2] + 13]
        return flags & 0x02 != 0 and flags & 0x10 == 0

    @classmethod
    def _is_data(cls, frame: bytes) -> bool:
        view = cls._tcp_view(frame)
        return view is not None and view[3] > view[4]

    @staticmethod
    def _checksum(data: bytes) -> int:
        if len(data) & 1:
            data += b"\x00"
        total = sum((data[index] << 8) | data[index + 1]
                    for index in range(0, len(data), 2))
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        return (~total) & 0xFFFF

    @classmethod
    def _refresh_tcp_checksum(cls, frame: bytearray):
        ip_start, ihl, tcp_start, tcp_length, _ = cls._tcp_view(frame)
        frame[tcp_start + 16:tcp_start + 18] = b"\x00\x00"
        pseudo = (bytes(frame[ip_start + 12:ip_start + 20])
                  + b"\x00\x06" + tcp_length.to_bytes(2, "big"))
        checksum = cls._checksum(pseudo + bytes(frame[tcp_start:tcp_start + tcp_length]))
        frame[tcp_start + 16:tcp_start + 18] = checksum.to_bytes(2, "big")

    @classmethod
    def _add_urg(cls, frame: bytes) -> bytes:
        changed = bytearray(frame)
        view = cls._tcp_view(changed)
        changed[view[2] + 13] |= 0x20
        cls._refresh_tcp_checksum(changed)
        return bytes(changed)

    @classmethod
    def _corrupt_tcp_checksum(cls, frame: bytes) -> bytes:
        changed = bytearray(frame)
        view = cls._tcp_view(changed)
        changed[view[2] + 16] ^= 0x01
        return bytes(changed)

    @classmethod
    def _second_connection_syn(cls, server_port: int) -> bytes:
        client_ip = bytes((192, 0, 2, 1))
        server_ip = bytes((192, 0, 2, 2))
        client_mac = bytes.fromhex("525400123401")
        server_mac = bytes.fromhex("525400123402")
        tcp = bytearray(20)
        struct.pack_into("!HHII", tcp, 0, 43210, server_port, 0x12345678, 0)
        tcp[12] = 5 << 4
        tcp[13] = 0x02
        struct.pack_into("!H", tcp, 14, 96)
        pseudo = client_ip + server_ip + struct.pack("!BBH", 0, 6, len(tcp))
        struct.pack_into("!H", tcp, 16, cls._checksum(pseudo + tcp))
        ip = bytearray(20)
        ip[0] = 0x45
        struct.pack_into("!H", ip, 2, len(ip) + len(tcp))
        struct.pack_into("!H", ip, 6, 0x4000)
        ip[8] = 64
        ip[9] = 6
        ip[12:16] = client_ip
        ip[16:20] = server_ip
        struct.pack_into("!H", ip, 10, cls._checksum(ip))
        frame = server_mac + client_mac + struct.pack("!H", 0x0800) + ip + tcp
        return bytes(frame + bytes(max(0, 60 - len(frame))))

    def _pump(self, source_side: int):
        source = self.peers[source_side]
        destination = self.peers[1 - source_side]
        if source is None or destination is None:
            return
        try:
            while not self.stop_event.is_set():
                size_bytes = self._read_exact(source, 4)
                if size_bytes is None:
                    return
                size = struct.unpack("!I", size_bytes)[0]
                if not 14 <= size <= 1518:
                    raise RuntimeError(f"invalid QEMU Ethernet frame size {size}")
                frame = self._read_exact(source, size)
                if frame is None:
                    return
                if source_side == 1 and self._is_syn(frame):
                    with self.lock:
                        corrupt = self.corrupt_next_syn_checksum
                        add_urg = self.urg_next_syn
                        self.corrupt_next_syn_checksum = False
                        self.urg_next_syn = False
                    if corrupt:
                        frame = self._corrupt_tcp_checksum(frame)
                    elif add_urg:
                        frame = self._add_urg(frame)
                if source_side == 1 and self._is_data(frame):
                    with self.lock:
                        inject = self.inject_second_syn
                        self.inject_second_syn = False
                        server_port = self.server_port
                    if inject:
                        second_syn = self._second_connection_syn(server_port)
                        destination.sendall(struct.pack("!I", len(second_syn)) + second_syn)
                if source_side == 0 and self._is_syn_ack(frame):
                    with self.lock:
                        if self.dropped_synacks < self.drop_synack_limit:
                            self.dropped_synacks += 1
                            continue
                destination.sendall(struct.pack("!I", len(frame)) + frame)
        except (OSError, RuntimeError):
            if not self.stop_event.is_set():
                raise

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


def assert_contains(output: bytes, marker: bytes, description: str):
    if marker not in output:
        raise RuntimeError(f"missing {description}: {marker!r}; serial tail={output[-3000:]!r}")


def launch_pair(cases: Path):
    relay = EthernetRelay()
    nodes = []
    for name in ("northstar-1", "northstar-2"):
        shutil.copyfile(DISK, cases / f"{name}-fat16.img")
        shutil.copyfile(IMAGE, cases / f"{name}-boot.img")
    try:
        nodes.append(shell.launch(
            cases / "server.serial", cases / "server.qmp",
            cases / "northstar-2-fat16.img", cases / "northstar-2-boot.img",
            ["-netdev", f"socket,id=net0,connect=127.0.0.1:{relay.ports[0]}",
             "-device", "e1000,netdev=net0,mac=52:54:00:12:34:02"],
        ))
        nodes.append(shell.launch(
            cases / "client.serial", cases / "client.qmp",
            cases / "northstar-1-fat16.img", cases / "northstar-1-boot.img",
            ["-netdev", f"socket,id=net0,connect=127.0.0.1:{relay.ports[1]}",
             "-device", "e1000,netdev=net0,mac=52:54:00:12:34:01"],
        ))
        for proc, client, _ in nodes:
            shell.qmp_call(client, "cont")
        cursors = [shell.wait_shell(node[0], node[2]) for node in nodes]
        return nodes, cursors, relay
    except Exception:
        shell.stop(nodes)
        relay.close()
        raise


def run_exchange(server, client, server_cursor: int, client_cursor: int,
                 server_ip: str, client_ip: str, port: int, text: str,
                 relay: EthernetRelay, drop_synacks: int = 0,
                 corrupt_syn: bool = False, second_syn: bool = False):
    payload = text.encode("ascii")
    relay.set_faults(
        drop_synacks=drop_synacks,
        corrupt_syn=corrupt_syn,
        second_syn=second_syn,
        server_port=port,
    )
    shell.type_text(server[1], f"tcp-serve {port}\n")
    server_cursor, server_listening = shell.wait_for(
        server[0], server[2], b"NORTHSTAR_NET_TCP_LISTEN", server_cursor, 15,
    )
    assert_contains(server_listening, f"local={server_ip}".encode(), "server local IPv4")

    command = f"tcp-echo {server_ip} {port} {text}"
    client_cursor, client_output = shell.send_command(
        client[1], client[0], client[2], client_cursor,
        command, b"TCP echo verified and connection closed",
    )
    server_cursor, server_output = shell.wait_for(
        server[0], server[2], b"NORTHSTAR_NET_TCP_SERVER_SUCCESS", server_cursor, 45,
    )
    server_cursor, server_output = shell.wait_for(
        server[0], server[2], b"northstar# ", server_cursor, 15,
    )
    expected = str(len(payload)).encode()
    assert_contains(client_output, b"NORTHSTAR_NET_TCP_CONNECTED state=established", "Northstar TCP client handshake")
    assert_contains(client_output, b"NORTHSTAR_NET_TCP_SUCCESS bytes=" + expected + b" close=fin_ack_fin_ack", "Northstar TCP client payload and FIN close")
    assert_contains(server_output, b"NORTHSTAR_NET_TCP_SERVER_ACCEPT peer=" + client_ip.encode(), "Northstar TCP server accepted peer")
    assert_contains(server_output, b"NORTHSTAR_NET_TCP_SERVER_CONNECTED state=established checksum=valid", "Northstar TCP server handshake")
    assert_contains(server_output, b"NORTHSTAR_NET_TCP_SERVER_RX bytes=" + expected + b" checksum=valid sequence=contiguous", "Northstar server validated contiguous payload")
    assert_contains(server_output, b"NORTHSTAR_NET_TCP_SERVER_TX bytes=" + expected + b" acknowledged=1", "Northstar server echo acknowledgement")
    assert_contains(server_output, b"NORTHSTAR_NET_TCP_SERVER_SUCCESS bytes=" + expected + b" close=fin_ack_fin_ack", "Northstar TCP server FIN close")
    assert_contains(server_output, b"TCP server echoed one connection and closed", "OS_ROOT shell server completion")
    if corrupt_syn:
        assert_contains(server_output, b"NORTHSTAR_NET_TCP_SERVER_DROP reason=checksum", "server rejected a corrupt SYN checksum")
    if second_syn:
        assert_contains(server_output, b"NORTHSTAR_NET_TCP_SERVER_REJECT reason=busy_one_connection", "server reset a second connection while busy")
    if drop_synacks:
        if relay.dropped_synacks != drop_synacks:
            raise RuntimeError(f"relay dropped {relay.dropped_synacks} SYN-ACKs; expected {drop_synacks}")
        if b"NORTHSTAR_NET_TCP_SERVER_DUPLICATE_SYN retransmit=syn_ack" not in server_output:
            raise RuntimeError(f"server did not report duplicate-SYN response; serial tail={server_output[-3000:]!r}")
        print(f"PASS: L2 relay dropped {relay.dropped_synacks} SYN-ACKs; Northstar server rejected a bad checksum and second connection, handled duplicate SYN, then completed TCP")
    else:
        print(f"PASS: Northstar {client_ip} client <-> {server_ip} server echoed {len(payload)} bytes and completed FIN close")
    return server_cursor, client_cursor


def main():
    for required in (IMAGE, DISK):
        if not required.is_file():
            raise SystemExit(f"missing default-build artifact: {required}")
    cases = RUNS / "pair"
    cases.mkdir(parents=True, exist_ok=True)
    nodes = []
    relay = None
    try:
        nodes, cursors, relay = launch_pair(cases)
        # Guest .1 is the TCP client; inject a bad SYN, drop two SYN-ACKs, and
        # inject a second connection attempt during the bounded echo transaction.
        cursors[0], cursors[1] = run_exchange(
            nodes[0], nodes[1], cursors[0], cursors[1],
            "192.0.2.2", "192.0.2.1", 8080, "northstar guest tcp server",
            relay, drop_synacks=2, corrupt_syn=True, second_syn=True,
        )
        # Reverse roles over the same two Northstar stacks without fault injection.
        cursors[1], cursors[0] = run_exchange(
            nodes[1], nodes[0], cursors[1], cursors[0],
            "192.0.2.1", "192.0.2.2", 8081, "reverse role exchange",
            relay,
        )

        relay.set_faults(urg_syn=True, server_port=8082)
        shell.type_text(nodes[0][1], "tcp-serve 8082\n")
        cursors[0], _ = shell.wait_for(
            nodes[0][0], nodes[0][2], b"NORTHSTAR_NET_TCP_LISTEN", cursors[0], 15,
        )
        cursors[1], rejected_output = shell.send_command(
            nodes[1][1], nodes[1][0], nodes[1][2], cursors[1],
            "tcp-echo 192.0.2.2 8082 unsupported", b"error: TCP connection was refused by the peer",
        )
        cursors[0], rejected_server_output = shell.wait_for(
            nodes[0][0], nodes[0][2], b"NORTHSTAR_NET_TCP_SERVER_REJECT reason=unsupported_syn", cursors[0], 15,
        )
        assert_contains(rejected_output, b"NORTHSTAR_NET_TCP_FAILURE phase=handshake reason=refused", "unsupported SYN flags returned a bounded reset to client")
        assert_contains(rejected_server_output, b"NORTHSTAR_NET_TCP_SERVER_REJECT reason=unsupported_syn", "server rejected unsupported SYN flags")
        cursors[1], client_output = shell.send_command(
            nodes[1][1], nodes[1][0], nodes[1][2], cursors[1],
            "tcp-echo 192.0.2.2 8082 server-recovered", b"TCP echo verified and connection closed",
        )
        cursors[0], server_output = shell.wait_for(
            nodes[0][0], nodes[0][2], b"NORTHSTAR_NET_TCP_SERVER_SUCCESS", cursors[0], 45,
        )
        cursors[0], server_output = shell.wait_for(
            nodes[0][0], nodes[0][2], b"northstar# ", cursors[0], 15,
        )
        assert_contains(client_output, b"NORTHSTAR_NET_TCP_SUCCESS", "client succeeded after server rejected unsupported flags")
        assert_contains(server_output, b"NORTHSTAR_NET_TCP_SERVER_ACCEPT peer=192.0.2.1", "listener remained available after unsupported SYN")
        print("PASS: server rejected a checksum-valid unsupported URG SYN, reset its peer, then accepted the next valid Northstar connection")

        shell.type_text(nodes[0][1], "tcp-serve 0\n")
        cursors[0], _ = shell.wait_for(
            nodes[0][0], nodes[0][2], b"error: invalid TCP listening port", cursors[0], 15,
        )
        cursors[0], _ = shell.wait_for(nodes[0][0], nodes[0][2], b"northstar# ", cursors[0], 15)

        shell.type_text(nodes[0][1], "tcp-serve 9099\n")
        cursors[0], timeout_output = shell.wait_for(
            nodes[0][0], nodes[0][2], b"error: TCP listener or peer timed out", cursors[0], 90,
        )
        cursors[0], timeout_output = shell.wait_for(
            nodes[0][0], nodes[0][2], b"northstar# ", cursors[0], 15,
        )
        assert_contains(timeout_output, b"NORTHSTAR_NET_TCP_FAILURE phase=server_accept reason=timeout", "bounded idle listener timeout")
        assert_contains(timeout_output, b"NORTHSTAR_NET_TCP_LISTEN", "listener startup before timeout")
        print("PASS: invalid server port rejected and idle listener returned after its bounded poll timeout")
        print("NORTHSTAR_TCP_TWO_GUEST_QEMU_OK northstar_client=1 northstar_server=1 bidirectional=1 fin_close=1 duplicate_syn=1 lost_synack=2 bad_checksum=1 second_connection_reset=1 unsupported_flags=1 invalid_port=1 server_timeout=1 python_tcp_endpoint=0")
    finally:
        shell.stop(nodes)
        if relay is not None:
            relay.close()


if __name__ == "__main__":
    main()
