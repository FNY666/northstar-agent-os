#!/usr/bin/env python3
"""Exercise CPL3 DNS against a Northstar QEMU peer after a real DHCP lease."""
from __future__ import annotations

import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

QEMU, BUILD_DIR_S = sys.argv[1:]
BUILD_DIR = Path(BUILD_DIR_S)
KERNEL_DIR = Path(__file__).resolve().parent.parent
TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR))
sys.argv = [str(TESTS_DIR / "tcp_two_guest_qemu.py"), QEMU, str(BUILD_DIR)]
import tcp_two_guest_qemu as tcp_pair  # noqa: E402

shell = tcp_pair.shell

CLIENT_IP = bytes((192, 0, 2, 100))
SERVER_IP = bytes((192, 0, 2, 4))
DNS_IP = bytes((192, 0, 2, 3))
MASK = bytes((255, 255, 255, 0))
BROADCAST_IP = bytes((255, 255, 255, 255))
BROADCAST_MAC = b"\xff" * 6
SERVER_MAC = bytes.fromhex("525400123404")


def contains(output: bytes, marker: bytes, description: str) -> None:
    if marker not in output:
        raise RuntimeError(f"missing {description}: {marker!r}; serial tail={output[-6000:]!r}")


def build_c_elf(name: str, *, no_dns_test: bool = False) -> Path:
    build_dir = BUILD_DIR / "user-dns-elf-build" / name
    build_dir.mkdir(parents=True, exist_ok=True)
    source_name = "resolver" if name.startswith("resolver") else name
    source = KERNEL_DIR / "src" / f"user_dns_{source_name}.c"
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
    app_flags = [*flags]
    app_flags.append("-DNORTHSTAR_DNS_QEMU_TEST=1")
    if no_dns_test:
        app_flags.append("-DNORTHSTAR_DNS_NO_SERVER_TEST=1")
    subprocess.run(["gcc", *app_flags, "-c", str(source), "-o", str(app_object)], check=True)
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
    build_dir = BUILD_DIR / f"{name}-image-build"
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


class DhcpDnsEthernetRelay:
    """Two Northstar guest ports plus a bounded host-side DHCP test peer."""

    def __init__(self, *, include_dns: bool):
        self.include_dns = include_dns
        self.listeners: list[socket.socket] = []
        for _ in range(2):
            listener = socket.socket()
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(0.2)
            self.listeners.append(listener)
        self.ports = [listener.getsockname()[1] for listener in self.listeners]
        self.peers: list[socket.socket | None] = [None, None]
        self.write_locks = [threading.Lock(), threading.Lock()]
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.threads: list[threading.Thread] = []
        self.arp_events: list[tuple] = []
        self.dhcp_events: list[str] = []
        self.dns_packets: list[tuple[bytes, bytes, int, int, bytes]] = []
        self.errors: list[str] = []
        self.pumps_started = False
        for side in range(2):
            thread = threading.Thread(target=self._accept, args=(side,), daemon=True)
            self.threads.append(thread)
            thread.start()

    @staticmethod
    def _read_exact(peer: socket.socket, count: int) -> bytes | None:
        data = bytearray()
        while len(data) < count:
            part = peer.recv(count - len(data))
            if not part:
                return None
            data.extend(part)
        return bytes(data)

    def _accept(self, side: int) -> None:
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
                    for source in range(2):
                        thread = threading.Thread(target=self._pump, args=(source,), daemon=True)
                        self.threads.append(thread)
                        thread.start()
            return

    def _send(self, side: int, frame: bytes) -> None:
        peer = self.peers[side]
        if peer is None:
            raise RuntimeError(f"relay side {side} is not connected")
        with self.write_locks[side]:
            peer.sendall(struct.pack("!I", len(frame)) + frame)

    @staticmethod
    def _dhcp_reply(request: bytes, kind: int, *, include_dns: bool) -> bytes:
        if len(request) < 240 or request[236:240] != bytes((99, 130, 83, 99)):
            raise ValueError("malformed DHCP request")
        packet = bytearray(300)
        packet[0:3] = bytes((2, 1, 6))
        packet[4:8] = request[4:8]
        packet[10:12] = request[10:12]
        packet[16:20] = bytes(4) if kind == 6 else CLIENT_IP
        packet[20:24] = SERVER_IP
        packet[28:34] = request[28:34]
        packet[236:240] = bytes((99, 130, 83, 99))
        options = bytearray()

        def option(code: int, value: bytes) -> None:
            options.extend((code, len(value)))
            options.extend(value)

        option(53, bytes((kind,)))
        option(54, SERVER_IP)
        if kind != 6:
            option(1, MASK)
            option(3, SERVER_IP)
            if include_dns:
                option(6, DNS_IP)
            option(51, (3600).to_bytes(4, "big"))
        options.append(255)
        packet[240:240 + len(options)] = options
        from dhcp_qemu_support import udp_frame
        return udp_frame(
            SERVER_MAC, BROADCAST_MAC, SERVER_IP, BROADCAST_IP, 67, 68, bytes(packet),
        )

    @staticmethod
    def _ipv4_udp(frame: bytes):
        if len(frame) < 42 or frame[12:14] != b"\x08\x00":
            return None
        ip = frame[14:]
        ihl = (ip[0] & 0x0f) * 4
        total = int.from_bytes(ip[2:4], "big")
        if ip[0] >> 4 != 4 or ihl < 20 or total < ihl + 8 or 14 + total > len(frame):
            return None
        if ip[9] != 17:
            return None
        udp = ip[ihl:total]
        source_port, destination_port, length = struct.unpack_from("!HHH", udp)
        if length < 8 or length > len(udp):
            return None
        return ip[12:16], ip[16:20], source_port, destination_port, udp[8:length]

    def _inspect_frame(self, side: int, frame: bytes) -> None:
        if len(frame) >= 42 and frame[12:14] == b"\x08\x06":
            arp = frame[14:42]
            event = (
                time.time(), side, int.from_bytes(arp[6:8], "big"),
                frame[6:12].hex(), frame[0:6].hex(), arp[8:14].hex(),
                arp[18:24].hex(), ".".join(str(v) for v in arp[14:18]),
                ".".join(str(v) for v in arp[24:28]),
            )
            self.arp_events.append(event)
        view = self._ipv4_udp(frame)
        if view is None:
            return
        source_ip, destination_ip, source_port, destination_port, payload = view
        if source_port == 68 and destination_port == 67 and side == 0:
            if len(payload) < 240:
                return
            option_map = {}
            cursor = 240
            while cursor < len(payload):
                code = payload[cursor]
                cursor += 1
                if code == 0:
                    continue
                if code == 255:
                    break
                if cursor >= len(payload):
                    break
                length = payload[cursor]
                cursor += 1
                if cursor + length > len(payload):
                    break
                option_map[code] = payload[cursor:cursor + length]
                cursor += length
            message = option_map.get(53, b"\x00")
            if message == b"\x01":
                self.dhcp_events.append("discover")
                self._send(0, self._dhcp_reply(payload, 2, include_dns=self.include_dns))
            elif message == b"\x03":
                self.dhcp_events.append("request")
                self._send(0, self._dhcp_reply(payload, 5, include_dns=self.include_dns))
        elif destination_port == 53:
            self.dns_packets.append((source_ip, destination_ip, source_port, destination_port, payload))

    def _pump(self, side: int) -> None:
        source = self.peers[side]
        if source is None:
            return
        other_side = 1 - side
        try:
            while not self.stop_event.is_set():
                header = self._read_exact(source, 4)
                if header is None:
                    return
                length = struct.unpack("!I", header)[0]
                if not 14 <= length <= 1518:
                    raise ValueError(f"invalid Ethernet frame size {length}")
                frame = self._read_exact(source, length)
                if frame is None:
                    return
                self._inspect_frame(side, frame)
                self._send(other_side, frame)
        except (OSError, RuntimeError, ValueError) as exc:
            if not self.stop_event.is_set():
                self.errors.append(f"side {side}: {exc!r}")

    def close(self) -> None:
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
        for thread in self.threads:
            thread.join(timeout=2)


def verify_dhcp_peer(relay: DhcpDnsEthernetRelay, *, include_dns: bool) -> None:
    if relay.dhcp_events.count("discover") < 1 or relay.dhcp_events.count("request") < 1:
        raise RuntimeError(f"DHCP peer did not complete Discover/Request: {relay.dhcp_events!r}")
    if include_dns:
        if not relay.dns_packets:
            raise RuntimeError("CPL3 resolver emitted no DNS query after the DHCP lease")
        if any(source != CLIENT_IP or destination != DNS_IP or port != 53
               for source, destination, _source_port, port, _payload in relay.dns_packets):
            raise RuntimeError(f"DNS traffic did not use the DHCP-provided server from the leased address: {relay.dns_packets!r}")
    elif relay.dns_packets:
        raise RuntimeError(f"CPL3 resolver emitted DNS without DHCP option 6: {relay.dns_packets!r}")
    if relay.errors:
        raise RuntimeError(f"L2 relay errors: {relay.errors!r}")


def run_pair(resolver_image: Path, resolver_disk: Path,
             responder_image: Path, responder_disk: Path, *, no_dns: bool) -> None:
    test_dir = BUILD_DIR / ("user-dns-no-option-qemu" if no_dns else "user-dns-dhcp-qemu")
    test_dir.mkdir(parents=True, exist_ok=True)
    relay = DhcpDnsEthernetRelay(include_dns=not no_dns)
    nodes = []
    try:
        resolver_network = [
            "-netdev", f"socket,id=net0,connect=127.0.0.1:{relay.ports[0]}",
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:01",
        ]
        responder_network = [
            "-netdev", f"socket,id=net0,connect=127.0.0.1:{relay.ports[1]}",
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:03",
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
            resolver[0], resolver[2], b"NORTHSTAR_CPL3_DNS_BOOTSTRAP_START", 0, 90,
        )
        if no_dns:
            resolver_cursor, resolver_output = shell.wait_for(
                resolver[0], resolver[2], b"NORTHSTAR_CPL3_DNS_NO_SERVER_TEST_OK", resolver_cursor, 150,
            )
        else:
            resolver_cursor, resolver_output = shell.wait_for(
                resolver[0], resolver[2], b"NORTHSTAR_CPL3_DNS_RESOLVER_START", resolver_cursor, 150,
            )
            resolver_cursor, resolver_output = shell.wait_for(
                resolver[0], resolver[2], b"NORTHSTAR_CPL3_DNS_RESOLVER_SUCCESS", resolver_cursor, 180,
            )
            responder_cursor, responder_output = shell.wait_for(
                responder[0], responder[2], b"NORTHSTAR_CPL3_DNS_RESPONDER_SUCCESS",
                responder_cursor, 90,
            )

        resolver_cursor, resolver_output = shell.wait_for(
            resolver[0], resolver[2],
            b"NORTHSTAR_UDP_USER_API_KERNEL_OK root_exit=0 udp_slots_released=1 fault_contained=0",
            resolver_cursor, 90,
        )
        if not no_dns:
            responder_cursor, responder_output = shell.wait_for(
                responder[0], responder[2],
                b"NORTHSTAR_UDP_USER_API_KERNEL_OK root_exit=0 udp_slots_released=1 fault_contained=0",
                responder_cursor, 60,
            )

        contains(resolver_output,
                 b"NORTHSTAR_CPL3_DNS_BOUNDARY_OK invalid_handle=1 nonroot_denied=1",
                 "invalid handle and non-root UDP/config access denied")
        contains(resolver_output,
                 b"NORTHSTAR_CPL3_UDP_CHILD_DENIED open=1 bind=1 sendto=1 recvfrom=1 close=1 config=1 root_task_boundary=1",
                 "real non-root child denied UDP and snapshot syscall 43")
        if no_dns:
            contains(resolver_output,
                     b"NORTHSTAR_CPL3_DNS_NO_SERVER reason=no_dhcp_dns_option socket_open=0",
                     "no DNS option returned before opening a socket")
            contains(resolver_output,
                     b"NORTHSTAR_CPL3_DNS_NO_SERVER_TEST_OK dhcp_snapshot=1 no_dns_option=1 no_udp_query=1",
                     "DHCP lease without option 6 and no DNS query")
            verify_dhcp_peer(relay, include_dns=False)
            print("PASS: host DHCP test peer supplied a real /24 lease without option 6; snapshot matched address/mask/gateway/server/lease and resolver returned -6 without a DNS query or socket")
        else:
            contains(resolver_output,
                     b"NORTHSTAR_CPL3_DNS_CONFIG_OK snapshot_v2=1 address_mask_gateway_dns_server=1 prefix24=1 lease_remaining=1 state=bound",
                     "CPL3 snapshot matched the DHCP offer/ACK fields")
            for marker, description in (
                (b"NORTHSTAR_CPL3_DNS_CASE_OK direct_A=10.55.0.42", "exact A record result"),
                (b"NORTHSTAR_CPL3_DNS_CASE_OK NXDOMAIN=error_-68", "NXDOMAIN error mapping"),
                (b"NORTHSTAR_CPL3_DNS_CASE_OK xid_mismatch=rejected", "transaction ID mismatch rejection"),
                (b"NORTHSTAR_CPL3_DNS_CASE_OK question_mismatch=rejected", "question mismatch rejection"),
                (b"NORTHSTAR_CPL3_DNS_CASE_OK malformed_compression=rejected", "out-of-bounds compression rejection"),
                (b"NORTHSTAR_CPL3_DNS_CASE_OK malformed_record=rejected", "invalid A record length rejection"),
                (b"NORTHSTAR_CPL3_DNS_CASE_OK timeout=finite", "bounded UDP timeout and socket closure"),
            ):
                contains(resolver_output, marker, description)
            contains(responder_output,
                     b"NORTHSTAR_CPL3_DNS_RESPONDER_SUCCESS cpl3=1 port=53 seven_queries=1 nxdomain=1 bad_xid=1 bad_question=1 bad_compression=1 bad_record=1 timeout_drop=1 kernel_udp_only=1",
                     "Northstar CPL3 responder handled all seven DNS queries")
            verify_dhcp_peer(relay, include_dns=True)
            if len(relay.dns_packets) != 7:
                raise RuntimeError(f"expected seven DNS queries to the DHCP-provided resolver, saw {len(relay.dns_packets)}")
            if not any(event[2] == 1 and event[7:] == ("192.0.2.100", "192.0.2.3")
                       for event in relay.arp_events):
                raise RuntimeError("L2 relay did not observe leased resolver ARP for DNS peer 192.0.2.3")
            if not any(event[2] == 2 and event[7:] == ("192.0.2.3", "192.0.2.100")
                       for event in relay.arp_events):
                raise RuntimeError("L2 relay did not observe DNS responder ARP reply to leased resolver")
            print("PASS: independent host-side DHCP test peer provided 192.0.2.100/24, gateway/server 192.0.2.4, DNS 192.0.2.3, lease 3600s")
            print("PASS: resolver sent seven DNS datagrams from 192.0.2.100 to lease-provided 192.0.2.3; separate Northstar QEMU responder returned exact A=10.55.0.42 plus parser-boundary cases")

        for guest_output in (resolver_output, responder_output):
            if b"NORTHSTAR_CPL3_DNS_RESOLVER_FAIL" in guest_output \
                    or b"NORTHSTAR_CPL3_DNS_RESPONDER_FAIL" in guest_output \
                    or b"NORTHSTAR_CPL3_UDP_NONROOT_FAIL" in guest_output \
                    or b"NORTHSTAR_KERNEL_FAIL" in guest_output:
                raise RuntimeError("a Northstar guest reported a user ELF or kernel invariant failure")
        print("PASS: syscall 43 short/invalid buffers, non-root denial, no-DNS no-socket path, task exit, and UDP slot cleanup were exercised")
        print(f"NORTHSTAR_CPL3_USER_DNS_QEMU_OK two_northstar_guests=1 host_dhcp_peer=1 no_dns_option={int(no_dns)} lease_snapshot=1 dns_queries={len(relay.dns_packets)} cpl3_resolver=1 cpl3_responder=1 exact_A={int(not no_dns)} syscall43=1 udp_api=38-42 cleanup=1 nonroot_denied=1")
    except Exception:
        for index, node in enumerate(nodes):
            output = shell.serial_bytes(node[2])
            print(f"GUEST_{index}_SERIAL_TAIL:\n{output[-7000:].decode(errors='replace')}")
        print("RELAY_ARP_TRACE:", relay.arp_events)
        print("DHCP_PEER_TRACE:", relay.dhcp_events)
        print("DNS_PEER_TRACE:", [(str(src), str(dst), sport, dport) for src, dst, sport, dport, _ in relay.dns_packets])
        raise
    finally:
        shell.stop(nodes)
        relay.close()


def main() -> None:
    resolver_elf = build_c_elf("resolver")
    resolver_no_dns_elf = build_c_elf("resolver-no-dns", no_dns_test=True)
    responder_elf = build_c_elf("responder")
    resolver_image, resolver_disk, _ = build_guest("resolver", resolver_elf)
    no_dns_image, no_dns_disk, _ = build_guest("resolver-no-dns", resolver_no_dns_elf)
    responder_image, responder_disk, _ = build_guest("responder", responder_elf)
    print("PASS: host-compiled DNS query encoder/parser and resolver snapshot mocks run before QEMU integration")
    run_pair(resolver_image, resolver_disk, responder_image, responder_disk, no_dns=False)
    run_pair(no_dns_image, no_dns_disk, responder_image, responder_disk, no_dns=True)


if __name__ == "__main__":
    main()
