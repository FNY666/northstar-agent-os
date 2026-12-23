#!/usr/bin/env python3
"""Exercise CPL3 HTTP hostname resolution across independent Northstar QEMU guests."""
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
from dhcp_qemu_support import dhcp_options, udp_frame  # noqa: E402
shell = tcp_pair.shell
CLIENT_IP = bytes((192, 0, 2, 100))
DHCP_SERVER_IP = bytes((192, 0, 2, 4))
DNS_IP = bytes((192, 0, 2, 3))
HTTP_IP = bytes((192, 0, 2, 2))
MASK = bytes((255, 255, 255, 0))
BROADCAST_IP = bytes((255, 255, 255, 255))
BROADCAST_MAC = b"\xff" * 6
CLIENT_MAC = bytes.fromhex("525400123401")
HTTP_MAC = bytes.fromhex("525400123402")
DNS_MAC = bytes.fromhex("525400123403")
DHCP_MAC = bytes.fromhex("525400123404")
FAT16_BODY = b"FAT16 file bytes from disk, not fallback.\n"
README_BODY = b"Northstar OS_ROOT FAT16 volume.\r\n"
BOUNDARY_BODY = bytes(index & 0xFF for index in range(4096))
TOO_LARGE_BODY = bytes(index & 0xFF for index in range(4097))
EXTENSIONLESS_BODY = b"Extensionless FAT16 root file.\n"
NESTED_BODY = b"Nested file bytes from FAT16 WEB/ASSETS, not fallback.\n"

def internet_checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    total = sum(int.from_bytes(data[index:index + 2], "big")
                for index in range(0, len(data), 2))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff

def http_request(path: bytes, host: bytes) -> bytes:
    return (b"GET " + path + b" HTTP/1.0\r\nHost: " + host
            + b"\r\nConnection: close\r\n\r\n")

def http_response(status: int, body: bytes) -> bytes:
    reason = {200: b"OK", 400: b"Bad Request", 404: b"Not Found",
              413: b"Payload Too Large"}[status]
    return (b"HTTP/1.0 " + str(status).encode() + b" " + reason + b"\r\n"
            + b"Content-Length: " + str(len(body)).encode() + b"\r\n"
            + b"Content-Type: application/octet-stream\r\n"
            + b"Connection: close\r\n\r\n" + body)

REQUEST_HOSTNAME = http_request(b"/INDEX.HTM", b"northstar.test:8088")
REQUEST_LITERAL = http_request(b"/INDEX.HTM", b"192.0.2.2:8088")
HTTP_RESPONSE = http_response(200, FAT16_BODY)
HTTP_RESPONSE_CASES = {
    "missing": (b"/MISSING.TXT", 404, b"Not Found\n"),
    "extensionless": (b"/README", 200, EXTENSIONLESS_BODY),
    "nested": (b"/WEB/ASSETS/NOTE.TXT", 200, NESTED_BODY),
    "traversal": (b"/WEB/../INDEX.HTM", 400, b"Bad Request\n"),
    "invalid-83": (b"/TOOLONG99.TXT", 400, b"Bad Request\n"),
    "oversize": (b"/LARGE.BIN", 413, b"Payload Too Large\n"),
    "boundary": (b"/BOUNDARY.BIN", 200, BOUNDARY_BODY),
}
def contains(output: bytes, marker: bytes, description: str) -> None:
    if marker not in output:
        raise RuntimeError(f"missing {description}: {marker!r}; serial tail={output[-7000:]!r}")
def build_c_elf(name: str, source_names: tuple[str, ...],
                defines: tuple[str, ...] = ()) -> Path:
    build_dir = BUILD_DIR / f"http-{name}-elf-build"
    build_dir.mkdir(parents=True, exist_ok=True)
    flags = [
        "-m64", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-pic",
        "-fno-pie", "-fno-asynchronous-unwind-tables", "-fno-unwind-tables",
        "-mno-red-zone", "-mno-mmx", "-mno-sse", "-mno-sse2",
        "-I", str(KERNEL_DIR / "src"),
        *(f"-D{define}" for define in defines),
    ]
    objects: list[Path] = []
    for source_name in source_names:
        source = KERNEL_DIR / "src" / source_name
        if not source.is_file():
            source = TESTS_DIR / source_name
        object_file = build_dir / f"{source.stem}.o"
        compile_flags = list(flags)
        if source_name == "user_dns_resolver.c":
            compile_flags.append("-DNORTHSTAR_DNS_RESOLVER_LIBRARY_ONLY=1")
        subprocess.run(["gcc", *compile_flags, "-c", str(source), "-o", str(object_file)], check=True)
        objects.append(object_file)
    elf_path = build_dir / f"{name}.elf"
    subprocess.run([
        "ld", "-m", "elf_x86_64", "-s", "-z", "max-page-size=0x200",
        "-T", str(KERNEL_DIR / "user_elf.ld"), "--build-id=none",
        "-o", str(elf_path), *(str(item) for item in objects),
    ], check=True)
    contents = elf_path.read_bytes()
    if not contents.startswith(b"\x7fELF") or len(contents) > 120 * 512:
        raise RuntimeError(f"{name} ELF is invalid or exceeds BIOS/FAT16 INIT.ELF limit")
    return elf_path
def build_guest(name: str, user_elf: Path) -> tuple[Path, Path]:
    build_dir = BUILD_DIR / f"http-{name}-image-build"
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
    log_path = BUILD_DIR / f"http-{name}-build.log"
    with log_path.open("wb") as log:
        subprocess.run(["sh", str(KERNEL_DIR / "build.sh")], env=env,
                       cwd=KERNEL_DIR, stdout=log, stderr=subprocess.STDOUT,
                       check=True)
    log = log_path.read_bytes()
    match = re.search(rb"BIOS payload sectors: (\d+) \(kernel=(\d+), user_elf=(\d+)\)", log)
    if not match:
        raise RuntimeError(f"{name} image omitted BIOS load-window report")
    payload_sectors, _, staged_user = map(int, match.groups())
    if not 1 <= payload_sectors <= 896 or staged_user != 0:
        raise RuntimeError(f"{name} image violates BIOS/FAT16 staging bounds: {match.groups()!r}")
    if b"files=INIT    ELF" not in log:
        raise RuntimeError(f"{name} FAT16 disk omitted the custom INIT.ELF")
    image = build_dir / "northstar-kernel.img"
    disk = build_dir / "northstar-fat16-root.img"
    if not image.is_file() or not disk.is_file():
        raise RuntimeError(f"{name} build did not produce BIOS image and FAT16 root disk")
    return image, disk

def build_default_shell_guest(name: str = "default-shell",
                              httpd_elf_override: Path | None = None) -> tuple[Path, Path]:
    build_dir = BUILD_DIR / f"http-{name}-image-build"
    build_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    for key in tuple(env):
        if key.startswith("NORTHSTAR_"):
            env.pop(key, None)
    env["NORTHSTAR_KERNEL_BUILD_DIR"] = str(build_dir)
    if httpd_elf_override is not None:
        env["NORTHSTAR_HTTPD_ELF_OVERRIDE"] = str(httpd_elf_override)
    log_path = BUILD_DIR / f"http-{name}-build.log"
    with log_path.open("wb") as log:
        subprocess.run(["sh", str(KERNEL_DIR / "build.sh")], env=env,
                       cwd=KERNEL_DIR, stdout=log, stderr=subprocess.STDOUT,
                       check=True)
    log = log_path.read_bytes()
    if b"files=INIT    ELF,CHILD   ELF,HTTPGET ELF,HTTPD   ELF,README  TXT" not in log:
        raise RuntimeError("default FAT16 image omitted HTTPGET.ELF or HTTPD.ELF")
    image = build_dir / "northstar-kernel.img"
    disk = build_dir / "northstar-fat16-root.img"
    if not image.is_file() or not disk.is_file():
        raise RuntimeError("default shell build did not produce BIOS and FAT16 images")
    return image, disk

def add_fat16_root_files(disk_path: Path,
                         extra_files: dict[str, bytes] | None = None) -> None:
    image = bytearray(disk_path.read_bytes())
    bytes_per_sector = struct.unpack_from("<H", image, 11)[0]
    sectors_per_cluster = image[13]
    reserved_sectors = struct.unpack_from("<H", image, 14)[0]
    fat_count = image[16]
    root_entries = struct.unpack_from("<H", image, 17)[0]
    total_sectors = (struct.unpack_from("<H", image, 19)[0]
                     or struct.unpack_from("<I", image, 32)[0])
    sectors_per_fat = struct.unpack_from("<H", image, 22)[0]
    if bytes_per_sector != 512 or sectors_per_cluster == 0 or fat_count < 2:
        raise RuntimeError("HTTP server disk is not the expected FAT16 superfloppy")
    root_start_sector = reserved_sectors + fat_count * sectors_per_fat
    root_sectors = (root_entries * 32 + bytes_per_sector - 1) // bytes_per_sector
    data_start_sector = root_start_sector + root_sectors
    cluster_count = (total_sectors - data_start_sector) // sectors_per_cluster
    cluster_bytes = bytes_per_sector * sectors_per_cluster
    fat_offsets = [reserved_sectors * bytes_per_sector
                   + copy * sectors_per_fat * bytes_per_sector
                   for copy in range(fat_count)]
    root_offset = root_start_sector * bytes_per_sector
    root_length = root_sectors * bytes_per_sector
    root = memoryview(image)[root_offset:root_offset + root_length]
    files = {
        "INDEX.HTM": FAT16_BODY,
        "README": EXTENSIONLESS_BODY,
        "BOUNDARY.BIN": BOUNDARY_BODY,
        "LARGE.BIN": TOO_LARGE_BODY,
    }
    for filename, content in (extra_files or {}).items():
        if filename in files:
            raise RuntimeError(f"duplicate FAT16 test fixture name: {filename}")
        files[filename] = content
    free_slots = [slot for slot in range(root_entries)
                  if root[slot * 32] in (0x00, 0xE5)]
    data_clusters = [cluster for cluster in range(2, cluster_count + 2)
                     if struct.unpack_from("<H", image, fat_offsets[0] + cluster * 2)[0] == 0]
    next_root_slot = iter(free_slots)
    next_cluster = iter(data_clusters)
    for filename, content in files.items():
        match = re.fullmatch(r"([A-Z0-9_-]{1,8})(?:\.([A-Z0-9_-]{1,3}))?", filename)
        if match is None:
            raise RuntimeError(f"fixture name is not strict 8.3: {filename}")
        cluster_total = (len(content) + cluster_bytes - 1) // cluster_bytes
        try:
            clusters = [next(next_cluster) for _ in range(cluster_total)]
            slot = next(next_root_slot)
        except StopIteration as exc:
            raise RuntimeError("FAT16 HTTP fixture exhausted root entries or data clusters") from exc
        name, extension = match.groups()
        entry = bytearray(32)
        entry[:8] = name.encode().ljust(8, b" ")
        entry[8:11] = extension.encode().ljust(3, b" ") if extension else b"   "
        entry[11] = 0x20
        first_cluster = clusters[0] if clusters else 0
        struct.pack_into("<H", entry, 26, first_cluster)
        struct.pack_into("<I", entry, 28, len(content))
        root[slot * 32:(slot + 1) * 32] = entry
        for index, cluster in enumerate(clusters):
            following = clusters[index + 1] if index + 1 < len(clusters) else 0xFFFF
            for offset in fat_offsets:
                struct.pack_into("<H", image, offset + cluster * 2, following)
            chunk = content[index * cluster_bytes:(index + 1) * cluster_bytes]
            data_offset = (data_start_sector + (cluster - 2) * sectors_per_cluster) * bytes_per_sector
            image[data_offset:data_offset + len(chunk)] = chunk

    def make_entry(short_name: bytes, attributes: int,
                   first_cluster: int, file_size: int) -> bytearray:
        if len(short_name) != 11:
            raise RuntimeError(f"FAT16 fixture short name must be 11 bytes: {short_name!r}")
        entry = bytearray(32)
        entry[:11] = short_name
        entry[11] = attributes
        struct.pack_into("<H", entry, 26, first_cluster)
        struct.pack_into("<I", entry, 28, file_size)
        return entry

    def allocate_cluster() -> int:
        try:
            return next(next_cluster)
        except StopIteration as exc:
            raise RuntimeError("FAT16 HTTP fixture exhausted data clusters") from exc

    def write_fat_entry(cluster: int, following: int) -> None:
        for fat_offset in fat_offsets:
            struct.pack_into("<H", image, fat_offset + cluster * 2, following)

    def write_directory(cluster: int, entries: list[bytearray]) -> None:
        if len(entries) > cluster_bytes // 32:
            raise RuntimeError("FAT16 HTTP directory fixture exceeds one cluster")
        content = bytearray(cluster_bytes)
        for index, entry in enumerate(entries):
            content[index * 32:(index + 1) * 32] = entry
        write_fat_entry(cluster, 0xFFFF)
        offset = (data_start_sector + (cluster - 2) * sectors_per_cluster) * bytes_per_sector
        image[offset:offset + cluster_bytes] = content

    web_cluster = allocate_cluster()
    assets_cluster = allocate_cluster()
    nested_file_cluster = allocate_cluster()
    root_slot = next(next_root_slot)
    root_entry = make_entry(b"WEB        ", 0x10, web_cluster, 0)
    root[root_slot * 32:(root_slot + 1) * 32] = root_entry
    write_directory(web_cluster, [
        make_entry(b".          ", 0x10, web_cluster, 0),
        make_entry(b"..         ", 0x10, 0, 0),
        make_entry(b"ASSETS     ", 0x10, assets_cluster, 0),
    ])
    write_directory(assets_cluster, [
        make_entry(b".          ", 0x10, assets_cluster, 0),
        make_entry(b"..         ", 0x10, web_cluster, 0),
        make_entry(b"NOTE    TXT", 0x20, nested_file_cluster, len(NESTED_BODY)),
    ])
    write_fat_entry(nested_file_cluster, 0xFFFF)
    nested_offset = (data_start_sector + (nested_file_cluster - 2) * sectors_per_cluster) * bytes_per_sector
    image[nested_offset:nested_offset + len(NESTED_BODY)] = NESTED_BODY
    disk_path.write_bytes(image)
    print(f"FAT16 HTTP files injected: INDEX.HTM={len(FAT16_BODY)} bytes, README={len(EXTENSIONLESS_BODY)} bytes, WEB/ASSETS/NOTE.TXT={len(NESTED_BODY)} bytes, BOUNDARY.BIN={len(BOUNDARY_BODY)} bytes, LARGE.BIN={len(TOO_LARGE_BODY)} bytes")

class HttpDhcpL2Switch:
    """Three-port guest-only L2 switch plus DHCP DORA peer; never answers DNS/TCP."""
    def __init__(self, *, include_dns: bool):
        self.include_dns = include_dns
        self.listeners: list[socket.socket] = []
        for _ in range(3):
            listener = socket.socket()
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(0.2)
            self.listeners.append(listener)
        self.ports = [listener.getsockname()[1] for listener in self.listeners]
        self.peers: list[socket.socket | None] = [None, None, None]
        self.write_locks = [threading.Lock() for _ in self.listeners]
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.threads: list[threading.Thread] = []
        self.pumps_started = False
        self.arp_events: list[dict[str, object]] = []
        self.dhcp_events: list[str] = []
        self.dhcp_xids: list[int] = []
        self.dns_queries: list[tuple[bytes, bytes, int, int, bytes, int]] = []
        self.dns_responses: list[tuple[bytes, bytes, int, int, bytes, int]] = []
        self.tcp_events: list[dict[str, object]] = []
        self.errors: list[str] = []
        for side in range(3):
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
                    for source in range(3):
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
    @staticmethod
    def _tcp_metadata(frame: bytes):
        if len(frame) < 54 or frame[12:14] != b"\x08\x00":
            return None
        ip_start = 14
        ip = frame[ip_start:]
        ihl = (ip[0] & 0x0f) * 4
        total = int.from_bytes(ip[2:4], "big")
        tcp_start = ip_start + ihl
        if ip[0] >> 4 != 4 or ihl < 20 or total < ihl + 20 or 14 + total > len(frame):
            return None
        if ip[9] != 6 or len(frame) < tcp_start + 20:
            return None
        tcp_length = total - ihl
        header_length = (frame[tcp_start + 12] >> 4) * 4
        if header_length < 20 or tcp_length < header_length:
            return None
        return {
            "source_ip": bytes(ip[12:16]),
            "destination_ip": bytes(ip[16:20]),
            "source_port": int.from_bytes(frame[tcp_start:tcp_start + 2], "big"),
            "destination_port": int.from_bytes(frame[tcp_start + 2:tcp_start + 4], "big"),
            "sequence": int.from_bytes(frame[tcp_start + 4:tcp_start + 8], "big"),
            "acknowledgement": int.from_bytes(frame[tcp_start + 8:tcp_start + 12], "big"),
            "flags": frame[tcp_start + 13],
            "payload": bytes(frame[tcp_start + header_length:tcp_start + tcp_length]),
            "ip_checksum_valid": internet_checksum(bytes(ip[:ihl])) == 0,
            "tcp_checksum_valid": internet_checksum(
                bytes(ip[12:20]) + b"\x00\x06" + tcp_length.to_bytes(2, "big")
                + bytes(frame[tcp_start:tcp_start + tcp_length])
            ) == 0,
            "source_side": None,
        }
    @staticmethod
    def _dhcp_reply(request: bytes, kind: int, *, include_dns: bool) -> bytes:
        if len(request) < 240 or request[236:240] != bytes((99, 130, 83, 99)):
            raise ValueError("malformed DHCP request")
        packet = bytearray(300)
        packet[0:3] = bytes((2, 1, 6))
        packet[4:8] = request[4:8]
        packet[10:12] = request[10:12]
        packet[16:20] = bytes(4) if kind == 6 else CLIENT_IP
        packet[20:24] = DHCP_SERVER_IP
        packet[28:34] = request[28:34]
        packet[236:240] = bytes((99, 130, 83, 99))
        options = bytearray()
        def option(code: int, value: bytes) -> None:
            options.extend((code, len(value)))
            options.extend(value)
        option(53, bytes((kind,)))
        option(54, DHCP_SERVER_IP)
        if kind != 6:
            option(1, MASK)
            option(3, DHCP_SERVER_IP)
            if include_dns:
                option(6, DNS_IP)
            option(51, (3600).to_bytes(4, "big"))
        options.append(255)
        packet[240:240 + len(options)] = options
        return udp_frame(DHCP_MAC, BROADCAST_MAC, DHCP_SERVER_IP, BROADCAST_IP,
                         67, 68, bytes(packet))
    @staticmethod
    def _parse_dhcp_message(payload: bytes) -> int | None:
        if len(payload) < 240 or payload[236:240] != bytes((99, 130, 83, 99)):
            return None
        return dhcp_options(payload).get(53, b"\x00")[0]
    def _inspect(self, side: int, frame: bytes) -> None:
        if len(frame) >= 42 and frame[12:14] == b"\x08\x06":
            arp = frame[14:42]
            if len(arp) >= 28:
                self.arp_events.append({
                    "side": side,
                    "operation": int.from_bytes(arp[6:8], "big"),
                    "sender_mac": bytes(arp[8:14]),
                    "sender_ip": bytes(arp[14:18]),
                    "target_mac": bytes(arp[18:24]),
                    "target_ip": bytes(arp[24:28]),
                })
        udp = self._ipv4_udp(frame)
        if udp is not None:
            source_ip, destination_ip, source_port, destination_port, payload = udp
            if destination_port == 53:
                self.dns_queries.append((source_ip, destination_ip, source_port,
                                         destination_port, payload, side))
            if source_port == 53:
                self.dns_responses.append((source_ip, destination_ip, source_port,
                                           destination_port, payload, side))
            if side == 0 and source_port == 68 and destination_port == 67:
                kind = self._parse_dhcp_message(payload)
                if kind in (1, 3):
                    self.dhcp_events.append("discover" if kind == 1 else "request")
                    self.dhcp_xids.append(int.from_bytes(payload[4:8], "big"))
                    reply_kind = 2 if kind == 1 else 5
                    self._send(0, self._dhcp_reply(payload, reply_kind,
                                                   include_dns=self.include_dns))
        metadata = self._tcp_metadata(frame)
        if metadata is not None:
            metadata["source_side"] = side
            self.tcp_events.append(metadata)
    def _pump(self, source_side: int) -> None:
        source = self.peers[source_side]
        if source is None:
            return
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
                self._inspect(source_side, frame)
                for destination_side in range(3):
                    if destination_side != source_side:
                        self._send(destination_side, frame)
        except (OSError, RuntimeError, ValueError) as exc:
            if not self.stop_event.is_set():
                self.errors.append(f"side {source_side}: {exc!r}")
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
def dhcp_checks(relay: HttpDhcpL2Switch, *, include_dns: bool) -> None:
    if relay.dhcp_events.count("discover") < 1 or relay.dhcp_events.count("request") < 1:
        raise RuntimeError(f"DHCP peer did not complete DORA: {relay.dhcp_events!r}")
    if len(set(relay.dhcp_xids)) != 1:
        raise RuntimeError(f"DHCP Discover/Request XID changed unexpectedly: {relay.dhcp_xids!r}")
    if include_dns and not any(
        src == CLIENT_IP and dst == DNS_IP and port == 53 and side == 0
        and b"\x09northstar\x04test\x00\x00\x01\x00\x01" in payload
        for src, dst, _sport, port, payload, side in relay.dns_queries
    ):
        raise RuntimeError(f"client did not use DHCP-provided DNS .3: {relay.dns_queries!r}")
    if not include_dns and relay.dns_queries:
        raise RuntimeError(f"client queried DNS despite missing option 6: {relay.dns_queries!r}")
    if relay.errors:
        raise RuntimeError(f"L2 relay errors: {relay.errors!r}")
def guest_network(relay: HttpDhcpL2Switch, side: int, mac: bytes) -> list[str]:
    return [
        "-netdev", f"socket,id=net0,connect=127.0.0.1:{relay.ports[side]}",
        "-device", f"e1000,netdev=net0,mac={mac.hex(':')}",
    ]
def get_tcp_payloads(relay: HttpDhcpL2Switch, *, source_side: int,
                     source_ip: bytes, destination_ip: bytes, source_port: int | None,
                     destination_port: int | None) -> list[dict[str, object]]:
    return [event for event in relay.tcp_events
            if event["source_side"] == source_side
            and event["source_ip"] == source_ip
            and event["destination_ip"] == destination_ip
            and (source_port is None or event["source_port"] == source_port)
            and (destination_port is None or event["destination_port"] == destination_port)]
def reassemble_payload(events: list[dict[str, object]]) -> bytes:
    data = [event for event in events if event["payload"]]
    data.sort(key=lambda event: int(event["sequence"]))
    return b"".join(event["payload"] for event in data)
def unique_tcp_payloads(events: list[dict[str, object]]) -> list[dict[str, object]]:
    by_sequence: dict[int, dict[str, object]] = {}
    for event in events:
        payload = bytes(event["payload"])
        if not payload:
            continue
        if not event["ip_checksum_valid"] or not event["tcp_checksum_valid"]:
            raise RuntimeError(f"TCP payload had an invalid checksum: {event!r}")
        sequence = int(event["sequence"])
        previous = by_sequence.get(sequence)
        if previous is not None:
            if bytes(previous["payload"]) != payload:
                raise RuntimeError(
                    f"TCP retransmission changed bytes at sequence {sequence}: "
                    f"{previous['payload']!r} != {payload!r}"
                )
            continue
        by_sequence[sequence] = event
    unique = sorted(by_sequence.values(), key=lambda event: int(event["sequence"]))
    for previous, following in zip(unique, unique[1:]):
        expected_sequence = (int(previous["sequence"]) + len(bytes(previous["payload"]))) & 0xFFFFFFFF
        if int(following["sequence"]) != expected_sequence:
            raise RuntimeError(
                f"TCP response sequence gap/overlap: expected {expected_sequence}, "
                f"got {following['sequence']}"
            )
    return unique
def run_three_guest_case(client_image: Path, client_disk: Path,
                         dns_image: Path, dns_disk: Path,
                         http_image: Path, http_disk: Path, *,
                         scenario: str, include_dns: bool, expect_dns_response: bool) -> None:
    test_dir = BUILD_DIR / f"http-{scenario}-three-guest-qemu"
    test_dir.mkdir(parents=True, exist_ok=True)
    relay = HttpDhcpL2Switch(include_dns=include_dns)
    nodes = []
    try:
        dns = shell.launch(test_dir / "dns.serial", test_dir / "dns.qmp",
                           dns_disk, dns_image, guest_network(relay, 1, DNS_MAC))
        nodes.append(dns)
        server = shell.launch(test_dir / "http.serial", test_dir / "http.qmp",
                              http_disk, http_image, guest_network(relay, 2, HTTP_MAC))
        nodes.append(server)
        client = shell.launch(test_dir / "client.serial", test_dir / "client.qmp",
                              client_disk, client_image, guest_network(relay, 0, CLIENT_MAC))
        nodes.append(client)
        shell.qmp_call(dns[1], "cont")
        dns_cursor, dns_output = shell.wait_for(
            dns[0], dns[2], b"NORTHSTAR_HTTP_DNS_RESPONDER_READY port=53 address=192.0.2.3 cpl3=1",
            0, 90,
        )
        shell.qmp_call(server[1], "cont")
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_HTTP_SERVER_READY port=8088", 0, 90,
        )
        shell.qmp_call(client[1], "cont")
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_HTTP_GET_START", 0, 90,
        )
        if scenario == "hostname":
            client_cursor, client_output = shell.wait_for(
                client[0], client[2], b"NORTHSTAR_HTTP_GET_DHCP_OK syscall=25 lease_snapshot=ready",
                client_cursor, 180,
            )
            client_cursor, client_output = shell.wait_for(
                client[0], client[2], b"NORTHSTAR_HTTP_GET_RESOLVED host=northstar.test address=192.0.2.2 source=dhcp_dns_snapshot",
                client_cursor, 180,
            )
            client_cursor, client_output = shell.wait_for(
                client[0], client[2], b"NORTHSTAR_HTTP_GET_SUCCESS status=200 content_length=42 body=",
                client_cursor, 180,
            )
            client_cursor, client_output = shell.wait_for(
                client[0], client[2], FAT16_BODY, client_cursor, 45,
            )
            server_cursor, server_output = shell.wait_for(
                server[0], server[2], b"NORTHSTAR_HTTP_SERVER_SUCCESS", server_cursor, 120,
            )
            dns_cursor, dns_output = shell.wait_for(
                dns[0], dns[2], b"NORTHSTAR_HTTP_DNS_RESPONDER_SUCCESS query=northstar.test A=192.0.2.2 cpl3=1",
                dns_cursor, 120,
            )
            for output, marker, description in (
                (client_output, b"NORTHSTAR_HTTP_GET_REQUEST bytes=73 host=northstar.test path=/INDEX.HTM",
                 "exact parsed hostname, port and path in client request"),
                (client_output, FAT16_BODY, "exact HTTP response body from FAT16"),
                (server_output, b"NORTHSTAR_HTTP_SERVER_FILE_READ_OK file=INDEX.HTM bytes=42 source=fat16_root",
                 "HTTP body read from the server guest's FAT16 root volume"),
                (server_output, b"NORTHSTAR_NET_TCP_USER_BIND task=2 local=192.0.2.2 port=8088",
                 "CPL3 OS_ROOT HTTP listener at resolved guest address"),
                (server_output, b"NORTHSTAR_NET_TCP_USER_ACCEPT task=2",
                 "HTTP TCP connection accepted by Northstar CPL3 guest"),
            ):
                contains(output, marker, description)
            client_user_tcp = get_tcp_payloads(relay, source_side=0, source_ip=CLIENT_IP,
                                               destination_ip=HTTP_IP, source_port=None,
                                               destination_port=8088)
            server_user_tcp = get_tcp_payloads(relay, source_side=2, source_ip=HTTP_IP,
                                               destination_ip=CLIENT_IP, source_port=8088,
                                               destination_port=None)
            client_data = [event for event in client_user_tcp if event["payload"]]
            server_data = [event for event in server_user_tcp if event["payload"]]
            if len(client_data) != 2 or reassemble_payload(client_data) != REQUEST_HOSTNAME:
                raise RuntimeError(f"hostname GET was not two exact TCP MSS64 segments: {client_user_tcp!r}")
            expected_server_segments = (len(HTTP_RESPONSE) + 63) // 64
            if len(server_data) != expected_server_segments or reassemble_payload(server_data) != HTTP_RESPONSE:
                raise RuntimeError(f"HTTP response bytes/segments differ from FAT16 file: {server_user_tcp!r}")
            if not any(event["flags"] & 0x02 for event in client_user_tcp):
                raise RuntimeError("client did not open TCP to the DNS-resolved Northstar HTTP guest")
            if not any(src == DNS_IP and dst == CLIENT_IP and side == 1 and sport == 53
                       for src, dst, sport, _port, _payload, side in relay.dns_responses):
                raise RuntimeError("DNS answer did not come from the separate Northstar .3 guest")
            if not any(event["target_ip"] == DNS_IP and event["side"] == 0
                       for event in relay.arp_events):
                raise RuntimeError("client did not ARP for lease-provided DNS guest .3")
            if not any(event["target_ip"] == HTTP_IP and event["side"] == 0
                       for event in relay.arp_events):
                raise RuntimeError("client did not ARP for DNS-resolved HTTP guest .2")
            cleanup_marker = b"NORTHSTAR_UDP_USER_API_KERNEL_OK root_exit=0 udp_slots_released=1 fault_contained=0"
            client_cursor, client_output = shell.wait_for(client[0], client[2], cleanup_marker,
                                                          client_cursor, 60)
            dns_cursor, dns_output = shell.wait_for(dns[0], dns[2], cleanup_marker,
                                                    dns_cursor, 60)
            server_cursor, server_output = shell.wait_for(server[0], server[2], cleanup_marker,
                                                          server_cursor, 60)
            for node, output, description in (
                (client, client_output, "client UDP handle cleanup"),
                (dns, dns_output, "DNS responder UDP handle cleanup"),
                (server, server_output, "HTTP server TCP/UDP task cleanup"),
            ):
                tail = shell.serial_bytes(node[2])
                contains(tail, b"NORTHSTAR_UDP_USER_API_KERNEL_OK root_exit=0 udp_slots_released=1 fault_contained=0",
                         description)
                if b"NORTHSTAR_KERNEL_FAIL" in tail:
                    raise RuntimeError(f"{description} guest reported a kernel invariant failure")
            contains(client_output, b"NORTHSTAR_NET_TCP_USER_TX bytes=73 segments=2 mss=64 acknowledged=all",
                     "hostname GET TCP segmentation and acknowledgement")
            tx = re.search(rb"NORTHSTAR_NET_TCP_USER_TX bytes=(\d+) segments=(\d+) mss=64 acknowledged=all",
                           server_output)
            if tx is None or (int(tx.group(1)), int(tx.group(2))) != (
                len(HTTP_RESPONSE), expected_server_segments
            ):
                raise RuntimeError("CPL3 HTTP responder TX marker does not match bounded FAT16 response bytes")
            dhcp_checks(relay, include_dns=True)
            print("PASS: three BIOS/FAT16 Northstar guests booted independent CPL3 OS_ROOT client, DNS server (.3), and HTTP responder (.2)")
            print("PASS: client completed DHCP DORA, read DNS .3 from syscall 43 lease snapshot, queried the Northstar DNS guest, resolved northstar.test to .2, then sent the exact Host/path request")
            print(f"PASS: Northstar HTTP guest read INDEX.HTM from FAT16 and returned exact HTTP/1.0 200 / Content-Length {len(FAT16_BODY)} body in {expected_server_segments} MSS64 segments")
            print("NORTHSTAR_HTTP_HOSTNAME_QEMU_OK dhcp_dora=1 syscall43_dns=192.0.2.3 dns_guest=1 answer=192.0.2.2 http_guest=1 fat16_file=1 host_header=1 path=1 body=1 tcp_segments=verified")
        elif scenario in HTTP_RESPONSE_CASES:
            path, status, body = HTTP_RESPONSE_CASES[scenario]
            expected_request = http_request(path, b"northstar.test:8088")
            expected_response = http_response(status, body)
            client_cursor, client_output = shell.wait_for(
                client[0], client[2],
                f"NORTHSTAR_HTTP_GET_RESPONSE_CHECK status={status} content_length={len(body)} body_exact=1".encode(),
                client_cursor, 180,
            )
            server_cursor, server_output = shell.wait_for(
                server[0], server[2], b"NORTHSTAR_HTTP_SERVER_SUCCESS", server_cursor, 120,
            )
            dns_cursor, dns_output = shell.wait_for(
                dns[0], dns[2], b"NORTHSTAR_HTTP_DNS_RESPONDER_SUCCESS query=northstar.test A=192.0.2.2 cpl3=1",
                dns_cursor, 120,
            )
            client_user_tcp = get_tcp_payloads(relay, source_side=0, source_ip=CLIENT_IP,
                                               destination_ip=HTTP_IP, source_port=None,
                                               destination_port=8088)
            server_user_tcp = get_tcp_payloads(relay, source_side=2, source_ip=HTTP_IP,
                                               destination_ip=CLIENT_IP, source_port=8088,
                                               destination_port=None)
            client_data = [event for event in client_user_tcp if event["payload"]]
            server_data = unique_tcp_payloads(server_user_tcp)
            if reassemble_payload(client_data) != expected_request:
                raise RuntimeError(f"{scenario} sent an unexpected HTTP request: {client_user_tcp!r}")
            expected_request_segments = (len(expected_request) + 63) // 64
            if len(client_data) != expected_request_segments:
                raise RuntimeError(f"{scenario} request TCP segmentation changed: {client_user_tcp!r}")
            expected_response_segments = (len(expected_response) + 63) // 64
            if reassemble_payload(server_data) != expected_response \
                    or len(server_data) != expected_response_segments:
                raise RuntimeError(f"{scenario} exact HTTP response/segments differ: {server_user_tcp!r}")
            contains(server_output,
                     f"NORTHSTAR_HTTP_SERVER_SUCCESS status={status} content_length={len(body)}".encode(),
                     f"server response status and exact Content-Length for {scenario}")
            if scenario in ("traversal", "invalid-83"):
                contains(server_output, b"NORTHSTAR_HTTP_SERVER_PATH_REJECTED reason=invalid_or_traversal",
                         f"strict 8.3 path rejection for {scenario}")
            elif scenario == "missing":
                contains(server_output, b"NORTHSTAR_HTTP_SERVER_FILE_MISSING file=MISSING.TXT status=404",
                         "missing FAT16 file returns bounded 404")
            elif scenario == "extensionless":
                contains(server_output,
                         f"NORTHSTAR_HTTP_SERVER_FILE_READ_OK file=README bytes={len(EXTENSIONLESS_BODY)} source=fat16_root".encode(),
                         "valid extensionless 8.3 file was read from FAT16")
            elif scenario == "oversize":
                contains(server_output,
                         b"NORTHSTAR_HTTP_SERVER_FILE_REJECTED reason=body_limit file=LARGE.BIN limit=4096 probed=4097",
                         "4097-byte file is rejected after a bounded 4097-byte probe")
            elif scenario == "boundary":
                contains(server_output,
                         b"NORTHSTAR_HTTP_SERVER_FILE_READ_OK file=BOUNDARY.BIN bytes=4096 source=fat16_root",
                         "4096-byte file boundary was read from FAT16")
            elif scenario == "nested":
                contains(server_output,
                         f"NORTHSTAR_HTTP_SERVER_FILE_READ_OK file=WEB/ASSETS/NOTE.TXT bytes={len(NESTED_BODY)} source=fat16_subdirectory".encode(),
                         "three-component file was read from FAT16 subdirectories")
            cleanup_marker = b"NORTHSTAR_UDP_USER_API_KERNEL_OK root_exit=0 udp_slots_released=1 fault_contained=0"
            client_cursor, client_output = shell.wait_for(client[0], client[2], cleanup_marker,
                                                          client_cursor, 60)
            dns_cursor, dns_output = shell.wait_for(dns[0], dns[2], cleanup_marker,
                                                    dns_cursor, 60)
            server_cursor, server_output = shell.wait_for(server[0], server[2], cleanup_marker,
                                                          server_cursor, 60)
            for node, output, description in (
                (client, client_output, f"{scenario} client UDP cleanup"),
                (dns, dns_output, f"{scenario} DNS guest UDP cleanup"),
                (server, server_output, f"{scenario} HTTP guest cleanup"),
            ):
                tail = shell.serial_bytes(node[2])
                contains(tail, b"NORTHSTAR_UDP_USER_API_KERNEL_OK root_exit=0 udp_slots_released=1 fault_contained=0",
                         description)
                if b"NORTHSTAR_KERNEL_FAIL" in tail:
                    raise RuntimeError(f"{description} guest reported a kernel invariant failure")
            dhcp_checks(relay, include_dns=True)
            print(f"PASS: {scenario} returned exact status={status}, Content-Length={len(body)}, and body over TCP")
        else:
            client_cursor, client_output = shell.wait_for(
                client[0], client[2], b"NORTHSTAR_HTTP_GET_EXPECTED_FAILURE", client_cursor, 180,
            )
            contains(client_output, b"NORTHSTAR_HTTP_GET_EXPECTED_FAILURE", "bounded expected failure")
            if scenario == "no-dns":
                contains(client_output, b"reason=dns_no_server udp_open=0 tcp_open=0",
                         "missing DHCP DNS option returns before UDP/TCP socket creation")
                dhcp_checks(relay, include_dns=False)
                if relay.tcp_events:
                    raise RuntimeError(f"HTTP TCP opened despite no DHCP DNS: {relay.tcp_events!r}")
                print("PASS: DHCP lease without option 6 returned before DNS datagram and before TCP connection")
            elif scenario == "nxdomain":
                contains(client_output, b"reason=nxdomain udp_closed=1 tcp_open=0",
                         "NXDOMAIN closed the DNS UDP handle before TCP connect")
                dns_cursor, dns_output = shell.wait_for(
                    dns[0], dns[2], b"NORTHSTAR_HTTP_DNS_RESPONDER_SUCCESS query=missing.northstar.test response=NXDOMAIN cpl3=1",
                    dns_cursor, 120,
                )
                dhcp_checks(relay, include_dns=True)
                if len(relay.dns_queries) != 1 or relay.tcp_events:
                    raise RuntimeError(f"NXDOMAIN should produce one DNS query and zero TCP frames; queries={relay.dns_queries!r}, tcp={relay.tcp_events!r}")
                cleanup_marker = b"NORTHSTAR_UDP_USER_API_KERNEL_OK root_exit=0 udp_slots_released=1 fault_contained=0"
                dns_cursor, dns_output = shell.wait_for(dns[0], dns[2], cleanup_marker,
                                                        dns_cursor, 60)
                contains(dns_output, cleanup_marker, "NXDOMAIN responder UDP slot cleanup")
                print("PASS: Northstar DNS guest returned NXDOMAIN; CPL3 resolver closed UDP and HTTP client opened no TCP socket")
            elif scenario == "invalid-host":
                contains(client_output, b"reason=invalid_target dns_open=0 tcp_open=0",
                         "malformed host rejected before DHCP/DNS/TCP")
                if relay.dhcp_events or relay.dns_queries or relay.tcp_events:
                    raise RuntimeError("invalid host emitted DHCP, DNS or TCP traffic")
                print("PASS: malformed bounded URL hostname was rejected before DHCP/DNS/TCP traffic")
            else:
                raise RuntimeError(f"unknown failure scenario {scenario}")
            cleanup_marker = b"NORTHSTAR_UDP_USER_API_KERNEL_OK root_exit=0 udp_slots_released=1 fault_contained=0"
            client_cursor, client_output = shell.wait_for(client[0], client[2], cleanup_marker,
                                                          client_cursor, 60)
            contains(client_output, cleanup_marker, f"{scenario} client UDP handle cleanup")
            if b"NORTHSTAR_KERNEL_FAIL" in shell.serial_bytes(client[2]):
                raise RuntimeError(f"{scenario} client reported a kernel invariant failure")
        if expect_dns_response and not relay.dns_responses:
            raise RuntimeError("expected DNS response frame was not observed from guest network")
    except Exception:
        for index, node in enumerate(nodes):
            output = shell.serial_bytes(node[2])
            print(f"GUEST_{index}_SERIAL_TAIL:\n{output[-7000:].decode(errors='replace')}")
        print("DHCP_TRACE:", relay.dhcp_events, relay.dhcp_xids)
        print("DNS_QUERY_TRACE:", [(src.hex(), dst.hex(), port, len(payload), side)
                                  for src, dst, _sport, port, payload, side in relay.dns_queries])
        print("DNS_RESPONSE_TRACE:", [(src.hex(), dst.hex(), port, len(payload), side)
                                     for src, dst, _sport, port, payload, side in relay.dns_responses])
        print("TCP_TRACE:", relay.tcp_events)
        print("ARP_TRACE:", relay.arp_events)
        raise
    finally:
        shell.stop(nodes)
        relay.close()

def type_shell_command(qmp_client, text: str) -> None:
    for character in text:
        if character.isupper():
            key = character.lower()
            shell.qmp_call(qmp_client, "input-send-event", {"events": [
                shell.qcode_event("shift", True), shell.qcode_event(key, True),
                shell.qcode_event(key, False), shell.qcode_event("shift", False),
            ]})
            time.sleep(0.003)
        elif character == ":":
            shell.qmp_call(qmp_client, "input-send-event", {"events": [
                shell.qcode_event("shift", True), shell.qcode_event("semicolon", True),
                shell.qcode_event("semicolon", False), shell.qcode_event("shift", False),
            ]})
            time.sleep(0.003)
        elif character == "/":
            shell.send_key(qmp_client, "slash")
        else:
            shell.type_text(qmp_client, character)

def run_shell_http_get_case(client_image: Path, client_disk: Path,
                            dns_image: Path, dns_disk: Path,
                            http_image: Path, http_disk: Path) -> None:
    test_dir = BUILD_DIR / "http-default-shell-command-qemu"
    test_dir.mkdir(parents=True, exist_ok=True)
    relay = HttpDhcpL2Switch(include_dns=True)
    nodes = []
    try:
        dns = shell.launch(test_dir / "dns.serial", test_dir / "dns.qmp",
                           dns_disk, dns_image, guest_network(relay, 1, DNS_MAC))
        nodes.append(dns)
        server = shell.launch(test_dir / "http.serial", test_dir / "http.qmp",
                              http_disk, http_image, guest_network(relay, 2, HTTP_MAC))
        nodes.append(server)
        client = shell.launch(test_dir / "client.serial", test_dir / "client.qmp",
                              client_disk, client_image, guest_network(relay, 0, CLIENT_MAC))
        nodes.append(client)
        shell.qmp_call(dns[1], "cont")
        dns_cursor, dns_output = shell.wait_for(
            dns[0], dns[2], b"NORTHSTAR_HTTP_DNS_RESPONDER_READY port=53 address=192.0.2.3 cpl3=1",
            0, 90,
        )
        shell.qmp_call(server[1], "cont")
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_HTTP_SERVER_READY port=8088", 0, 90,
        )
        shell.qmp_call(client[1], "cont")
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=640",
            0, 90,
        )
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"northstar# ", client_cursor, 45,
        )
        type_shell_command(client[1], "mkdir HTTPDIR\n")
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"directory created", client_cursor, 45,
        )
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"northstar# ", client_cursor, 45,
        )
        type_shell_command(client[1], "cd HTTPDIR\n")
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"northstar# ", client_cursor, 45,
        )
        type_shell_command(client[1], "pwd\n")
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"/HTTPDIR\r\n", client_cursor, 45,
        )
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"northstar# ", client_cursor, 45,
        )
        command = "http-get http://northstar.test:8088/BOUNDARY.BIN FETCHED.BIN\n"
        type_shell_command(client[1], command)
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_HTTP_GET_START url=http://northstar.test:8088/BOUNDARY.BIN",
            client_cursor, 90,
        )
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_HTTP_GET_DHCP_OK syscall=25 lease_snapshot=ready",
            client_cursor, 180,
        )
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_HTTP_GET_RESOLVED host=northstar.test address=192.0.2.2 source=dhcp_dns_snapshot",
            client_cursor, 180,
        )
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_HTTP_GET_SAVED path=FETCHED.BIN bytes=4096",
            client_cursor, 180,
        )
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_HTTP_GET_SUCCESS status=200 content_length=4096",
            client_cursor, 180,
        )
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"child exit code: 0", client_cursor, 90,
        )
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"northstar# ", client_cursor, 45,
        )
        cat_start = client_cursor
        type_shell_command(client[1], "cat FETCHED.BIN\n")
        client_cursor, cat_output = shell.wait_for(
            client[0], client[2], BOUNDARY_BODY, cat_start, 90,
        )
        client_cursor, cat_output = shell.wait_for(
            client[0], client[2], b"northstar# ", client_cursor, 45,
        )
        contains(cat_output[cat_start:], BOUNDARY_BODY,
                 "cat read back all 4096 exact HTTP bytes saved to FAT16")
        type_shell_command(client[1],
            "http-get http://northstar.test:8088/BOUNDARY.BIN ../BAD.TXT\n")
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_HTTP_GET_FAIL reason=save_name",
            client_cursor, 45,
        )
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"child exit code: 1", client_cursor, 45,
        )
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"northstar# ", client_cursor, 45,
        )
        type_shell_command(client[1], "http-get " + "x" * 129 + "\n")
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"error: http-get arguments exceed the 128-byte limit",
            client_cursor, 45,
        )
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"northstar# ", client_cursor, 45,
        )
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_HTTP_SERVER_SUCCESS status=200 content_length=4096",
            server_cursor, 180,
        )
        dns_cursor, dns_output = shell.wait_for(
            dns[0], dns[2], b"NORTHSTAR_HTTP_DNS_RESPONDER_SUCCESS query=northstar.test A=192.0.2.2 cpl3=1",
            dns_cursor, 180,
        )
        contains(client_output, BOUNDARY_BODY, "shell-launched client printed exact 4096-byte HTTP response body")
        contains(server_output, b"NORTHSTAR_HTTP_SERVER_FILE_READ_OK file=BOUNDARY.BIN bytes=4096 source=fat16_root",
                 "HTTP responder read the exact 4096-byte FAT16 root file")
        client_tcp = get_tcp_payloads(relay, source_side=0, source_ip=CLIENT_IP,
                                      destination_ip=HTTP_IP, source_port=None,
                                      destination_port=8088)
        server_tcp = get_tcp_payloads(relay, source_side=2, source_ip=HTTP_IP,
                                      destination_ip=CLIENT_IP, source_port=8088,
                                      destination_port=None)
        client_data = [event for event in client_tcp if event["payload"]]
        server_data = unique_tcp_payloads(server_tcp)
        shell_request = http_request(b"/BOUNDARY.BIN", b"northstar.test:8088")
        shell_response = http_response(200, BOUNDARY_BODY)
        if len(client_data) != (len(shell_request) + 63) // 64 \
                or reassemble_payload(client_data) != shell_request:
            raise RuntimeError(f"shell-launched client sent a different GET request: {client_tcp!r}")
        expected_server_segments = (len(shell_response) + 63) // 64
        if len(server_data) != expected_server_segments or reassemble_payload(server_data) != shell_response:
            raise RuntimeError(f"shell-launched client received different HTTP bytes: {server_tcp!r}")
        if relay.errors:
            raise RuntimeError(f"L2 relay errors during shell HTTP GET: {relay.errors!r}")
        dhcp_checks(relay, include_dns=True)
        if b"NORTHSTAR_KERNEL_FAIL" in shell.serial_bytes(client[2]):
            raise RuntimeError("default shell guest reported a kernel invariant failure")
        if shell.serial_bytes(client[2]).count(b"NORTHSTAR_HTTP_GET_START") != 1:
            raise RuntimeError("over-limit URL unexpectedly launched another HTTP child")
        print("PASS: default OS_ROOT shell launched HTTPGET.ELF from FAT16 with a bounded URL argument")
        print("PASS: shell child completed DHCP, DNS, HTTP GET, saved all 4096 bytes to FAT16, and verified them with cat")
        print("NORTHSTAR_HTTP_SHELL_QEMU_OK default_shell=1 child_elf=HTTPGET.ELF dhcp=1 dns=1 tcp=1 body_4096_saved=1 cat_verified=1 child_wait=1")
    except Exception:
        for index, node in enumerate(nodes):
            output = shell.serial_bytes(node[2])
            print(f"GUEST_{index}_SERIAL_TAIL:\n{output[-7000:].decode(errors='replace')}")
        print("DHCP_TRACE:", relay.dhcp_events, relay.dhcp_xids)
        print("DNS_QUERY_TRACE:", [(src.hex(), dst.hex(), port, len(payload), side)
                                  for src, dst, _sport, port, payload, side in relay.dns_queries])
        print("TCP_TRACE:", relay.tcp_events)
        raise
    finally:
        shell.stop(nodes)
        relay.close()

def run_literal_pair(client_image: Path, client_disk: Path,
                    server_image: Path, server_disk: Path) -> None:
    test_dir = BUILD_DIR / "http-ipv4-literal-two-guest-qemu"
    test_dir.mkdir(parents=True, exist_ok=True)
    relay = tcp_pair.EthernetRelay()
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
        server = shell.launch(test_dir / "server.serial", test_dir / "server.qmp",
                              server_disk, server_image, server_network)
        nodes.append(server)
        client = shell.launch(test_dir / "client.serial", test_dir / "client.qmp",
                              client_disk, client_image, client_network)
        nodes.append(client)
        shell.qmp_call(server[1], "cont")
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_HTTP_SERVER_READY port=8088", 0, 90,
        )
        shell.qmp_call(client[1], "cont")
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_HTTP_GET_START url=http://192.0.2.2:8088/INDEX.HTM",
            0, 90,
        )
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_HTTP_GET_SUCCESS status=200 content_length=42 body=",
            client_cursor, 180,
        )
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_HTTP_SERVER_SUCCESS", server_cursor, 120,
        )
        contains(client_output, b"NORTHSTAR_HTTP_GET_REQUEST bytes=68 host=192.0.2.2 path=/INDEX.HTM",
                 "IPv4-literal GET request and Host port")
        contains(server_output, b"NORTHSTAR_NET_TCP_USER_ACCEPT task=2",
                 "IPv4-literal CPL3 responder accepted the GET")
        contains(server_output, b"NORTHSTAR_HTTP_SERVER_FILE_READ_OK file=INDEX.HTM bytes=42 source=fat16_root",
                 "IPv4-literal responder read the custom FAT16 file")
        client_data = [event for event in relay.tcp_events
                       if event["source_ip"] == bytes((192, 0, 2, 1))
                       and event["destination_ip"] == HTTP_IP
                       and event["destination_port"] == 8088 and event["payload"]]
        if len(client_data) != 2 or reassemble_payload(client_data) != REQUEST_LITERAL:
            raise RuntimeError(f"existing IPv4-literal client path changed: {client_data!r}")
        server_user_tcp = [event for event in relay.tcp_events
                           if event["source_ip"] == HTTP_IP
                           and event["destination_ip"] == bytes((192, 0, 2, 1))
                           and event["source_port"] == 8088 and event["payload"]]
        expected_server_segments = (len(HTTP_RESPONSE) + 63) // 64
        if reassemble_payload(server_user_tcp) != HTTP_RESPONSE \
                or len(server_user_tcp) != expected_server_segments:
            raise RuntimeError("IPv4-literal HTTP response did not match the exact FAT16 file bytes")
        tx = re.search(rb"NORTHSTAR_NET_TCP_USER_TX bytes=(\d+) segments=(\d+) mss=64 acknowledged=all",
                       server_output)
        if tx is None or (int(tx.group(1)), int(tx.group(2))) != (
            len(HTTP_RESPONSE), expected_server_segments
        ):
            raise RuntimeError("IPv4-literal responder TCP segmentation marker changed")
        contains(client_output, FAT16_BODY, "IPv4-literal HTTP client received exact FAT16 file bytes")
        contains(server_output, b"NORTHSTAR_HTTP_SERVER_SUCCESS status=200 content_length=42",
                 "IPv4-literal server returned exact Content-Length")
        for output in (client_output, server_output):
            if b"NORTHSTAR_HTTP_GET_FAIL" in output or b"NORTHSTAR_HTTP_SERVER_FAIL" in output:
                raise RuntimeError("IPv4-literal guest reported an application failure")
        print("PASS: preserved IPv4-literal HTTP/1.0 client path across two Northstar BIOS/FAT16 CPL3 guests")
        print("NORTHSTAR_HTTP_LITERAL_QEMU_OK direct_ipv4=192.0.2.2 host_header=1 path=1 status=200 body=1")
    except Exception:
        for index, node in enumerate(nodes):
            output = shell.serial_bytes(node[2])
            print(f"GUEST_{index}_SERIAL_TAIL:\n{output[-7000:].decode(errors='replace')}")
        print("TCP_TRACE:", relay.tcp_events)
        raise
    finally:
        shell.stop(nodes)
        relay.close()
def run_shell_http_serve_case(shell_image: Path, shell_disk: Path,
                              dns_image: Path, dns_disk: Path,
                              tcp_probe_elf: Path) -> None:
    test_dir = BUILD_DIR / "http-default-shell-serve-qemu"
    test_dir.mkdir(parents=True, exist_ok=True)
    server_disk = test_dir / "server-fat16.img"
    client_disk = test_dir / "client-fat16.img"
    server_boot = test_dir / "server-kernel.img"
    client_boot = test_dir / "client-kernel.img"
    shutil.copyfile(shell_disk, server_disk)
    shutil.copyfile(shell_disk, client_disk)
    shutil.copyfile(shell_image, server_boot)
    shutil.copyfile(shell_image, client_boot)
    add_fat16_root_files(server_disk)
    add_fat16_root_files(client_disk, {"NETDENY.ELF": tcp_probe_elf.read_bytes()})
    relay = HttpDhcpL2Switch(include_dns=True)
    nodes = []
    try:
        server = shell.launch(test_dir / "server.serial", test_dir / "server.qmp",
                              server_disk, server_boot,
                              guest_network(relay, 2, HTTP_MAC))
        nodes.append(server)
        client = shell.launch(test_dir / "client.serial", test_dir / "client.qmp",
                              client_disk, client_boot,
                              guest_network(relay, 0, CLIENT_MAC))
        nodes.append(client)
        shell.qmp_call(server[1], "cont")
        server_cursor, _ = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=640",
            0, 90,
        )
        server_cursor, _ = shell.wait_for(server[0], server[2], b"northstar# ", server_cursor, 45)
        shell.qmp_call(client[1], "cont")
        client_cursor, _ = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=640",
            0, 90,
        )
        client_cursor, _ = shell.wait_for(client[0], client[2], b"northstar# ", client_cursor, 45)

        probe_start = client_cursor
        type_shell_command(client[1], "run NETDENY.ELF\n")
        client_cursor, probe_output = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_TCP_CAPABILITY_DENIED_OK tcp=8 dhcp=1 udp_open=1 denied=10",
            probe_start, 90,
        )
        contains(probe_output[probe_start:],
                 b"NORTHSTAR_TCP_CAPABILITY_DENIED_OK tcp=8 dhcp=1 udp_open=1 denied=10",
                 "ordinary dynamic root child denied all TCP, DHCP and UDP-open syscalls")
        client_cursor, _ = shell.wait_for(client[0], client[2], b"child exit code: 0", client_cursor, 45)
        client_cursor, _ = shell.wait_for(client[0], client[2], b"northstar# ", client_cursor, 45)

        help_start = server_cursor
        type_shell_command(server[1], "help\n")
        server_cursor, _ = shell.wait_for(server[0], server[2], b"northstar# ", help_start, 45)
        contains(shell.serial_bytes(server[2])[help_start:server_cursor], b"http-serve",
                 "help lists the directly usable http-serve command")
        type_shell_command(server[1], "http-serve extra\n")
        server_cursor, server_output = shell.wait_for(
            server[0], server[2], b"usage: http-serve", server_cursor, 45,
        )
        server_cursor, _ = shell.wait_for(server[0], server[2], b"northstar# ", server_cursor, 45)

        idle_start = server_cursor
        type_shell_command(server[1], "http-serve\n")
        server_cursor, _ = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_HTTP_SERVER_READY port=8088 limit=5", idle_start, 90,
        )
        idle_marker = b"NORTHSTAR_HTTP_SERVER_STOP requests=0 limit=5 reason=accept_timeout listener_closed=1"
        server_cursor, _ = shell.wait_for(server[0], server[2], idle_marker, server_cursor, 180)
        server_cursor, _ = shell.wait_for(server[0], server[2], b"child exit code: 0", server_cursor, 90)
        server_cursor, _ = shell.wait_for(server[0], server[2], b"northstar# ", server_cursor, 45)
        idle_output = shell.serial_bytes(server[2])[idle_start:server_cursor]
        contains(idle_output, idle_marker, "idle HTTPD closed its listener after the bounded accept timeout")
        if any(event["destination_ip"] == HTTP_IP and event["destination_port"] == 8088
               for event in relay.tcp_events):
            raise RuntimeError("idle-shutdown scenario unexpectedly received a TCP connection")

        dns = shell.launch(test_dir / "dns.serial", test_dir / "dns.qmp",
                           dns_disk, dns_image, guest_network(relay, 1, DNS_MAC))
        nodes.append(dns)
        shell.qmp_call(dns[1], "cont")
        dns_cursor, _ = shell.wait_for(
            dns[0], dns[2], b"NORTHSTAR_HTTP_DNS_RESPONDER_READY port=53 address=192.0.2.3 cpl3=1",
            0, 90,
        )

        serve_start = server_cursor
        type_shell_command(server[1], "http-serve\n")
        server_cursor, _ = shell.wait_for(
            server[0], server[2], b"NORTHSTAR_HTTP_SERVER_READY port=8088 limit=5", serve_start, 90,
        )
        sequential_cases = (
            ("/README.TXT", 200, README_BODY),
            ("/MISSING.TXT", 404, b"Not Found\n"),
            ("/TOOLONG99.TXT", 400, b"Bad Request\n"),
            ("/WEB/ASSETS/NOTE.TXT", 200, NESTED_BODY),
            ("/LARGE.BIN", 413, b"Payload Too Large\n"),
        )
        for path, status, body in sequential_cases:
            url = f"http://northstar.test:8088{path}"
            client_start = client_cursor
            type_shell_command(client[1], f"http-get {url}\n")
            client_cursor, _ = shell.wait_for(
                client[0], client[2], f"NORTHSTAR_HTTP_GET_START url={url}".encode(), client_start, 90,
            )
            client_cursor, _ = shell.wait_for(
                client[0], client[2], b"NORTHSTAR_HTTP_GET_DHCP_OK syscall=25 lease_snapshot=ready",
                client_cursor, 180,
            )
            client_cursor, _ = shell.wait_for(
                client[0], client[2],
                b"NORTHSTAR_HTTP_GET_RESOLVED host=northstar.test address=192.0.2.2 source=dhcp_dns_snapshot",
                client_cursor, 180,
            )
            success_marker = (
                f"NORTHSTAR_HTTP_GET_SUCCESS status={status} content_length={len(body)}"
            ).encode()
            client_cursor, _ = shell.wait_for(
                client[0], client[2], success_marker, client_cursor, 180,
            )
            client_cursor, _ = shell.wait_for(
                client[0], client[2], b"child exit code: 0", client_cursor, 90,
            )
            client_cursor, _ = shell.wait_for(
                client[0], client[2], b"northstar# ", client_cursor, 45,
            )
            client_output = shell.serial_bytes(client[2])[client_start:client_cursor]
            contains(client_output, body, f"shell http-get received exact response body for {path}")

        overflow_start = client_cursor
        overflow_url = "http://northstar.test:8088/README.TXT"
        type_shell_command(client[1], f"http-get {overflow_url}\n")
        client_cursor, _ = shell.wait_for(
            client[0], client[2], f"NORTHSTAR_HTTP_GET_START url={overflow_url}".encode(),
            overflow_start, 90,
        )
        client_cursor, _ = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_HTTP_GET_DHCP_OK syscall=25 lease_snapshot=ready",
            client_cursor, 180,
        )
        client_cursor, _ = shell.wait_for(
            client[0], client[2],
            b"NORTHSTAR_HTTP_GET_RESOLVED host=northstar.test address=192.0.2.2 source=dhcp_dns_snapshot",
            client_cursor, 180,
        )
        client_cursor, _ = shell.wait_for(
            client[0], client[2], b"NORTHSTAR_HTTP_GET_FAIL reason=connect", client_cursor, 120,
        )
        client_cursor, _ = shell.wait_for(
            client[0], client[2], b"child exit code: 1", client_cursor, 90,
        )
        client_cursor, _ = shell.wait_for(client[0], client[2], b"northstar# ", client_cursor, 45)
        overflow_output = shell.serial_bytes(client[2])[overflow_start:client_cursor]
        contains(overflow_output, b"NORTHSTAR_HTTP_GET_FAIL reason=connect",
                 "the sixth connection failed after the fixed request budget")
        contains(overflow_output,
                 b"NORTHSTAR_NET_TCP_FAILURE phase=user_handshake reason=refused",
                 "the sixth connection received an immediate TCP refusal after listener close")

        stop_marker = b"NORTHSTAR_HTTP_SERVER_STOP requests=5 limit=5 reason=request_limit listener_closed=1"
        server_cursor, _ = shell.wait_for(server[0], server[2], stop_marker, server_cursor, 120)
        server_cursor, _ = shell.wait_for(server[0], server[2], b"child exit code: 0", server_cursor, 90)
        server_cursor, _ = shell.wait_for(server[0], server[2], b"northstar# ", server_cursor, 45)
        reset_marker = b"NORTHSTAR_NET_TCP_CLOSED_PORT_RESET port=8088"
        server_cursor, _ = shell.wait_for(server[0], server[2], reset_marker, server_cursor, 45)
        server_output = shell.serial_bytes(server[2])[serve_start:server_cursor]
        contains(server_output, stop_marker, "HTTPD closed the listener exactly at its five-request cap")
        for count, (_path, status, _body) in enumerate(sequential_cases, start=1):
            contains(server_output,
                     f"NORTHSTAR_HTTP_SERVER_REQUEST_COMPLETE count={count} status={status}".encode(),
                     f"HTTPD reset state and completed sequential response {count} with status {status}")
        if server_output.count(b"NORTHSTAR_HTTP_SERVER_REQUEST_COMPLETE") != len(sequential_cases):
            raise RuntimeError("HTTPD completed more or fewer than five bounded sequential requests")
        accepted_tasks = re.findall(rb"NORTHSTAR_NET_TCP_USER_ACCEPT task=(\d+)", server_output)
        if len(accepted_tasks) != len(sequential_cases) or len(set(accepted_tasks)) != 1:
            raise RuntimeError(f"HTTPD did not accept exactly five connections in one responder task: {accepted_tasks!r}")
        contains(server_output, b"NORTHSTAR_HTTP_SERVER_FILE_READ_OK file=WEB/ASSETS/NOTE.TXT",
                 "HTTPD served a nested file after prior 404 and 400 responses")
        contains(server_output, b"NORTHSTAR_HTTP_SERVER_FILE_REJECTED reason=body_limit file=LARGE.BIN limit=4096 probed=4097",
                 "HTTPD preserved the 4,096-byte body cap after earlier requests")

        client_tcp = get_tcp_payloads(relay, source_side=0, source_ip=CLIENT_IP,
                                      destination_ip=HTTP_IP, source_port=None,
                                      destination_port=8088)
        server_tcp = get_tcp_payloads(relay, source_side=2, source_ip=HTTP_IP,
                                      destination_ip=CLIENT_IP, source_port=8088,
                                      destination_port=None)
        client_data_by_port: dict[int, list[dict[str, object]]] = {}
        server_data_by_port: dict[int, list[dict[str, object]]] = {}
        for event in client_tcp:
            if event["payload"]:
                client_data_by_port.setdefault(int(event["source_port"]), []).append(event)
        for event in server_tcp:
            if event["payload"]:
                server_data_by_port.setdefault(int(event["destination_port"]), []).append(event)
        if len(client_data_by_port) != len(sequential_cases) \
                or len(server_data_by_port) != len(sequential_cases):
            raise RuntimeError("wire trace did not contain exactly five independent HTTP data flows")
        successful_ports: set[int] = set()
        for path, status, body in sequential_cases:
            expected_request = http_request(path.encode(), b"northstar.test:8088")
            matching_ports = [port for port, events in client_data_by_port.items()
                              if reassemble_payload(events) == expected_request]
            if len(matching_ports) != 1:
                raise RuntimeError(f"HTTP request wire bytes were not exact for {path}: {client_tcp!r}")
            source_port = matching_ports[0]
            successful_ports.add(source_port)
            request_events = client_data_by_port[source_port]
            if len(request_events) != (len(expected_request) + 63) // 64:
                raise RuntimeError(f"HTTP request segmentation changed for {path}: {request_events!r}")
            expected_response = http_response(status, body)
            response_events = server_data_by_port.get(source_port, [])
            if reassemble_payload(response_events) != expected_response \
                    or len(response_events) != (len(expected_response) + 63) // 64:
                raise RuntimeError(f"exact HTTP response bytes/status differed for {path}: {response_events!r}")
        client_syn_ports = {
            int(event["source_port"]) for event in client_tcp
            if int(event["flags"]) & 0x02 and not int(event["flags"]) & 0x10
        }
        if len(client_syn_ports) != len(sequential_cases) + 1 \
                or not successful_ports.issubset(client_syn_ports):
            raise RuntimeError(f"expected five HTTP connections and one failed sixth handshake: {client_tcp!r}")
        overflow_ports = client_syn_ports - successful_ports
        if len(overflow_ports) != 1:
            raise RuntimeError(f"expected exactly one sixth connection attempt: {overflow_ports!r}")
        overflow_port = next(iter(overflow_ports))
        if client_data_by_port.get(overflow_port) or server_data_by_port.get(overflow_port):
            raise RuntimeError("the sixth connection carried HTTP request or response payload after listener close")
        overflow_syns = [event for event in client_tcp
                         if int(event["source_port"]) == overflow_port
                         and int(event["flags"]) & 0x02
                         and not int(event["flags"]) & 0x10]
        if len(overflow_syns) != 1 or overflow_syns[0]["payload"]:
            raise RuntimeError(f"closed-port refusal was not prompt and payload-free: {overflow_syns!r}")
        overflow_syn = overflow_syns[0]
        closed_port_resets = [event for event in server_tcp
                              if int(event["destination_port"]) == overflow_port]
        if len(closed_port_resets) != 1:
            raise RuntimeError(f"closed-port attempt did not receive exactly one TCP response: {closed_port_resets!r}")
        reset = closed_port_resets[0]
        expected_ack = (int(overflow_syn["sequence"]) + 1) & 0xffffffff
        if reset["source_ip"] != HTTP_IP or reset["destination_ip"] != CLIENT_IP \
                or int(reset["source_port"]) != 8088 \
                or int(reset["destination_port"]) != overflow_port \
                or int(reset["flags"]) != 0x14 \
                or int(reset["sequence"]) != 0 \
                or int(reset["acknowledgement"]) != expected_ack \
                or reset["payload"] \
                or not reset["ip_checksum_valid"] or not reset["tcp_checksum_valid"]:
            raise RuntimeError(f"closed-port RST|ACK fields/checksums were invalid: SYN={overflow_syn!r}, RST={reset!r}")
        contains(server_output, reset_marker,
                 "kernel handled the sixth SYN after the HTTP listener closed")
        dns_output = shell.serial_bytes(dns[2])[dns_cursor:]
        dns_success_marker = b"NORTHSTAR_HTTP_DNS_RESPONDER_SUCCESS query=northstar.test A=192.0.2.2 cpl3=1"
        if dns_output.count(dns_success_marker) != 6 \
                or b"NORTHSTAR_HTTP_DNS_RESPONDER_STOP max_queries_reached=1" not in dns_output:
            raise RuntimeError("the bounded DNS guest did not answer and clean up after all six hostname lookups")
        dns_responses = [response for response in relay.dns_responses
                         if response[0] == DNS_IP and response[1] == CLIENT_IP
                         and response[2] == 53 and response[5] == 1]
        if len(dns_responses) != 6:
            raise RuntimeError(f"expected six DNS answers from the separate .3 guest: {dns_responses!r}")
        dhcp_checks(relay, include_dns=True)
        for index, node in enumerate(nodes):
            if b"NORTHSTAR_KERNEL_FAIL" in shell.serial_bytes(node[2]):
                raise RuntimeError(f"default HTTP shell guest {index} reported a kernel invariant failure")
        if shell.serial_bytes(server[2]).count(b"NORTHSTAR_HTTP_SERVER_START port=8088 limit=5") != 2:
            raise RuntimeError("idle and multi-request HTTPD runs did not start exactly once each")
        print("PASS: default shell HTTPD stopped after bounded idle, then served five exact sequential requests (200/404/400/200/413); sixth handshake received an exact checksum-valid closed-port RST|ACK")
        print("PASS: ordinary dynamic root child was denied TCP 30-37, DHCP, and UDP-open")
        print("NORTHSTAR_HTTP_SERVE_SHELL_QEMU_OK command=http-serve child_elf=HTTPD.ELF sequential_requests=5 idle_timeout=1 request_limit=1 sixth_handshake_refused=1 exact_wire=1 dhcp=1 dns=1 child_wait=1 prompt=1 tcp_permissions=narrow")
    except Exception:
        for index, node in enumerate(nodes):
            output = shell.serial_bytes(node[2])
            print(f"GUEST_{index}_SERIAL_TAIL:\n{output[-7000:].decode(errors='replace')}")
        print("DHCP_TRACE:", relay.dhcp_events, relay.dhcp_xids)
        print("DNS_QUERY_TRACE:", relay.dns_queries)
        print("TCP_TRACE:", relay.tcp_events)
        print("RELAY_ERRORS:", relay.errors)
        raise
    finally:
        shell.stop(nodes)
        relay.close()

def run_httpd_capability_probe_case(image: Path, disk: Path) -> None:
    test_dir = BUILD_DIR / "httpd-capability-probe-qemu"
    test_dir.mkdir(parents=True, exist_ok=True)
    node = None
    try:
        node = shell.launch(test_dir / "probe.serial", test_dir / "probe.qmp", disk, image)
        shell.qmp_call(node[1], "cont")
        cursor, _ = shell.wait_for(
            node[0], node[2], b"NORTHSTAR_KEYBOARD_READY irq=1 scan=set1 queue=64 line=640", 0, 90,
        )
        cursor, _ = shell.wait_for(node[0], node[2], b"northstar# ", cursor, 45)
        type_shell_command(node[1], "http-serve\n")
        cursor, output = shell.wait_for(
            node[0], node[2],
            b"NORTHSTAR_HTTPD_CAPABILITY_DENIED_OK connect=1 dhcp=1 udp_open=1",
            cursor, 90,
        )
        cursor, output = shell.wait_for(node[0], node[2], b"child exit code: 0", cursor, 45)
        cursor, output = shell.wait_for(node[0], node[2], b"northstar# ", cursor, 45)
        contains(output, b"operation=connect reason=capability_not_granted",
                 "HTTPD's connect syscall was denied by the kernel capability gate")
        contains(output, b"NORTHSTAR_NET_UDP_USER_DENIED",
                 "HTTPD's UDP socket open syscall was denied by the kernel capability gate")
        if b"NORTHSTAR_KERNEL_FAIL" in shell.serial_bytes(node[2]):
            raise RuntimeError("HTTPD capability-probe guest reported a kernel invariant failure")
        print("PASS: HTTPD.ELF received only server TCP operations; connect, DHCP and UDP open were denied")
        print("NORTHSTAR_HTTPD_CAPABILITY_QEMU_OK connect_denied=1 dhcp_denied=1 udp_open_denied=1")
    finally:
        if node is not None:
            shell.stop([node])

def main() -> None:
    client_sources = (
        "user_http_get.c", "user_http_url.c", "user_http_response.c",
        "user_dns_resolver.c", "user_dns_wire.c",
    )
    dns_sources = ("user_http_dns_responder.c", "user_dns_wire.c")
    client_elf = build_c_elf("client-hostname", client_sources)
    no_dns_elf = build_c_elf("client-no-dns", client_sources,
                             ("NORTHSTAR_HTTP_NO_DNS_TEST=1",))
    nxdomain_elf = build_c_elf("client-nxdomain", client_sources,
                              ("NORTHSTAR_HTTP_NXDOMAIN_TEST=1",))
    invalid_elf = build_c_elf("client-invalid-host", client_sources,
                             ("NORTHSTAR_HTTP_INVALID_TARGET_TEST=1",))
    literal_elf = build_c_elf("client-ipv4-literal", client_sources,
                             ("NORTHSTAR_HTTP_LITERAL_TEST=1",))
    response_test_elfs = {
        name: build_c_elf(f"client-{name}", client_sources, (define,))
        for name, define in (
            ("missing", "NORTHSTAR_HTTP_TEST_404=1"),
            ("extensionless", "NORTHSTAR_HTTP_TEST_EXTENSIONLESS=1"),
            ("nested", "NORTHSTAR_HTTP_TEST_NESTED=1"),
            ("traversal", "NORTHSTAR_HTTP_TEST_TRAVERSAL=1"),
            ("invalid-83", "NORTHSTAR_HTTP_TEST_INVALID_83=1"),
            ("oversize", "NORTHSTAR_HTTP_TEST_TOO_LARGE=1"),
            ("boundary", "NORTHSTAR_HTTP_TEST_BOUNDARY=1"),
        )
    }
    server_elf = build_c_elf("server-hostname", ("user_http_responder.c",),
                             ("NORTHSTAR_HTTP_MAX_REQUESTS=1",))
    literal_server_elf = build_c_elf("server-ipv4-literal", ("user_http_responder.c",),
                                    ("NORTHSTAR_HTTP_LITERAL_TEST=1",
                                     "NORTHSTAR_HTTP_MAX_REQUESTS=1"))
    dns_a_elf = build_c_elf("dns-a", dns_sources)
    dns_multi_elf = build_c_elf("dns-multi-query", dns_sources,
                                ("NORTHSTAR_HTTP_DNS_MAX_QUERIES=6",))
    dns_nx_elf = build_c_elf("dns-nxdomain", dns_sources,
                            ("NORTHSTAR_HTTP_DNS_NXDOMAIN_TEST=1",))
    tcp_probe_elf = build_c_elf("tcp-capability-probe", ("user_tcp_capability_probe.c",))
    httpd_probe_elf = build_c_elf(
        "httpd-capability-probe", ("user_tcp_capability_probe.c",),
        ("NORTHSTAR_HTTPD_CAPABILITY_PROBE=1",),
    )
    print("PASS: HTTP URL/parser and DNS resolver library ELFs compile with freestanding -Werror flags")
    client_image, client_disk = build_guest("client-hostname", client_elf)
    no_dns_image, no_dns_disk = build_guest("client-no-dns", no_dns_elf)
    nxdomain_image, nxdomain_disk = build_guest("client-nxdomain", nxdomain_elf)
    invalid_image, invalid_disk = build_guest("client-invalid-host", invalid_elf)
    literal_image, literal_disk = build_guest("client-ipv4-literal", literal_elf)
    response_test_guests = {
        name: build_guest(f"client-{name}", elf)
        for name, elf in response_test_elfs.items()
    }
    server_image, server_disk = build_guest("server-hostname", server_elf)
    literal_server_image, literal_server_disk = build_guest("server-ipv4-literal", literal_server_elf)
    add_fat16_root_files(server_disk)
    add_fat16_root_files(literal_server_disk)
    dns_a_image, dns_a_disk = build_guest("dns-a", dns_a_elf)
    dns_multi_image, dns_multi_disk = build_guest("dns-multi-query", dns_multi_elf)
    dns_nx_image, dns_nx_disk = build_guest("dns-nxdomain", dns_nx_elf)
    shell_image, shell_disk = build_default_shell_guest()
    httpd_probe_image, httpd_probe_disk = build_default_shell_guest(
        "httpd-capability-probe", httpd_probe_elf,
    )
    run_three_guest_case(client_image, client_disk, dns_a_image, dns_a_disk,
                         server_image, server_disk, scenario="hostname",
                         include_dns=True, expect_dns_response=True)
    run_three_guest_case(no_dns_image, no_dns_disk, dns_a_image, dns_a_disk,
                         server_image, server_disk, scenario="no-dns",
                         include_dns=False, expect_dns_response=False)
    run_three_guest_case(nxdomain_image, nxdomain_disk, dns_nx_image, dns_nx_disk,
                         server_image, server_disk, scenario="nxdomain",
                         include_dns=True, expect_dns_response=True)
    run_three_guest_case(invalid_image, invalid_disk, dns_a_image, dns_a_disk,
                         server_image, server_disk, scenario="invalid-host",
                         include_dns=True, expect_dns_response=False)
    for scenario, (test_image, test_disk) in response_test_guests.items():
        run_three_guest_case(test_image, test_disk, dns_a_image, dns_a_disk,
                             server_image, server_disk, scenario=scenario,
                             include_dns=True, expect_dns_response=True)
    run_literal_pair(literal_image, literal_disk, literal_server_image, literal_server_disk)
    run_shell_http_get_case(shell_image, shell_disk, dns_a_image, dns_a_disk,
                            server_image, server_disk)
    run_shell_http_serve_case(shell_image, shell_disk, dns_multi_image, dns_multi_disk,
                              tcp_probe_elf)
    run_httpd_capability_probe_case(httpd_probe_image, httpd_probe_disk)
    print("NORTHSTAR_HTTP_HOSTNAME_TESTS_OK hostname=1 ipv4_literal=1 no_dns=1 nxdomain=1 invalid_host=1 fat16_404=1 nested_fat16=1 traversal=1 invalid_83=1 body_4096=1 body_4097_rejected=1 shell_httpget_nonroot_cwd=1 shell_httpserve=1 child_tcp_denied=1 httpd_connect_dhcp_udp_denied=1")
if __name__ == "__main__":
    main()
