#!/usr/bin/env python3
"""Run isolated QEMU e1000 absent-device, real two-node, and link-down tests."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


QEMU, BUILD_DIR_S = sys.argv[1:]
BUILD_DIR = Path(BUILD_DIR_S)
ROOT = BUILD_DIR / "qemu-runs"
ROOT.mkdir(parents=True, exist_ok=True)
TIMEOUT_SECONDS = int(os.environ.get("NORTHSTAR_QEMU_TIMEOUT_SECONDS", "75"))


def qemu_base(image: Path, serial: Path, qmp: Path | None = None) -> list[str]:
    args = [
        QEMU,
        "-machine", "pc,accel=tcg",
        "-cpu", "max",
        "-m", "64M",
        "-nic", "none",
        "-drive", f"file={image},format=raw,if=floppy,readonly=on",
        "-boot", "order=a",
        "-serial", f"file:{serial}",
        "-monitor", "none",
        "-display", "none",
        "-no-reboot",
        "-no-shutdown",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-S",
    ]
    if qmp is not None:
        args += ["-qmp", f"unix:{qmp},server=on,wait=off"]
    return args


def wait_qmp(proc: subprocess.Popen, path: Path, timeout: float = 15.0):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            stderr = proc.stderr.read().decode(errors="replace") if proc.stderr else ""
            raise RuntimeError(
                f"QEMU exited before QMP was ready ({proc.returncode}): {stderr}"
            )
        try:
            connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            connection.connect(str(path))
            stream = connection.makefile("rwb", buffering=0)
            greeting = json.loads(stream.readline())
            if "QMP" not in greeting:
                raise RuntimeError(f"invalid QMP greeting: {greeting!r}")
            client = (connection, stream, 0)
            qmp_call(client, "qmp_capabilities")
            return client
        except (OSError, json.JSONDecodeError) as exc:
            last_error = exc
            try:
                connection.close()
            except UnboundLocalError:
                pass
            time.sleep(0.05)
    raise TimeoutError(f"QMP socket did not become ready: {last_error}")


def qmp_call(client, execute: str, arguments: dict | None = None):
    connection, stream, request_id = client
    request_id += 1
    client = (connection, stream, request_id)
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
        return response.get("return"), client


def call(client, execute: str, arguments: dict | None = None):
    result, updated = qmp_call(client, execute, arguments)
    client = updated
    return result, client


def hmp(client, command: str):
    result, updated = call(client, "human-monitor-command", {"command-line": command})
    return result, updated


def stop_all(processes, clients):
    for client in clients:
        if client is not None:
            try:
                client[1].close()
                client[0].close()
            except OSError:
                pass
    for proc in processes:
        if proc is not None and proc.poll() is None:
            proc.terminate()
    for proc in processes:
        if proc is not None and proc.poll() is None:
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def finish(proc: subprocess.Popen, serial: Path, case: str) -> str:
    try:
        status = proc.wait(timeout=TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        output = serial.read_text(errors="replace") if serial.exists() else ""
        raise RuntimeError(f"QEMU {case} timed out after {TIMEOUT_SECONDS}s\n{output}")
    output = serial.read_text(errors="replace") if serial.exists() else ""
    if status != 33:
        raise RuntimeError(f"QEMU {case} exited with {status}, expected debug-exit status 33\n{output}")
    if "NORTHSTAR_E1000_TEST_OK" not in output:
        raise RuntimeError(f"QEMU {case} lacks success marker\n{output}")
    return output


def run_absent():
    case_dir = ROOT / "absent"
    case_dir.mkdir(exist_ok=True)
    serial = case_dir / "kernel.serial"
    image = BUILD_DIR / "absent" / "northstar-kernel.img"
    proc = subprocess.Popen(qemu_base(image, serial, case_dir / "qmp.sock"),
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    client = None
    try:
        client = wait_qmp(proc, case_dir / "qmp.sock")
        call(client, "cont")
        text = finish(proc, serial, "absent-device")
        if "NORTHSTAR_PCI_ENUM_OK" not in text or "NORTHSTAR_E1000_ABSENT" not in text:
            raise RuntimeError(f"missing PCI absent-device evidence\n{text}")
        print("=== QEMU absent-device serial ===")
        print(text, end="")
    finally:
        stop_all([proc], [client])


def choose_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run_pair():
    case_dir = ROOT / "pair"
    case_dir.mkdir(exist_ok=True)
    image = BUILD_DIR / "pair" / "northstar-kernel.img"
    port = choose_port()
    processes = []
    clients = []
    serials = [case_dir / "node-a.serial", case_dir / "node-b.serial"]
    qmp_paths = [case_dir / "node-a.qmp", case_dir / "node-b.qmp"]
    pcaps = [case_dir / "node-a.pcap", case_dir / "node-b.pcap"]
    traces = [case_dir / "node-a.trace", case_dir / "node-b.trace"]
    events = case_dir / "trace-events"
    events.write_text(
        "e1000x_rx_flt_ucast_match\ne1000x_rx_flt_ucast_mismatch\n"
        "e1000x_rx_flt_inexact_mismatch\ne1000x_rx_link_down\n"
        "e1000x_rx_disabled\ne1000x_rx_can_recv_disabled\n"
        "e1000_receiver_overrun\ne1000x_mac_indicate\n"
    )
    try:
        args_a = qemu_base(image, serials[0], qmp_paths[0]) + [
            "-netdev", f"socket,id=net0,listen=127.0.0.1:{port}",
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:01",
            "-object", f"filter-dump,id=dump0,netdev=net0,file={pcaps[0]}",
            "-trace", f"events={events}", "-trace", f"file={traces[0]}",
        ]
        args_b = qemu_base(image, serials[1], qmp_paths[1]) + [
            "-netdev", f"socket,id=net0,connect=127.0.0.1:{port}",
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:02",
            "-object", f"filter-dump,id=dump0,netdev=net0,file={pcaps[1]}",
            "-trace", f"events={events}", "-trace", f"file={traces[1]}",
        ]
        processes.append(subprocess.Popen(args_a, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE))
        clients.append(wait_qmp(processes[0], qmp_paths[0]))
        processes.append(subprocess.Popen(args_b, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE))
        clients.append(wait_qmp(processes[1], qmp_paths[1]))
        # Both emulators are fully initialized and linked while their vCPUs are
        # paused, so neither node can transmit before its peer is ready.
        call(clients[0], "cont")
        call(clients[1], "cont")
        texts = []
        for index in range(2):
            try:
                texts.append(finish(processes[index], serials[index], f"two-node-{index}"))
            except Exception as exc:
                sizes = [p.stat().st_size if p.exists() else 0 for p in pcaps]
                traces_text = [p.read_text(errors="replace")[-4000:] if p.exists() else "" for p in traces]
                raise RuntimeError(
                    f"{exc}\nQEMU pcap sizes (bytes): {sizes}\n"
                    f"QEMU traces (tail): {traces_text}"
                ) from exc
        for index, text in enumerate(texts):
            required = (
                "NORTHSTAR_E1000_TX_MATCH",
                "NORTHSTAR_E1000_RX_MATCH",
                "tx_ring_wraps=",
                "rx_ring_wraps=",
                "NORTHSTAR_E1000_TWO_NODE_OK protocol=raw_ethernet",
                "NORTHSTAR_NET_ARP_OK request_reply=1",
                "NORTHSTAR_NET_IPV4_ICMP_OK source=static payload=verified ip_checksum=valid icmp_checksum=valid udp=1 tcp=0",
                "NORTHSTAR_NET_IPV4_FRAGMENT_UDP_OK fragments=3 payload_bytes=4097 checksum=valid exact=1 tx_path=shared_ipv4_fragmenter reassembled_before_udp=1",
                "NORTHSTAR_NET_MALFORMED_OK ipv4_checksum=drop icmp_checksum=drop fragment=drop",
                "NORTHSTAR_NET_ABSENT_PEER_TIMEOUT",
                "NORTHSTAR_NET_STACK_OK protocols=arp,ipv4,icmpv4,udp static_ipv4=1 udp=1 tcp=0",
            )
            if any(marker not in text for marker in required):
                raise RuntimeError(f"node {index} lacks bidirectional/frame/ring evidence\n{text}")
            print(f"=== QEMU two-node node-{index} serial ===")
            print(text, end="")
    finally:
        stop_all(processes, clients)


def run_link_down():
    case_dir = ROOT / "link-down"
    case_dir.mkdir(exist_ok=True)
    serial = case_dir / "kernel.serial"
    image = BUILD_DIR / "link_timeout" / "northstar-kernel.img"
    qmp_path = case_dir / "qmp.sock"
    args = qemu_base(image, serial, qmp_path) + [
        "-netdev", "user,id=net0",
        "-device", "e1000,netdev=net0,mac=52:54:00:12:34:01",
    ]
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    client = None
    try:
        client = wait_qmp(proc, qmp_path)
        _, client = hmp(client, "set_link e1000.0 off")
        call(client, "cont")
        text = finish(proc, serial, "link-down-timeout")
        if "NORTHSTAR_E1000_READY" not in text or "link=down" not in text:
            raise RuntimeError(f"QEMU did not report the e1000 physical link as down\n{text}")
        if "NORTHSTAR_E1000_RX_TIMEOUT" not in text or "link_up=0" not in text or "result=bounded_error" not in text:
            raise RuntimeError(f"missing bounded no-link RX timeout evidence\n{text}")
        print("=== QEMU link-down serial ===")
        print(text, end="")
    finally:
        stop_all([proc], [client])


try:
    selected = os.environ.get("NORTHSTAR_E1000_QEMU_CASE")
    cases = {
        "absent": run_absent,
        "pair": run_pair,
        "link-down": run_link_down,
    }
    if selected:
        cases[selected]()
        print(f"QEMU e1000 scenario passed: {selected}.")
    else:
        run_absent()
        run_pair()
        run_link_down()
        print("QEMU e1000 matrix passed: absent device, two-node bidirectional raw-Ethernet exchange, and forced link-down timeout.")
except Exception as exc:
    print(f"e1000 QEMU test failed: {exc}", file=sys.stderr)
    raise SystemExit(1)
