#!/usr/bin/env python3
"""Exercise Northstar TCP client/server in two QEMU guests over an L2-only relay."""
from __future__ import annotations

import shutil
import re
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
        self.drop_syn_limit = 0
        self.dropped_syns = 0
        self.drop_duplicate_client_syns = False
        self.forwarded_client_syns = 0
        self.dropped_client_syn_retries = 0
        self.drop_synack_limit = 0
        self.dropped_synacks = 0
        self.corrupt_next_syn_checksum = False
        self.urg_next_syn = False
        self.inject_second_syn = False
        self.duplicate_next_syn = False
        self.server_port = 0
        self.drop_data_side = None
        self.drop_data_offset = 0
        self.drop_data_offsets = (0,)
        self.drop_data_base_sequence = None
        self.dropped_data = 0
        self.dropped_data_offsets = []
        self.drop_final_ack_side = None
        self.dropped_final_acks = 0
        self.drop_window_reopen_side = None
        self.dropped_window_reopens = 0
        self.zero_window_advertised = False
        self.fin_persist_clamp_after_reopen = False
        self.duplicate_data_side = None
        self.duplicated_data = 0
        self.out_of_order_data_side = None
        self.injected_out_of_order = 0
        self.out_of_order_acknowledged = 0
        self.paced_data_side = None
        self.data_forward_delay = 0.0
        self.window_clamp_side = None
        self.window_clamp = None
        self.window_clamp_both = False
        self.persist_open_after_probes = None
        self.persist_drop_acks_before_open = False
        self.persist_probe_side = None
        self.persist_reset_after_probes = None
        self.persist_reset_injections = 0
        self.persist_probe_count = 0
        self.persist_probe_observations = []
        self.persist_ack_drops = 0
        self.persist_opened_at = None
        self.tcp_events = []
        self.arp_events = []
        self.send_locks = [threading.Lock(), threading.Lock()]
        self.duplicate_server_fin_after_ack = False
        self.server_fins = {}
        self.server_data = {}
        self.duplicated_server_fin_keys = set()
        self.duplicated_server_fins = 0
        self._did_drop_data = False
        self._awaiting_final_ack_data = False
        self._did_duplicate_data = False
        self._did_out_of_order_data = False
        self.ack_release_after_data_segments = None
        self.ack_release_counts = {}
        self.held_acks = {}
        self.partial_ack = False
        self.partial_ack_done = False
        self.partial_ack_original = None
        self.partial_ack_value = None
        self.drop_ack_source_side = None
        self.drop_ack_port = None
        self.dropped_acks = 0
        self.drop_rst_source_side = ()
        self.drop_rst_port = None
        self.dropped_rsts = 0
        self.dropped_rsts_by_side = [0, 0]
        self.sequence_wrap_port = None
        self.sequence_wrap_client_side = None
        self.sequence_wrap_client_offset = None
        self.sequence_wrap_server_offset = None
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

    def set_faults(self, *, drop_syns: int = 0, drop_synacks: int = 0,
                   drop_duplicate_client_syns: bool = False,
                   corrupt_syn: bool = False,
                   urg_syn: bool = False, second_syn: bool = False,
                   duplicate_syn: bool = False,
                   server_port: int = 0, drop_data_side=None, drop_data_offset: int = 0,
                   drop_data_offsets: tuple[int, ...] | None = None,
                   drop_final_ack_side=None,
                   drop_window_reopen_side=None,
                   duplicate_data_side=None, out_of_order_data_side=None,
                   window_clamp_side=None, window_clamp=None,
                   duplicate_server_fin_after_ack=False,
                   ack_release_after_data_segments=None, partial_ack=False,
                   drop_ack_source_side=None, drop_ack_port=None,
                   drop_rst_source_side=None, drop_rst_port=None,
                   sequence_wrap_port=None, sequence_wrap_client_side=None,
                   paced_data_side=None, data_forward_delay: float = 0.0,
                   persist_open_after_probes: int | None = None,
                   persist_drop_acks_before_open: bool = False,
                   persist_probe_side: int | None = None,
                   persist_reset_after_probes: int | None = None,
                   window_clamp_both: bool = False,
                   fin_persist_clamp_after_reopen: bool = False):
        if persist_open_after_probes is not None and (
            persist_open_after_probes < 1
            or window_clamp_side not in (0, 1)
            or window_clamp != 0
        ):
            raise ValueError("persist validation requires a zero clamp and at least one probe")
        if persist_drop_acks_before_open and persist_open_after_probes is None:
            raise ValueError("persist ACK dropping requires an automatic window-open threshold")
        if persist_probe_side is not None and persist_probe_side not in (0, 1):
            raise ValueError("persist probe side must identify one of the two guests")
        if persist_reset_after_probes is not None and (
            persist_reset_after_probes < 1 or persist_probe_side not in (0, 1)
        ):
            raise ValueError("persist reset requires a probe side and positive threshold")
        if persist_reset_after_probes is not None and persist_open_after_probes is not None:
            raise ValueError("one persist exchange cannot both reset and reopen automatically")
        if drop_rst_source_side is None:
            drop_rst_source_sides = ()
        elif isinstance(drop_rst_source_side, int):
            drop_rst_source_sides = (drop_rst_source_side,)
        else:
            drop_rst_source_sides = tuple(drop_rst_source_side)
        if any(side not in (0, 1) for side in drop_rst_source_sides):
            raise ValueError("RST source side must identify one or both of the two guests")
        with self.lock:
            self.drop_syn_limit = drop_syns
            self.dropped_syns = 0
            self.drop_duplicate_client_syns = drop_duplicate_client_syns
            self.forwarded_client_syns = 0
            self.dropped_client_syn_retries = 0
            self.drop_synack_limit = drop_synacks
            self.dropped_synacks = 0
            self.corrupt_next_syn_checksum = corrupt_syn
            self.urg_next_syn = urg_syn
            self.inject_second_syn = second_syn
            self.duplicate_next_syn = duplicate_syn
            self.server_port = server_port
            self.drop_data_side = drop_data_side
            self.drop_data_offset = drop_data_offset
            offsets = (drop_data_offset,) if drop_data_offsets is None else tuple(drop_data_offsets)
            if any(offset < 0 for offset in offsets) or len(set(offsets)) != len(offsets):
                raise ValueError("data-loss offsets must be unique non-negative sequence offsets")
            self.drop_data_offsets = offsets
            self.drop_data_base_sequence = None
            self.dropped_data = 0
            self.dropped_data_offsets = []
            self.drop_final_ack_side = drop_final_ack_side
            self.dropped_final_acks = 0
            self._awaiting_final_ack_data = drop_final_ack_side is not None
            self.drop_window_reopen_side = drop_window_reopen_side
            self.dropped_window_reopens = 0
            self.zero_window_advertised = False
            self.fin_persist_clamp_after_reopen = fin_persist_clamp_after_reopen
            self.duplicate_data_side = duplicate_data_side
            self.duplicated_data = 0
            self.out_of_order_data_side = out_of_order_data_side
            self.injected_out_of_order = 0
            self.out_of_order_acknowledged = 0
            self.paced_data_side = paced_data_side
            self.data_forward_delay = data_forward_delay
            self.window_clamp_side = window_clamp_side
            self.window_clamp = window_clamp
            self.window_clamp_both = window_clamp_both
            self.persist_open_after_probes = persist_open_after_probes
            self.persist_drop_acks_before_open = persist_drop_acks_before_open
            self.persist_probe_side = (
                persist_probe_side
                if persist_probe_side is not None
                else 1 - window_clamp_side
                if persist_open_after_probes is not None
                else None
            )
            self.persist_reset_after_probes = persist_reset_after_probes
            self.persist_reset_injections = 0
            self.persist_probe_count = 0
            self.persist_probe_observations = []
            self.persist_ack_drops = 0
            self.persist_opened_at = None
            self.duplicate_server_fin_after_ack = duplicate_server_fin_after_ack
            self.server_fins = {}
            self.server_data = {}
            self.duplicated_server_fin_keys = set()
            self.duplicated_server_fins = 0
            self.tcp_events = []
            self._did_drop_data = False
            self._did_duplicate_data = False
            self._did_out_of_order_data = False
            self.ack_release_after_data_segments = ack_release_after_data_segments
            self.ack_release_counts = {}
            self.held_acks = {}
            self.partial_ack = partial_ack
            self.partial_ack_done = False
            self.partial_ack_original = None
            self.partial_ack_value = None
            self.drop_ack_source_side = drop_ack_source_side
            self.drop_ack_port = drop_ack_port
            self.dropped_acks = 0
            self.drop_rst_source_side = drop_rst_source_sides
            self.drop_rst_port = drop_rst_port
            self.dropped_rsts = 0
            self.dropped_rsts_by_side = [0, 0]
            self.sequence_wrap_port = sequence_wrap_port
            self.sequence_wrap_client_side = sequence_wrap_client_side
            self.sequence_wrap_client_offset = None
            self.sequence_wrap_server_offset = None

    def inject_duplicate_server_data_fin(self, server_port: int, client_port: int) -> int:
        key = (server_port, client_port)
        with self.lock:
            data_frame = self.server_data.get(key)
            final_fin = self.server_fins.get(key)
            target = self.peers[1]
            if data_frame is None or final_fin is None or target is None:
                raise RuntimeError("relay lacks the saved final server data and FIN tuple")
            data_metadata = self._tcp_metadata(data_frame)
            fin_metadata = self._tcp_metadata(final_fin[0])
            if data_metadata is None or fin_metadata is None:
                raise RuntimeError("relay saved malformed final server TCP frames")
            replay = self._set_flags_and_ack(
                data_frame, data_metadata["flags"] | 0x01,
                fin_metadata["acknowledgement"],
            )
            replay_metadata = self._tcp_metadata(replay)
            if replay_metadata is None:
                raise RuntimeError("relay could not parse the duplicate data-plus-FIN frame")
            event_index = len(self.tcp_events)
            self.tcp_events.append({
                "source_side": 0,
                "forwarded": True,
                "injected": True,
                "timestamp": time.monotonic(),
                **replay_metadata,
            })
        packet = struct.pack("!I", len(replay)) + replay
        with self.send_locks[1]:
            target.sendall(packet)
        return event_index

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

    @classmethod
    def _tcp_metadata(cls, frame: bytes):
        view = cls._tcp_view(frame)
        if view is None:
            return None
        ip_start, ihl, tcp_start, tcp_length, tcp_header_length = view
        tcp_segment = frame[tcp_start:tcp_start + tcp_length]
        pseudo = (bytes(frame[ip_start + 12:ip_start + 20])
                  + b"\x00\x06" + tcp_length.to_bytes(2, "big"))
        return {
            "ethernet_source": frame[6:12].hex(),
            "ethernet_destination": frame[:6].hex(),
            "source_ip": bytes(frame[ip_start + 12:ip_start + 16]),
            "destination_ip": bytes(frame[ip_start + 16:ip_start + 20]),
            "source_port": int.from_bytes(frame[tcp_start:tcp_start + 2], "big"),
            "destination_port": int.from_bytes(frame[tcp_start + 2:tcp_start + 4], "big"),
            "sequence": int.from_bytes(frame[tcp_start + 4:tcp_start + 8], "big"),
            "acknowledgement": int.from_bytes(frame[tcp_start + 8:tcp_start + 12], "big"),
            "flags": frame[tcp_start + 13],
            "window": int.from_bytes(frame[tcp_start + 14:tcp_start + 16], "big"),
            "payload": bytes(frame[tcp_start + tcp_header_length:tcp_start + tcp_length]),
            "ip_checksum_valid": cls._checksum(bytes(frame[ip_start:ip_start + ihl])) == 0,
            "tcp_checksum_valid": cls._checksum(pseudo + tcp_segment) == 0,
        }

    @classmethod
    def _set_window(cls, frame: bytes, window: int) -> bytes:
        changed = bytearray(frame)
        view = cls._tcp_view(changed)
        changed[view[2] + 14:view[2] + 16] = window.to_bytes(2, "big")
        cls._refresh_tcp_checksum(changed)
        return bytes(changed)

    @classmethod
    def _set_sequence(cls, frame: bytes, sequence: int) -> bytes:
        changed = bytearray(frame)
        view = cls._tcp_view(changed)
        changed[view[2] + 4:view[2] + 8] = (sequence & 0xFFFFFFFF).to_bytes(4, "big")
        cls._refresh_tcp_checksum(changed)
        return bytes(changed)

    @classmethod
    def _set_acknowledgement(cls, frame: bytes, acknowledgement: int) -> bytes:
        changed = bytearray(frame)
        view = cls._tcp_view(changed)
        changed[view[2] + 8:view[2] + 12] = (
            acknowledgement & 0xFFFFFFFF
        ).to_bytes(4, "big")
        cls._refresh_tcp_checksum(changed)
        return bytes(changed)

    def _translate_sequence(self, source_side: int, frame: bytes) -> bytes:
        metadata = self._tcp_metadata(frame)
        if metadata is None:
            return frame
        with self.lock:
            port = self.sequence_wrap_port
            client_side = self.sequence_wrap_client_side
            if port is None or client_side is None:
                return frame
            flags = metadata["flags"]
            sequence = metadata["sequence"]
            acknowledgement = metadata["acknowledgement"]
            if source_side == client_side and metadata["destination_port"] == port:
                if flags & 0x02 and not flags & 0x10:
                    self.sequence_wrap_client_offset = (0xFFFFFFF0 - sequence) & 0xFFFFFFFF
                offset = self.sequence_wrap_client_offset
                if offset is None:
                    return frame
                sequence = (sequence + offset) & 0xFFFFFFFF
                if flags & 0x10 and self.sequence_wrap_server_offset is not None:
                    acknowledgement = (
                        acknowledgement - self.sequence_wrap_server_offset
                    ) & 0xFFFFFFFF
            elif source_side != client_side and metadata["source_port"] == port:
                if flags & 0x12 == 0x12:
                    self.sequence_wrap_server_offset = (0xFFFFFFF0 - sequence) & 0xFFFFFFFF
                offset = self.sequence_wrap_server_offset
                if offset is None:
                    return frame
                sequence = (sequence + offset) & 0xFFFFFFFF
                if flags & 0x10 and self.sequence_wrap_client_offset is not None:
                    acknowledgement = (
                        acknowledgement - self.sequence_wrap_client_offset
                    ) & 0xFFFFFFFF
            else:
                return frame
        changed = self._set_sequence(frame, sequence)
        if flags & 0x10:
            changed = self._set_acknowledgement(changed, acknowledgement)
        return changed

    @classmethod
    def _advance_data_sequence_one_byte(cls, frame: bytes, sequence: int) -> bytes:
        changed = bytearray(frame)
        ip_start, ihl, tcp_start, tcp_length, tcp_header_length = cls._tcp_view(changed)
        payload_start = tcp_start + tcp_header_length
        payload_end = tcp_start + tcp_length
        payload = bytes(changed[payload_start:payload_end])
        if len(payload) < 2:
            raise RuntimeError("cannot inject a one-byte-gap segment without at least two bytes")
        changed[tcp_start + 4:tcp_start + 8] = (sequence & 0xFFFFFFFF).to_bytes(4, "big")
        changed[payload_start:payload_end - 1] = payload[1:]
        ip_length = int.from_bytes(changed[ip_start + 2:ip_start + 4], "big")
        changed[ip_start + 2:ip_start + 4] = (ip_length - 1).to_bytes(2, "big")
        changed[ip_start + 10:ip_start + 12] = b"\x00\x00"
        ip_checksum = cls._checksum(bytes(changed[ip_start:ip_start + ihl]))
        changed[ip_start + 10:ip_start + 12] = ip_checksum.to_bytes(2, "big")
        cls._refresh_tcp_checksum(changed)
        return bytes(changed)

    @classmethod
    def _set_flags_and_ack(cls, frame: bytes, flags: int, acknowledgement: int) -> bytes:
        changed = bytearray(frame)
        view = cls._tcp_view(changed)
        changed[view[2] + 8:view[2] + 12] = (acknowledgement & 0xFFFFFFFF).to_bytes(4, "big")
        changed[view[2] + 13] = flags & 0xFF
        cls._refresh_tcp_checksum(changed)
        return bytes(changed)

    def _record_tcp(self, source_side: int, frame: bytes, *, forwarded: bool,
                    injected: bool = False):
        metadata = self._tcp_metadata(frame)
        if metadata is None:
            return
        with self.lock:
            wire_acknowledgement = metadata["acknowledgement"]
            client_side = self.sequence_wrap_client_side
            if self.sequence_wrap_port is not None and client_side is not None:
                if (source_side == client_side
                        and metadata["destination_port"] == self.sequence_wrap_port):
                    offset = self.sequence_wrap_server_offset
                elif (source_side != client_side
                      and metadata["source_port"] == self.sequence_wrap_port):
                    offset = self.sequence_wrap_client_offset
                else:
                    offset = None
                if offset is not None and metadata["flags"] & 0x10:
                    wire_acknowledgement = (
                        wire_acknowledgement + offset
                    ) & 0xFFFFFFFF
            self.tcp_events.append({
                "source_side": source_side,
                "forwarded": forwarded,
                "injected": injected,
                "timestamp": time.monotonic(),
                "wire_acknowledgement": wire_acknowledgement,
                **metadata,
            })

    def _sequence_offset_for_side(self, side: int) -> int:
        if self.sequence_wrap_port is None or self.sequence_wrap_client_side is None:
            return 0
        offset = (self.sequence_wrap_client_offset if side == self.sequence_wrap_client_side
                  else self.sequence_wrap_server_offset)
        return 0 if offset is None else offset

    def _process_ack_fault(self, source_side: int, frame: bytes, metadata):
        flags = metadata["flags"]
        if not flags & 0x10 or flags & 0x06:
            return frame, False
        if self.server_port not in (metadata["source_port"], metadata["destination_port"]):
            return frame, False
        with self.lock:
            if (self.persist_drop_acks_before_open
                    and self.persist_open_after_probes is not None
                    and self.persist_probe_count > 0
                    and self.persist_probe_count < self.persist_open_after_probes
                    and self.persist_probe_observations):
                probe = self.persist_probe_observations[0]
                if (source_side != self.persist_probe_side
                        and metadata["source_port"] == probe["destination_port"]
                        and metadata["destination_port"] == probe["source_port"]
                        and metadata["acknowledgement"]
                        == (probe["sequence"] + 1) & 0xFFFFFFFF):
                    self.persist_ack_drops += 1
                    return frame, True

            data_sender_side = 1 - source_side
            sender_events = [
                event for event in self.tcp_events
                if event["source_side"] == data_sender_side
                and event["forwarded"] and not event["injected"] and event["payload"]
                and event["source_port"] == metadata["destination_port"]
                and event["destination_port"] == metadata["source_port"]
            ]
            unique_events = []
            seen_sequences = set()
            for event in sender_events:
                if event["sequence"] not in seen_sequences:
                    seen_sequences.add(event["sequence"])
                    unique_events.append(event)
            if not unique_events:
                return frame, False

            if (self.drop_ack_source_side == source_side
                    and self.drop_ack_port in (None, self.server_port)):
                self.dropped_acks += 1
                if metadata["payload"]:
                    local_ack = (
                        unique_events[0]["sequence"]
                        - self._sequence_offset_for_side(data_sender_side)
                    ) & 0xFFFFFFFF
                    return self._set_acknowledgement(
                        frame, local_ack,
                    ), False
                return frame, True

            threshold = self.ack_release_after_data_segments
            ack_offset = self._sequence_offset_for_side(data_sender_side)
            first_sequence = unique_events[0]["sequence"]
            ack_key = (
                data_sender_side,
                metadata["destination_port"],
                metadata["source_port"],
            )
            wire_acknowledgement = (
                metadata["acknowledgement"] + ack_offset
            ) & 0xFFFFFFFF
            ack_progress = (wire_acknowledgement - first_sequence) & 0xFFFFFFFF
            if threshold is not None and len(unique_events) < threshold:
                self.dropped_acks += 1
                if metadata["payload"]:
                    local_ack = (first_sequence - ack_offset) & 0xFFFFFFFF
                    return self._set_acknowledgement(frame, local_ack), False
                if ack_progress < (1 << 31):
                    held = self.held_acks.get(ack_key)
                    if (held is None or held[0] != first_sequence
                            or ack_progress > held[1]):
                        self.held_acks[ack_key] = (
                            first_sequence, ack_progress, wire_acknowledgement,
                        )
                return frame, True
            if threshold is not None:
                self.ack_release_counts[data_sender_side] = max(
                    self.ack_release_counts.get(data_sender_side, 0),
                    len(unique_events),
                )
                held = self.held_acks.pop(ack_key, None)
                if (held is not None and not metadata["payload"]
                        and held[0] == first_sequence
                        and held[1] < (1 << 31)
                        and ack_progress < held[1]):
                    local_ack = (held[2] - ack_offset) & 0xFFFFFFFF
                    frame = self._set_acknowledgement(frame, local_ack)
                    metadata = self._tcp_metadata(frame)
                    wire_acknowledgement = held[2]
                    ack_progress = held[1]

            if self.partial_ack and not self.partial_ack_done:
                first = unique_events[0]
                partial_bytes = max(1, len(first["payload"]) // 2)
                partial_value = (first["sequence"] + partial_bytes) & 0xFFFFFFFF
                offset = ack_offset
                local_partial_value = (partial_value - offset) & 0xFFFFFFFF
                wire_original_value = wire_acknowledgement
                progress = (
                    wire_original_value - first["sequence"]
                ) & 0xFFFFFFFF
                if partial_bytes <= progress < (1 << 31):
                    self.partial_ack_done = True
                    self.partial_ack_original = wire_original_value
                    self.partial_ack_value = partial_value
                    return self._set_acknowledgement(frame, local_partial_value), False
        return frame, False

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

        def forward_from(side: int, frame: bytes, *, injected: bool = False):
            self._record_tcp(side, frame, forwarded=True, injected=injected)
            if len(frame) >= 42 and frame[12:14] == b"\x08\x06":
                arp = frame[14:42]
                event = (
                    time.time(),
                    side,
                    int.from_bytes(arp[6:8], "big"),
                    frame[6:12].hex(),
                    frame[0:6].hex(),
                    arp[8:14].hex(),
                    arp[18:24].hex(),
                    ".".join(str(octet) for octet in arp[14:18]),
                    ".".join(str(octet) for octet in arp[24:28]),
                )
                with self.lock:
                    self.arp_events.append(event)
            peer = self.peers[1 - side]
            if peer is not None:
                with self.send_locks[1 - side]:
                    peer.sendall(struct.pack("!I", len(frame)) + frame)

        def forward(frame: bytes, *, injected: bool = False):
            forward_from(source_side, frame, injected=injected)
            with self.lock:
                delay = (
                    self.data_forward_delay
                    if self.paced_data_side == source_side
                    else 0.0
                )
            if delay > 0 and self._is_data(frame):
                time.sleep(delay)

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

                frame = self._translate_sequence(source_side, frame)
                inject_persist_reset = False
                duplicate_syn_frame = False
                metadata = self._tcp_metadata(frame)
                if metadata is not None:
                    frame, drop_ack = self._process_ack_fault(
                        source_side, frame, metadata,
                    )
                    if drop_ack:
                        self._record_tcp(source_side, frame, forwarded=False)
                        continue
                    metadata = self._tcp_metadata(frame)
                if metadata is not None and metadata["flags"] & 0x10:
                    with self.lock:
                        reset_after = self.persist_reset_after_probes
                        probe = (
                            self.persist_probe_observations[-1]
                            if self.persist_probe_observations else None
                        )
                        should_reset = (
                            reset_after is not None
                            and self.persist_probe_count >= reset_after
                            and self.persist_reset_injections == 0
                            and probe is not None
                            and source_side != self.persist_probe_side
                            and metadata["source_port"] == probe["destination_port"]
                            and metadata["destination_port"] == probe["source_port"]
                            and metadata["acknowledgement"] == probe["sequence"]
                            and metadata["window"] == 0
                            and not metadata["payload"]
                            and metadata["flags"] == 0x10
                        )
                        if should_reset:
                            self.persist_reset_injections += 1
                    if should_reset:
                        frame = self._set_flags_and_ack(
                            frame, 0x14, metadata["acknowledgement"],
                        )
                        metadata = self._tcp_metadata(frame)
                        inject_persist_reset = True
                if metadata is not None:
                    with self.lock:
                        drop_rst = (
                            metadata["flags"] & 0x04
                            and source_side in self.drop_rst_source_side
                            and self.drop_rst_port in (
                                None, self.server_port,
                            )
                            and self.server_port in (
                                metadata["source_port"],
                                metadata["destination_port"],
                            )
                        )
                        if drop_rst:
                            self.dropped_rsts += 1
                            self.dropped_rsts_by_side[source_side] += 1
                    if drop_rst:
                        self._record_tcp(source_side, frame, forwarded=False)
                        continue
                if metadata is not None:
                    with self.lock:
                        awaiting_final_ack_data = (
                            self.drop_final_ack_side == source_side
                            and self._awaiting_final_ack_data
                        )
                        drop_final_ack = (
                            awaiting_final_ack_data
                            and metadata["flags"] == 0x10
                            and not metadata["payload"]
                        )
                        if drop_final_ack:
                            self.dropped_final_acks += 1
                        elif awaiting_final_ack_data and metadata["payload"]:
                            self._awaiting_final_ack_data = False
                    if drop_final_ack:
                        self._record_tcp(source_side, frame, forwarded=False)
                        continue
                if metadata is not None:
                    with self.lock:
                        tracking_window_reopen = (
                            self.drop_window_reopen_side == source_side
                            and self.server_port in (
                                metadata["source_port"], metadata["destination_port"],
                            )
                            and metadata["flags"] == 0x10
                            and not metadata["payload"]
                        )
                        if tracking_window_reopen and metadata["window"] == 0:
                            self.zero_window_advertised = True
                        drop_window_reopen = (
                            tracking_window_reopen
                            and self.zero_window_advertised
                            and metadata["window"] > 0
                            and self.dropped_window_reopens == 0
                        )
                        if drop_window_reopen:
                            self.dropped_window_reopens += 1
                            if self.fin_persist_clamp_after_reopen:
                                # Hold the reopened server window at zero through
                                # the echo flight, then restore it only after the
                                # client's FIN-window persist probe arrives.
                                self.window_clamp_side = source_side
                                self.window_clamp = 0
                                self.window_clamp_both = False
                                self.persist_open_after_probes = 1
                                self.persist_probe_side = 1 - source_side
                                self.persist_probe_count = 0
                                self.persist_probe_observations = []
                                self.persist_opened_at = None
                    if drop_window_reopen:
                        self._record_tcp(source_side, frame, forwarded=False)
                        continue
                duplicate_fin = None
                if metadata is not None and source_side == 0:
                    key = (metadata["source_port"], metadata["destination_port"])
                    if self.duplicate_server_fin_after_ack and metadata["payload"]:
                        with self.lock:
                            self.server_data[key] = frame
                    if (self.duplicate_server_fin_after_ack
                            and metadata["flags"] & 0x11 == 0x11
                            and not metadata["payload"]):
                        with self.lock:
                            self.server_fins[key] = (
                                frame, metadata["sequence"],
                            )
                elif metadata is not None and source_side == 1:
                    key = (metadata["destination_port"], metadata["source_port"])
                    with self.lock:
                        saved = self.server_fins.get(key)
                        data_frame = self.server_data.get(key)
                        if (self.duplicate_server_fin_after_ack and saved is not None
                                and metadata["flags"] & 0x10
                                and metadata["acknowledgement"] == (saved[1] + 1) & 0xFFFFFFFF
                                and key not in self.duplicated_server_fin_keys):
                            self.duplicated_server_fin_keys.add(key)
                            duplicate_fin = saved[0]
                            if data_frame is not None:
                                data_metadata = self._tcp_metadata(data_frame)
                                fin_metadata = self._tcp_metadata(saved[0])
                                if (data_metadata is not None and fin_metadata is not None
                                        and (data_metadata["sequence"]
                                             + len(data_metadata["payload"])) & 0xFFFFFFFF == saved[1]):
                                    duplicate_fin = self._set_flags_and_ack(
                                        data_frame,
                                        data_metadata["flags"] | 0x01,
                                        fin_metadata["acknowledgement"],
                                    )
                            self.duplicated_server_fins += 1

                if source_side == 1 and self._is_syn(frame):
                    with self.lock:
                        metadata = self._tcp_metadata(frame)
                        drop_syn = (
                            metadata is not None
                            and metadata["destination_port"] == self.server_port
                            and self.dropped_syns < self.drop_syn_limit
                        )
                        if drop_syn:
                            self.dropped_syns += 1
                        drop_duplicate_client_syn = (
                            not drop_syn
                            and metadata is not None
                            and metadata["destination_port"] == self.server_port
                            and self.drop_duplicate_client_syns
                            and self.forwarded_client_syns > 0
                        )
                        if drop_duplicate_client_syn:
                            self.dropped_client_syn_retries += 1
                        elif (not drop_syn and metadata is not None
                              and metadata["destination_port"] == self.server_port):
                            self.forwarded_client_syns += 1
                    if drop_syn or drop_duplicate_client_syn:
                        self._record_tcp(source_side, frame, forwarded=False)
                        continue
                    with self.lock:
                        corrupt = self.corrupt_next_syn_checksum
                        add_urg = self.urg_next_syn
                        duplicate_syn_frame = self.duplicate_next_syn
                        self.corrupt_next_syn_checksum = False
                        self.urg_next_syn = False
                        self.duplicate_next_syn = False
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
                        forward(second_syn, injected=True)

                # Clamp the advertised receive window on the selected guest's
                # outbound frames; the relay does not terminate TCP.
                with self.lock:
                    clamp = (self.window_clamp
                             if (self.window_clamp_both
                                 or self.window_clamp_side == source_side) else None)
                if clamp is not None and self._tcp_view(frame) is not None:
                    frame = self._set_window(frame, clamp)

                metadata = self._tcp_metadata(frame)
                with self.lock:
                    observe_persist_probe = (
                        self.persist_probe_side is not None
                        and (
                            (self.persist_open_after_probes is not None
                             and self.persist_opened_at is None)
                            or (self.persist_reset_after_probes is not None
                                and self.persist_probe_count
                                < self.persist_reset_after_probes)
                        )
                    )
                if (metadata is not None and metadata["payload"]
                        and observe_persist_probe
                        and source_side == self.persist_probe_side
                        and len(metadata["payload"]) == 1
                        and (metadata["destination_port"] == self.server_port
                             if source_side == 1
                             else metadata["source_port"] == self.server_port)):
                    timestamp = time.monotonic()
                    with self.lock:
                        self.persist_probe_count += 1
                        observation = {
                            "source_side": source_side,
                            "source_port": metadata["source_port"],
                            "destination_port": metadata["destination_port"],
                            "sequence": metadata["sequence"],
                            "payload": metadata["payload"],
                            "timestamp": timestamp,
                            "forwarded": True,
                            "ip_checksum_valid": metadata["ip_checksum_valid"],
                            "tcp_checksum_valid": metadata["tcp_checksum_valid"],
                        }
                        self.persist_probe_observations.append(observation)
                        if (self.persist_open_after_probes is not None
                                and self.persist_probe_count >= self.persist_open_after_probes):
                            self.persist_opened_at = timestamp
                            self.window_clamp = None
                            self.window_clamp_both = False

                if source_side == 0 and self._is_syn_ack(frame):
                    with self.lock:
                        drop_synack = self.dropped_synacks < self.drop_synack_limit
                        if drop_synack:
                            self.dropped_synacks += 1
                    if drop_synack:
                        self._record_tcp(source_side, frame, forwarded=False)
                        continue

                if self._is_data(frame):
                    metadata = self._tcp_metadata(frame)
                    with self.lock:
                        should_drop = False
                        if self.drop_data_side == source_side:
                            if self.drop_data_base_sequence is None:
                                self.drop_data_base_sequence = metadata["sequence"]
                            sequence_offset = (
                                metadata["sequence"] - self.drop_data_base_sequence
                            ) & 0xFFFFFFFF
                            should_drop = (
                                sequence_offset in self.drop_data_offsets
                                and sequence_offset not in self.dropped_data_offsets
                            )
                        if should_drop:
                            self._did_drop_data = True
                            self.dropped_data_offsets.append(sequence_offset)
                            self.dropped_data = len(self.dropped_data_offsets)
                        inject_ooo = (not should_drop
                                      and self.out_of_order_data_side == source_side
                                      and not self._did_out_of_order_data)
                        if inject_ooo:
                            self._did_out_of_order_data = True
                            self.injected_out_of_order += 1
                        duplicate = (not should_drop
                                     and self.duplicate_data_side == source_side
                                     and not self._did_duplicate_data)
                        if duplicate:
                            self._did_duplicate_data = True
                            self.duplicated_data += 1
                    if should_drop:
                        self._record_tcp(source_side, frame, forwarded=False)
                        continue
                    if inject_ooo and metadata is not None:
                        # Shift the first byte out so the injected tail is valid at
                        # its new sequence; the original later fills the one-byte gap
                        # and overlaps these same bytes without changing stream data.
                        out_of_order = self._advance_data_sequence_one_byte(
                            frame, metadata["sequence"] + 1,
                        )
                        with self.lock:
                            event_baseline = len(self.tcp_events)
                        for _ in range(4):
                            forward(out_of_order, injected=True)
                            deadline = time.monotonic() + 0.1
                            acknowledged = False
                            while time.monotonic() < deadline:
                                with self.lock:
                                    acknowledged = any(
                                        event["source_side"] == 1 - source_side
                                        and event["source_port"] == metadata["destination_port"]
                                        and event["destination_port"] == metadata["source_port"]
                                        and event["flags"] & 0x13 == 0x10
                                        and event["acknowledgement"] == metadata["sequence"]
                                        and not event["payload"]
                                        for event in reversed(self.tcp_events[event_baseline:])
                                    )
                                if acknowledged:
                                    with self.lock:
                                        self.out_of_order_acknowledged = 1
                                    break
                                time.sleep(0.001)
                            if acknowledged:
                                break
                    forward(frame)
                    if duplicate:
                        forward(frame, injected=True)
                    continue

                forward(frame, injected=inject_persist_reset)
                if duplicate_syn_frame:
                    forward(frame, injected=True)
                if duplicate_fin is not None:
                    # Let the peer finish close and install its tombstone first.
                    time.sleep(2.0)
                    forward_from(0, duplicate_fin, injected=True)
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



def audit_data_stream(relay: EthernetRelay, sending_side: int, port: int,
                      expected: bytes, max_segment: int, *, as_client: bool,
                      require_every_boundary_ack: bool = True):
    with relay.lock:
        events = list(relay.tcp_events)
    receiver_side = 1 - sending_side
    if as_client:
        data_events = [event for event in events
                       if event["source_side"] == sending_side
                       and event["destination_port"] == port]
        receiver_acks = [event for event in events
                         if event["source_side"] == receiver_side
                         and event["forwarded"]
                         and event["source_port"] == port
                         and event["flags"] & 0x10]
    else:
        data_events = [event for event in events
                       if event["source_side"] == sending_side
                       and event["source_port"] == port]
        receiver_acks = [event for event in events
                         if event["source_side"] == receiver_side
                         and event["forwarded"]
                         and event["destination_port"] == port
                         and event["flags"] & 0x10]

    unique_segments = []
    seen = {}
    stream_origin = next(
        (event["sequence"] for event in data_events
         if event["payload"] and not event["injected"]),
        0,
    )
    covered_bytes = {}
    for event in data_events:
        payload = event["payload"]
        if not event["forwarded"] or event["injected"] or not payload:
            continue
        sequence = event["sequence"]
        previous = seen.get(sequence)
        if previous is not None:
            if previous != payload:
                raise RuntimeError("retransmitted TCP sequence carried different bytes")
            continue
        seen[sequence] = payload
        offset = (sequence - stream_origin) & 0xFFFFFFFF
        if offset + len(payload) > len(expected):
            raise RuntimeError("TCP data segment extended beyond the expected application stream")
        adds_application_bytes = False
        for index, byte in enumerate(payload):
            stream_index = offset + index
            previous_byte = covered_bytes.get(stream_index)
            if previous_byte is not None and previous_byte != byte:
                raise RuntimeError("overlapping TCP retransmission changed an accepted byte")
            if previous_byte is None:
                covered_bytes[stream_index] = byte
                adds_application_bytes = True
        if adds_application_bytes:
            unique_segments.append(event)

    unique_segments.sort(
        key=lambda event: (event["sequence"] - stream_origin) & 0xFFFFFFFF,
    )
    if len(covered_bytes) != len(expected):
        raise RuntimeError(
            f"TCP stream covered {len(covered_bytes)} unique bytes, expected {len(expected)}"
        )
    actual = bytes(covered_bytes[index] for index in range(len(expected)))
    if actual != expected:
        raise RuntimeError(
            f"TCP stream mismatch side={sending_side} port={port}: "
            f"got {len(actual)} bytes, expected {len(expected)}; "
            f"segments={[len(event['payload']) for event in unique_segments]}"
        )
    if not unique_segments:
        raise RuntimeError(f"no TCP data segments observed for port {port}")
    if any(len(event["payload"]) > max_segment for event in unique_segments):
        raise RuntimeError(f"TCP segment exceeded expected bound {max_segment}")

    sequence = unique_segments[0]["sequence"]
    boundaries = set()
    final_segment = unique_segments[-1]
    final_data_end = (final_segment["sequence"] + len(final_segment["payload"])) & 0xFFFFFFFF
    final_fin_attached = bool(final_segment["flags"] & 0x01)
    final_fin_end = (final_data_end + int(final_fin_attached)) & 0xFFFFFFFF
    acknowledged = {
        event.get("wire_acknowledgement", event["acknowledgement"])
        for event in receiver_acks
    }
    total = 0
    for event in unique_segments:
        if event["sequence"] != sequence:
            raise RuntimeError("TCP segment sequence boundaries are not contiguous")
        total += len(event["payload"])
        sequence = (sequence + len(event["payload"])) & 0xFFFFFFFF
        boundaries.add(sequence)
    if require_every_boundary_ack:
        missing = boundaries - acknowledged
        if final_fin_attached:
            if final_fin_end not in acknowledged:
                raise RuntimeError(
                    f"receiver did not cumulatively ACK final data plus FIN at {final_fin_end}"
                )
            missing.discard(final_data_end)
        if missing:
            raise RuntimeError(f"receiver omitted cumulative ACK boundaries: {sorted(missing)}")
    else:
        first_sequence = unique_segments[0]["sequence"]
        max_cumulative_advance = total
        if final_fin_attached:
            if final_fin_end not in acknowledged:
                raise RuntimeError(
                    f"receiver did not cumulatively ACK final data plus FIN at {final_fin_end}"
                )
            max_cumulative_advance += 1
        valid_advances = [
            (ack - first_sequence) & 0xFFFFFFFF
            for ack in acknowledged
            if ((ack - first_sequence) & 0xFFFFFFFF) < (1 << 31)
        ]
        for boundary in boundaries:
            required_advance = (boundary - first_sequence) & 0xFFFFFFFF
            if not any(required_advance <= advance <= max_cumulative_advance
                       for advance in valid_advances):
                raise RuntimeError(
                    f"no forwarded cumulative ACK covered stream boundary {boundary}; "
                    f"first={first_sequence} advance={required_advance} total={total} "
                    f"final_fin={final_fin_attached} fin_end={final_fin_end} "
                    f"ack_advances={sorted(set(valid_advances))}"
                )
    return [len(event["payload"]) for event in unique_segments]


def assert_fast_retransmit(relay: EthernetRelay, sending_side: int, port: int,
                           expected: bytes, missing_offset: int, *, as_client: bool,
                           allow_rto_fallback: bool = False):
    with relay.lock:
        events = list(relay.tcp_events)
    data = [event for event in events
            if event["source_side"] == sending_side
            and (event["destination_port"] == port if as_client
                 else event["source_port"] == port)
            and event["payload"] and not event["injected"]]
    dropped = [event for event in data if not event["forwarded"]]
    if len(dropped) != 1:
        raise RuntimeError(f"fast-retransmit relay dropped {len(dropped)} segments; expected exactly one")
    first_sequence = data[0]["sequence"]
    missing_sequence = (first_sequence + missing_offset) & 0xFFFFFFFF
    if dropped[0]["sequence"] != missing_sequence:
        raise RuntimeError(
            f"relay dropped sequence {dropped[0]['sequence']}, expected interior sequence {missing_sequence}"
        )

    segment_counts = {}
    segment_payloads = {}
    for event in data:
        sequence = event["sequence"]
        segment_counts[sequence] = segment_counts.get(sequence, 0) + 1
        previous = segment_payloads.setdefault(sequence, event["payload"])
        if previous != event["payload"]:
            raise RuntimeError("fast-retransmitted sequence carried different payload bytes")
    expected_sequences = [
        (first_sequence + offset) & 0xFFFFFFFF
        for offset in range(0, len(expected), 64)
    ]
    if set(segment_counts) != set(expected_sequences):
        raise RuntimeError(
            f"fast-retransmit data sequence set differs from the expected stream: {sorted(segment_counts)}"
        )
    if b"".join(segment_payloads[sequence] for sequence in expected_sequences) != expected:
        raise RuntimeError("fast-retransmit data frames do not preserve the exact application byte stream")
    expected_counts = {sequence: (2 if sequence == missing_sequence else 1)
                       for sequence in expected_sequences}
    if segment_counts != expected_counts:
        fallback_counts = (
            allow_rto_fallback
            and segment_counts[missing_sequence] == 2
            and all(count in (1, 2) for count in segment_counts.values())
            and any(count == 2 for sequence, count in segment_counts.items()
                    if sequence != missing_sequence)
        )
        if not fallback_counts:
            raise RuntimeError(
                f"fast recovery retransmitted more than its missing segment or exceeded the "
                f"single RTO fallback bound: observed {segment_counts}, expected {expected_counts}"
            )

    missing_retransmission = next(
        event for event in data if event["sequence"] == missing_sequence and event["forwarded"]
    )
    forwarded_seen = set()
    later_retransmissions = []
    for event in data:
        if not event["forwarded"]:
            continue
        sequence = event["sequence"]
        if sequence in forwarded_seen:
            later_retransmissions.append(event)
        else:
            forwarded_seen.add(sequence)
    if any(event["timestamp"] <= missing_retransmission["timestamp"]
           for event in later_retransmissions):
        origin = min(event["timestamp"] for event in data)
        timeline = [
            (event["sequence"], len(event["payload"]), event["forwarded"],
             round(event["timestamp"] - origin, 6))
            for event in sorted(data, key=lambda item: item["timestamp"])
        ]
        receiver_side = 1 - sending_side
        acknowledgements = [
            (event["acknowledgement"], event["flags"], event["forwarded"],
             round(event["timestamp"] - origin, 6))
            for event in sorted(events, key=lambda item: item["timestamp"])
            if event["source_side"] == receiver_side
            and event["source_port"] == data[0]["destination_port"]
            and event["destination_port"] == data[0]["source_port"]
            and event["flags"] == 0x10 and not event["payload"]
        ]
        raise RuntimeError(
            "a non-missing segment was retransmitted before the hole-only fast retransmission; "
            f"missing={missing_sequence}, timeline={timeline}, acknowledgements={acknowledgements}"
        )

    receiver_side = 1 - sending_side
    dropped_ack = [event for event in events
                   if event["source_side"] == receiver_side and event["forwarded"]
                   and event["source_port"] == (port if as_client else data[0]["destination_port"])
                   and event["destination_port"] == (data[0]["source_port"] if as_client else port)
                   and event["flags"] == 0x10 and not event["payload"]
                   and event.get("wire_acknowledgement", event["acknowledgement"]) == missing_sequence
                   and event["timestamp"] < missing_retransmission["timestamp"]]
    if len(dropped_ack) < 3:
        raise RuntimeError(
            f"fast retransmission followed only {len(dropped_ack)} forwarded pure duplicate ACKs"
        )


def assert_partial_ack_recovery(relay: EthernetRelay, sending_side: int, port: int,
                                expected: bytes, missing_offsets: tuple[int, ...],
                                *, as_client: bool):
    with relay.lock:
        events = list(relay.tcp_events)
    data = [event for event in events
            if event["source_side"] == sending_side
            and (event["destination_port"] == port if as_client
                 else event["source_port"] == port)
            and event["payload"] and not event["injected"]]
    if not data:
        raise RuntimeError("partial-ACK recovery audit observed no TCP data frames")
    first_sequence = data[0]["sequence"]
    dropped = [event for event in data if not event["forwarded"]]
    dropped_offsets = sorted(
        (event["sequence"] - first_sequence) & 0xFFFFFFFF for event in dropped
    )
    if dropped_offsets != sorted(missing_offsets):
        raise RuntimeError(
            f"relay dropped sequence offsets {dropped_offsets}, expected {sorted(missing_offsets)}"
        )
    if any(not event["ip_checksum_valid"] or not event["tcp_checksum_valid"]
           for event in data):
        raise RuntimeError("a data or retransmission frame had an invalid IP/TCP checksum")

    expected_sequences = [
        (first_sequence + offset) & 0xFFFFFFFF
        for offset in range(0, len(expected), 64)
    ]
    segment_counts = {}
    segment_payloads = {}
    for event in data:
        sequence = event["sequence"]
        segment_counts[sequence] = segment_counts.get(sequence, 0) + 1
        previous = segment_payloads.setdefault(sequence, event["payload"])
        if previous != event["payload"]:
            raise RuntimeError("partial-ACK retransmission changed a sequence's payload bytes")
    if set(segment_counts) != set(expected_sequences):
        raise RuntimeError("partial-ACK recovery observed unexpected or missing data sequence numbers")
    if b"".join(segment_payloads[sequence] for sequence in expected_sequences) != expected:
        raise RuntimeError("partial-ACK recovery changed the exact application byte stream")
    missing_sequences = {
        (first_sequence + offset) & 0xFFFFFFFF for offset in missing_offsets
    }
    expected_counts = {
        sequence: (2 if sequence in missing_sequences else 1)
        for sequence in expected_sequences
    }
    if segment_counts != expected_counts:
        raise RuntimeError(
            "recovery retransmitted data outside the two missing sequence ranges: "
            f"observed={segment_counts}, expected={expected_counts}"
        )

    sender = data[0]
    receiver_side = 1 - sending_side
    receiver_port = sender["destination_port"]
    sender_port = sender["source_port"]
    acknowledgements = [
        event for event in events
        if event["source_side"] == receiver_side and event["forwarded"]
        and event["source_port"] == receiver_port
        and event["destination_port"] == sender_port
        and event["flags"] == 0x10 and not event["payload"]
    ]
    first_missing = (first_sequence + missing_offsets[0]) & 0xFFFFFFFF
    second_missing = (first_sequence + missing_offsets[1]) & 0xFFFFFFFF
    retransmissions = {}
    for sequence in (first_missing, second_missing):
        matches = [event for event in data
                   if event["sequence"] == sequence and event["forwarded"]]
        if not matches:
            raise RuntimeError(f"missing sequence {sequence} was never retransmitted")
        retransmissions[sequence] = matches[0]
    first_retransmission = retransmissions[first_missing]
    second_retransmission = retransmissions[second_missing]
    if first_retransmission["timestamp"] >= second_retransmission["timestamp"]:
        raise RuntimeError("the second missing sequence was retransmitted before the first hole")

    duplicate_acks = [event for event in acknowledgements
                      if event.get("wire_acknowledgement", event["acknowledgement"])
                      == first_missing
                      and event["timestamp"] < first_retransmission["timestamp"]]
    if len(duplicate_acks) < 3:
        raise RuntimeError(
            f"first fast retransmit followed only {len(duplicate_acks)} duplicate ACKs"
        )
    partial_acks = [event for event in acknowledgements
                    if event.get("wire_acknowledgement", event["acknowledgement"])
                    == second_missing
                    and first_retransmission["timestamp"] < event["timestamp"]
                    < second_retransmission["timestamp"]]
    if not partial_acks:
        raise RuntimeError("second hole retransmission was not preceded by its partial ACK")
    data_end = (first_sequence + len(expected)) & 0xFFFFFFFF
    final_segment = next((event for event in data
                          if ((event["sequence"] + len(event["payload"])) & 0xFFFFFFFF)
                          == data_end), None)
    if final_segment is None:
        raise RuntimeError("partial-ACK recovery could not identify the final data segment")
    recovery_edge = (data_end + int(bool(final_segment["flags"] & 0x01))) & 0xFFFFFFFF
    if not any(
        event.get("wire_acknowledgement", event["acknowledgement"]) == recovery_edge
        and event["timestamp"] > second_retransmission["timestamp"]
        for event in acknowledgements
    ):
        raise RuntimeError("receiver did not acknowledge the saved recovery edge after both holes")


def _unique_direction_data(events, sending_side: int, port: int, *, as_client: bool):
    source_port = None if as_client else port
    destination_port = port if as_client else None
    data = []
    seen = set()
    for event in events:
        if (event["source_side"] != sending_side or not event["forwarded"]
                or event["injected"] or not event["payload"]):
            continue
        if source_port is not None and event["source_port"] != source_port:
            continue
        if destination_port is not None and event["destination_port"] != destination_port:
            continue
        if event["sequence"] in seen:
            continue
        seen.add(event["sequence"])
        data.append(event)
    return data


def assert_ack_release_after_full_flight(relay: EthernetRelay, port: int,
                                         client_side: int, threshold: int):
    with relay.lock:
        events = list(relay.tcp_events)
        release_counts = dict(relay.ack_release_counts)
    for sending_side in (client_side, 1 - client_side):
        as_client = sending_side == client_side
        data = _unique_direction_data(events, sending_side, port, as_client=as_client)
        if len(data) < threshold or release_counts.get(sending_side, 0) < threshold:
            raise RuntimeError(
                f"sender side={sending_side} released ACK before observing "
                f"{threshold} unique in-flight segments; saw {len(data)}"
            )
        receiver_side = 1 - sending_side
        first_ack_time = next((
            event["timestamp"] for event in events
            if event["source_side"] == receiver_side and event["forwarded"]
            and event["source_port"] == data[0]["destination_port"]
            and event["destination_port"] == data[0]["source_port"]
            and event["flags"] & 0x10 and event["timestamp"] > data[0]["timestamp"]
        ), None)
        if first_ack_time is None or first_ack_time <= data[threshold - 1]["timestamp"]:
            raise RuntimeError(
                f"ACK reached sender side={sending_side} before {threshold} data segments were in flight"
            )


def assert_partial_ack_progress(relay: EthernetRelay, sending_side: int, port: int,
                                expected_length: int, *, as_client: bool):
    with relay.lock:
        events = list(relay.tcp_events)
        partial_value = relay.partial_ack_value
        original_value = relay.partial_ack_original
        injected = relay.partial_ack_done
    if not injected or partial_value is None or original_value is None:
        raise RuntimeError("relay did not inject the requested partial ACK")
    data = _unique_direction_data(events, sending_side, port, as_client=as_client)
    first_sequence = data[0]["sequence"]
    data_end = (first_sequence + expected_length) & 0xFFFFFFFF
    final_segment = next((event for event in data
                          if ((event["sequence"] + len(event["payload"])) & 0xFFFFFFFF)
                          == data_end), None)
    if final_segment is None:
        raise RuntimeError("partial-ACK progress could not identify the final data segment")
    final_sequence = (data_end + int(bool(final_segment["flags"] & 0x01))) & 0xFFFFFFFF
    receiver_side = 1 - sending_side
    receiver_acks = [
        event for event in events
        if event["source_side"] == receiver_side and event["forwarded"]
        and event["source_port"] == data[0]["destination_port"]
        and event["destination_port"] == data[0]["source_port"]
        and event["flags"] & 0x10
    ]
    partial_events = [event for event in receiver_acks
                      if event.get("wire_acknowledgement", event["acknowledgement"])
                      == partial_value]
    if not partial_events:
        raise RuntimeError("partial ACK was not forwarded to the sender")
    partial_event = partial_events[0]
    if not partial_event["tcp_checksum_valid"]:
        raise RuntimeError("relay partial ACK has an invalid TCP checksum")
    final_acks = [event for event in receiver_acks
                  if event.get("wire_acknowledgement", event["acknowledgement"])
                  == final_sequence
                  and event["timestamp"] > partial_event["timestamp"]]
    if not final_acks:
        raise RuntimeError("cumulative ACK did not advance beyond the injected partial ACK")
    if ((original_value - partial_value) & 0xFFFFFFFF) == 0:
        raise RuntimeError("injected partial ACK did not trim the original ACK boundary")


CONGESTION_AUDIT = re.compile(
    rb"NORTHSTAR_NET_TCP_CWND side=(?P<side>client|server)"
    rb"(?: slot=(?P<slot>\d+))? local_port=(?P<local_port>\d+)"
    rb" remote_port=(?P<remote_port>\d+) event=(?P<event>[a-z_]+)"
    rb" cwnd=(?P<cwnd>\d+) ssthresh=(?P<ssthresh>\d+)"
    rb" flight=(?P<flight>\d+) bytes=(?P<bytes>\d+)"
)
INITIAL_CWND_BYTES = 640
MAX_FLIGHT_BYTES = 16 * 64


def parse_congestion_records(output: bytes):
    return [
        {
            key: (value.decode() if key in ("side", "event") and value is not None
                  else int(value) if value is not None else None)
            for key, value in match.groupdict().items()
        }
        for match in CONGESTION_AUDIT.finditer(output)
    ]


def assert_congestion_audit(output: bytes, side: str, port: int, *,
                            require_fast_recovery: bool = False,
                            partial_ack_count: int | None = None,
                            require_timeout: bool = False):
    records = [
        record for record in parse_congestion_records(output)
        if record["side"] == side
        and (record["remote_port"] == port if side == "client"
             else record["local_port"] == port)
    ]
    new_data = [record for record in records if record["event"] == "new_data"]
    if not new_data:
        raise RuntimeError(f"{side} port={port} emitted no auditable new-data cwnd records")
    initial = [record for record in records if record["event"] == "init"]
    if len(initial) != 1 or initial[0]["cwnd"] != INITIAL_CWND_BYTES:
        raise RuntimeError(
            f"{side} port={port} handshake did not retain RFC 6928 IW10: {initial!r}"
        )
    if records.index(initial[0]) > records.index(new_data[0]):
        raise RuntimeError(f"{side} port={port} sent data before its IW10 handshake audit")
    if new_data[0]["cwnd"] < INITIAL_CWND_BYTES:
        raise RuntimeError(
            f"{side} port={port} reduced cwnd below IW10 before its first data send: {new_data[0]!r}"
        )
    for record in new_data:
        if not 0 < record["bytes"] <= 64:
            raise RuntimeError(f"{side} emitted a new-data segment outside MSS64: {record!r}")
        if record["flight"] > record["cwnd"]:
            raise RuntimeError(
                f"{side} sent new data while FlightSize exceeded cwnd: {record!r}"
            )
        if record["flight"] > MAX_FLIGHT_BYTES:
            raise RuntimeError(f"{side} exceeded fixed 16-segment SendWindow: {record!r}")

    fast_recovery = [record for record in records if record["event"] == "fast_retransmit"]
    if require_fast_recovery:
        if len(fast_recovery) != 1:
            raise RuntimeError(
                f"{side} expected exactly one fast-recovery cwnd transition, got {fast_recovery!r}"
            )
        record = fast_recovery[0]
        expected_threshold = max(record["flight"] // 2, 2 * 64)
        if (record["ssthresh"] != expected_threshold
                or record["cwnd"] != expected_threshold + 3 * 64):
            raise RuntimeError(
                f"{side} fast recovery did not use FlightSize/2 and NewReno inflation: {record!r}"
            )
        if sum(item["event"] == "recovery_complete" for item in records) != 1:
            raise RuntimeError(f"{side} did not log exactly one full recovery ACK: {records!r}")
    if partial_ack_count is not None:
        partial = [record for record in records if record["event"] == "partial_ack"]
        if len(partial) != partial_ack_count:
            raise RuntimeError(
                f"{side} partial-ACK cwnd transitions={partial!r}, expected {partial_ack_count}"
            )
    if require_timeout:
        timeouts = [record for record in records if record["event"] == "rto"]
        if len(timeouts) != 1:
            raise RuntimeError(f"{side} expected one RTO congestion response, got {timeouts!r}")
        record = timeouts[0]
        if (record["cwnd"] != 64
                or record["ssthresh"] != max(record["flight"] // 2, 2 * 64)):
            raise RuntimeError(f"{side} RTO did not collapse cwnd to one MSS: {record!r}")
        if fast_recovery:
            raise RuntimeError(f"{side} entered fast recovery after its RTO event: {fast_recovery!r}")
    return records


def assert_sequence_wrap(relay: EthernetRelay, sending_side: int, port: int,
                         expected_length: int, *, as_client: bool):
    with relay.lock:
        events = list(relay.tcp_events)
    data = _unique_direction_data(events, sending_side, port, as_client=as_client)
    first_sequence = data[0]["sequence"]
    final_sequence = (first_sequence + expected_length) & 0xFFFFFFFF
    if first_sequence != 0xFFFFFFF1 or final_sequence >= first_sequence:
        raise RuntimeError(
            f"wire sequence did not cross 32-bit wrap: start={first_sequence:#x} "
            f"end={final_sequence:#x}"
        )


def assert_fin_sequence_and_ack(relay: EthernetRelay, sending_side: int, port: int,
                                expected_length: int, *, as_client: bool):
    with relay.lock:
        events = list(relay.tcp_events)
    data = _unique_direction_data(events, sending_side, port, as_client=as_client)
    first_sequence = data[0]["sequence"]
    data_end = (first_sequence + expected_length) & 0xFFFFFFFF
    source_port = data[0]["source_port"]
    destination_port = data[0]["destination_port"]
    fins = [event for event in events
            if event["source_side"] == sending_side and event["forwarded"]
            and event["source_port"] == source_port
            and event["destination_port"] == destination_port
            and event["flags"] & 0x01]
    if not fins:
        raise RuntimeError(f"sender side={sending_side} did not send FIN")
    if any(event["payload"] for event in fins):
        raise RuntimeError("sender attached payload to FIN instead of reserving FIN sequence space")
    fin = min(fins, key=lambda event: event["timestamp"])
    if ((fin["sequence"] + len(fin["payload"])) & 0xFFFFFFFF) != data_end:
        raise RuntimeError("FIN sequence did not follow the complete transmitted stream")
    fin_end = (data_end + 1) & 0xFFFFFFFF
    reverse_acks = [event for event in events
                    if event["source_side"] == 1 - sending_side and event["forwarded"]
                    and event["source_port"] == destination_port
                    and event["destination_port"] == source_port
                    and event["flags"] & 0x10]
    if fin["sequence"] != data_end:
        raise RuntimeError("standalone FIN sequence did not follow the complete transmitted stream")
    if not any(
        event.get("wire_acknowledgement", event["acknowledgement"]) == data_end
        and event["window"] > 0
        and event["timestamp"] < fin["timestamp"]
        for event in reverse_acks
    ):
        raise RuntimeError(
            "sender emitted standalone FIN before a data ACK advertised sequence space"
        )
    if not any(event.get("wire_acknowledgement", event["acknowledgement"]) == fin_end
               and event["timestamp"] > fin["timestamp"] for event in reverse_acks):
        raise RuntimeError("peer did not cumulatively ACK the sender FIN")


def assert_out_of_order_ack_progress(relay: EthernetRelay, sending_side: int, port: int):
    with relay.lock:
        events = list(relay.tcp_events)
    injected_segments = [
        event for event in events
        if event["source_side"] == sending_side
        and event["injected"] and event["forwarded"] and event["payload"]
        and port in (event["source_port"], event["destination_port"])
    ]
    pair = None
    for injected in injected_segments:
        original_sequence = (injected["sequence"] - 1) & 0xFFFFFFFF
        original = next((
            event for event in events
            if event["source_side"] == sending_side
            and event["forwarded"] and not event["injected"]
            and event["source_port"] == injected["source_port"]
            and event["destination_port"] == injected["destination_port"]
            and event["sequence"] == original_sequence
            and len(event["payload"]) == len(injected["payload"]) + 1
            and event["payload"][1:] == injected["payload"]
            and event["timestamp"] > injected["timestamp"]
        ), None)
        if original is not None:
            pair = injected, original
            break
    if pair is None:
        raise RuntimeError("relay trace lacks a sequence-correct one-byte-gap overlap pair")

    injected, original = pair
    if not injected["ip_checksum_valid"] or not injected["tcp_checksum_valid"]:
        raise RuntimeError("relay generated an invalid-checksum out-of-order segment")
    receiver_side = 1 - sending_side
    acknowledgements = [
        event for event in events
        if event["source_side"] == receiver_side
        and event["source_port"] == injected["destination_port"]
        and event["destination_port"] == injected["source_port"]
        and event["flags"] & 0x13 == 0x10
        and not event["payload"]
    ]
    before_fill = [event for event in acknowledgements
                   if injected["timestamp"] < event["timestamp"] < original["timestamp"]]
    if not before_fill:
        raise RuntimeError("receiver did not ACK while the injected sequence gap was open")
    if any(event["acknowledgement"] != original["sequence"] for event in before_fill):
        raise RuntimeError("cumulative ACK advanced beyond the first missing byte")
    expected_next = (original["sequence"] + len(original["payload"])) & 0xFFFFFFFF
    if not any(event["timestamp"] > original["timestamp"]
               and event["acknowledgement"] == expected_next
               for event in acknowledgements):
        raise RuntimeError("receiver did not advance cumulative ACK after the gap was repaired")


def stream_payload() -> str:
    pattern = b"northstar stream 0123456789 "
    return (pattern * ((512 + len(pattern) - 1) // len(pattern)))[:512].decode("ascii")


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


def assert_zero_window_persist(relay: EthernetRelay, sender_side: int,
                               receiver_side: int, server_port: int,
                               sender_output: bytes):
    with relay.lock:
        observations = list(relay.persist_probe_observations)
        ack_drops = relay.persist_ack_drops
        events = list(relay.tcp_events)
        opened_at = relay.persist_opened_at
    if len(observations) != 3 or opened_at is None:
        raise RuntimeError(
            f"persist relay observed {len(observations)} probes and opened at {opened_at}"
        )
    if [event["forwarded"] for event in observations] != [True, True, True]:
        raise RuntimeError("relay did not forward all three persist probe transmissions")
    if ack_drops != 2:
        raise RuntimeError(f"relay dropped {ack_drops} probe ACKs; expected exactly two")
    probe_sequence = observations[0]["sequence"]
    probe_payload = observations[0]["payload"]
    if len(probe_payload) != 1 or any(
        event["sequence"] != probe_sequence or event["payload"] != probe_payload
        for event in observations
    ):
        raise RuntimeError("persist retransmissions changed their one-byte sequence or payload")
    if any(not event["ip_checksum_valid"] or not event["tcp_checksum_valid"]
           for event in observations):
        raise RuntimeError("persist probe or retransmission had an invalid checksum")
    first_interval = observations[1]["timestamp"] - observations[0]["timestamp"]
    second_interval = observations[2]["timestamp"] - observations[1]["timestamp"]
    if first_interval <= 0 or not 1.5 <= second_interval / first_interval <= 3.0:
        raise RuntimeError(
            f"persist intervals did not exponentially back off: "
            f"{first_interval:.6f}s then {second_interval:.6f}s"
        )

    window_zero_syn = [
        event for event in events
        if event["source_side"] == receiver_side
        and event["flags"] & 0x02
        and event["window"] == 0
        and server_port in (event["source_port"], event["destination_port"])
    ]
    if not window_zero_syn:
        raise RuntimeError("peer did not advertise a zero window during connection setup")

    def is_sender_data(event):
        return (
            event["source_side"] == sender_side
            and event["payload"]
            and (event["destination_port"] == server_port
                 if sender_side == 1 else event["source_port"] == server_port)
        )

    sender_data = [event for event in events if is_sender_data(event)]
    before_open = [event for event in sender_data if event["timestamp"] < opened_at]
    if len(before_open) != 2 or any(
        len(event["payload"]) != 1 or event["sequence"] != probe_sequence
        for event in before_open
    ):
        raise RuntimeError("sender emitted ordinary or advancing data before the window opened")
    counts = {}
    payload_by_sequence = {}
    for event in sender_data:
        sequence = event["sequence"]
        counts[sequence] = counts.get(sequence, 0) + 1
        previous = payload_by_sequence.setdefault(sequence, event["payload"])
        if previous != event["payload"]:
            raise RuntimeError("a retransmitted sender sequence changed its payload")
    if counts.get(probe_sequence) != 3 or any(
        count != 1 for sequence, count in counts.items() if sequence != probe_sequence
    ):
        raise RuntimeError(f"persist caused unexpected duplicate or missing data: {counts}")

    probe = next(event for event in sender_data if event["sequence"] == probe_sequence)
    window_open_ack = [
        event for event in events
        if event["source_side"] == receiver_side
        and event["source_port"] == probe["destination_port"]
        and event["destination_port"] == probe["source_port"]
        and event["flags"] & 0x10
        and event["acknowledgement"] == (probe_sequence + 1) & 0xFFFFFFFF
        and event["window"] > 0
        and event["forwarded"]
        and event["timestamp"] >= opened_at
    ]
    if not window_open_ack:
        raise RuntimeError("receiver did not ACK the probe and reopen its advertised window")

    persist_lines = re.findall(
        rb"NORTHSTAR_NET_TCP(?:_SERVER)?_PERSIST_PROBE[^\r\n]*interval_ticks=(\d+)",
        sender_output,
    )
    if [int(value) for value in persist_lines] != [300, 600, 1200]:
        raise RuntimeError(f"sender persist backoff logs are incomplete or wrong: {persist_lines!r}")
    ordinary_data_rto = [
        line for line in sender_output.splitlines()
        if b"TCP_RETRANSMIT retry=" in line and b"flags=16" in line
    ]
    if ordinary_data_rto:
        raise RuntimeError(f"persist probe exhausted or used ordinary data RTO: {ordinary_data_rto!r}")


def assert_first_server_probe_ack_not_sampled(relay: EthernetRelay, server_port: int,
                                               server_output: bytes):
    with relay.lock:
        observations = list(relay.persist_probe_observations)
        events = list(relay.tcp_events)
        opened_at = relay.persist_opened_at
    if len(observations) != 1 or opened_at is None:
        raise RuntimeError(
            f"single-probe regression observed {len(observations)} probes and opened at {opened_at}"
        )
    probe = observations[0]
    acknowledgement = (probe["sequence"] + 1) & 0xFFFFFFFF
    probe_acks = [
        event for event in events
        if event["source_side"] == 1
        and event["source_port"] == probe["destination_port"]
        and event["destination_port"] == probe["source_port"]
        and event["flags"] & 0x10
        and event["acknowledgement"] == acknowledgement
        and event["window"] > 0
        and event["forwarded"]
    ]
    if not probe_acks:
        raise RuntimeError("the first server persist probe did not receive a forwarded opening-window ACK")
    sample_acks = [
        int(match.group(1))
        for match in re.finditer(
            rb"NORTHSTAR_NET_TCP_RTT_SAMPLE side=server[^\r\n]* ack=(\d+)",
            server_output,
        )
    ]
    if acknowledgement in sample_acks:
        raise RuntimeError(
            f"server sampled the first persist-probe ACK for RTT: {sample_acks}"
        )
    intervals = [
        int(value) for value in re.findall(
            rb"NORTHSTAR_NET_TCP_SERVER_PERSIST_PROBE[^\r\n]*interval_ticks=(\d+)",
            server_output,
        )
    ]
    if intervals != [300]:
        raise RuntimeError(f"first-probe RTT regression did not stop after one probe: {intervals}")


def assert_real_zero_window_ack(relay: EthernetRelay, sender_side: int,
                                server_port: int, stream_length: int):
    with relay.lock:
        events = list(relay.tcp_events)
    sender_data = [
        event for event in events
        if event["source_side"] == sender_side
        and event["payload"]
        and (event["destination_port"] == server_port
             if sender_side == 1 else event["source_port"] == server_port)
    ]
    if not sender_data:
        raise RuntimeError("real-window audit found no sender payload")
    first = sender_data[0]
    data_end = (first["sequence"] + stream_length) & 0xFFFFFFFF
    final_segment = next((event for event in sender_data
                          if ((event["sequence"] + len(event["payload"])) & 0xFFFFFFFF)
                          == data_end), None)
    if final_segment is None:
        raise RuntimeError("real-window audit could not identify the final data segment")
    expected_ack = (data_end + int(bool(final_segment["flags"] & 0x01))) & 0xFFFFFFFF
    receiver_acks = [
        event for event in events
        if event["source_side"] == 1 - sender_side
        and event["source_port"] == first["destination_port"]
        and event["destination_port"] == first["source_port"]
        and event["flags"] & 0x10
        and not event["flags"] & 0x07
        and not event["payload"]
        and event["acknowledgement"] == expected_ack
        and event["window"] == 0
        and event["forwarded"]
    ]
    if not receiver_acks:
        direction = "client-to-server" if sender_side == 1 else "server-to-client"
        raise RuntimeError(
            f"{direction} receiver did not advertise its actual zero buffer window "
            f"at acknowledgement {expected_ack}"
        )


def run_exchange(server, client, server_cursor: int, client_cursor: int,
                 server_ip: str, client_ip: str, port: int, text: str,
                 relay: EthernetRelay, drop_syns: int = 0, drop_synacks: int = 0,
                 isolate_server_synack_rto: bool = False,
                 corrupt_syn: bool = False, second_syn: bool = False,
                 duplicate_syn: bool = False,
                 drop_data: bool = False, duplicate_data: bool = False,
                 out_of_order_data: bool = False,
                 out_of_order_echo_data: bool = False, advertised_window=None,
                 drop_final_ack: bool = False,
                 drop_window_reopen: bool = False,
                 hold_acks_until_data_segments=None, partial_ack: bool = False,
                 sequence_wrap: bool = False,
                 drop_data_direction: str | None = None,
                 drop_data_offset: int = 0,
                 fast_retransmit_data: bool = False,
                 fast_recovery_offsets: tuple[int, ...] = (),
                 persist_sender: str | None = None,
                 assert_actual_zero_window: bool = False,
                 persist_open_after_probes: int | None = None,
                 persist_drop_acks_before_open: bool | None = None,
                 drop_client_fin_window_reopen: bool = False):
    payload = text.encode("ascii")
    side_for_ip = {"192.0.2.1": 1, "192.0.2.2": 0}
    client_side = side_for_ip[client_ip]
    server_side = side_for_ip[server_ip]
    if persist_sender not in (None, "client", "server"):
        raise RuntimeError(f"unsupported persist sender {persist_sender!r}")
    if drop_window_reopen and drop_client_fin_window_reopen:
        raise RuntimeError("one exchange cannot drop both FIN-window reopen directions")
    if assert_actual_zero_window and (persist_sender is not None or advertised_window is not None):
        raise RuntimeError("actual receive-window audit cannot use a relay-clamped window")
    if assert_actual_zero_window and len(payload) != 512:
        raise RuntimeError("actual receive-window audit requires exactly 512 payload bytes")
    persist_open_threshold = (
        (3 if persist_sender is not None else None)
        if persist_open_after_probes is None else persist_open_after_probes
    )
    persist_drop_acks = (
        persist_sender is not None
        if persist_drop_acks_before_open is None else persist_drop_acks_before_open
    )
    persist_sending_side = (
        client_side if persist_sender == "client"
        else server_side if persist_sender == "server"
        else None
    )
    persist_window_side = (
        1 - persist_sending_side if persist_sending_side is not None
        else server_side if advertised_window is not None
        else None
    )
    drop_side = client_side if drop_data else None
    if drop_data_direction == "client_to_server":
        drop_side = client_side
    elif drop_data_direction == "server_to_client":
        drop_side = server_side
    elif drop_data_direction is not None:
        raise RuntimeError(f"unsupported data-loss direction {drop_data_direction!r}")
    if fast_retransmit_data and drop_side is None:
        raise RuntimeError("fast-retransmit validation requires a configured data-loss direction")
    if fast_retransmit_data and drop_data_offset <= 0:
        raise RuntimeError("fast-retransmit validation requires an interior segment offset")
    if fast_retransmit_data and fast_recovery_offsets:
        raise RuntimeError("single-loss and multi-loss recovery modes are mutually exclusive")
    recovery_offsets = tuple(sorted(fast_recovery_offsets))
    if recovery_offsets:
        if drop_side is None:
            raise RuntimeError("partial-ACK recovery validation requires a data-loss direction")
        if (len(recovery_offsets) < 2
                or len(set(recovery_offsets)) != len(recovery_offsets)
                or any(offset <= 0 or offset + 64 >= len(payload) or offset % 64
                       for offset in recovery_offsets)
                or any(right - left <= 64
                       for left, right in zip(recovery_offsets, recovery_offsets[1:]))):
            raise RuntimeError(
                "partial-ACK recovery offsets must be distinct interior MSS boundaries "
                "with at least one delivered segment between holes"
            )
    if out_of_order_data and out_of_order_echo_data:
        raise RuntimeError("one exchange cannot inject in both directions with a single relay fault slot")
    out_of_order_side = (
        client_side if out_of_order_data
        else server_side if out_of_order_echo_data
        else None
    )
    relay.set_faults(
        drop_syns=drop_syns,
        drop_synacks=drop_synacks,
        drop_duplicate_client_syns=isolate_server_synack_rto,
        corrupt_syn=corrupt_syn,
        second_syn=second_syn,
        duplicate_syn=duplicate_syn,
        server_port=port,
        drop_data_side=drop_side,
        drop_data_offset=drop_data_offset,
        drop_data_offsets=recovery_offsets or None,
        drop_final_ack_side=client_side if drop_final_ack else None,
        drop_window_reopen_side=(
            server_side if drop_client_fin_window_reopen
            else client_side if drop_window_reopen
            else None
        ),
        fin_persist_clamp_after_reopen=drop_client_fin_window_reopen,
        duplicate_data_side=client_side if duplicate_data else None,
        out_of_order_data_side=out_of_order_side,
        window_clamp_side=persist_window_side,
        window_clamp=0 if persist_sender is not None else advertised_window,
        window_clamp_both=persist_sender == "client",
        persist_open_after_probes=(
            persist_open_threshold if persist_sender is not None else None
        ),
        persist_drop_acks_before_open=(persist_drop_acks and persist_sender is not None),
        ack_release_after_data_segments=hold_acks_until_data_segments,
        partial_ack=partial_ack,
        sequence_wrap_port=port if sequence_wrap else None,
        sequence_wrap_client_side=client_side if sequence_wrap else None,
        # Give the real guest polling loop time to consume each forwarded data
        # frame; this changes timing only, not packet contents, order, or loss.
        paced_data_side=(
            drop_side if fast_retransmit_data or recovery_offsets
            else server_side if (
                persist_sender is not None
                or hold_acks_until_data_segments is not None
                or assert_actual_zero_window
            ) else None
        ),
        data_forward_delay=(
            0.050 if (
                fast_retransmit_data or recovery_offsets
                or persist_sender is not None
                or hold_acks_until_data_segments is not None
                or assert_actual_zero_window
            )
            else 0.0
        ),
    )
    client_output_start = client_cursor
    server_output_start = server_cursor
    command = f"tcp-echo {server_ip} {port} {text}"
    # Prepare the long PS/2 line without Enter so the listener's bounded
    # accept timer starts only after QMP has finished typing the 512-byte text.
    shell.type_text(client[1], command)
    shell.type_text(server[1], f"tcp-serve {port}\n")
    server_cursor, server_listening = shell.wait_for(
        server[0], server[2], b"NORTHSTAR_NET_TCP_LISTEN", server_cursor, 15,
    )
    assert_contains(server_listening, f"local={server_ip}".encode(), "server local IPv4")
    if persist_sender == "server":
        assert_contains(
            server_listening,
            b"persist_timeout_ticks=24000",
            "bounded server persist elapsed-time limit",
        )
    shell.type_text(client[1], "\n")
    try:
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"TCP echo verified and connection closed",
            client_cursor, seconds=120,
        )
        client_cursor, client_output = shell.wait_for(
            client[0], client[2], b"northstar# ", client_cursor, seconds=15,
        )
    except Exception:
        with relay.lock:
            diagnostics = list(relay.tcp_events)
            persist_state = (
                relay.persist_probe_count,
                relay.persist_ack_drops,
                relay.persist_opened_at,
                relay.window_clamp,
                relay.dropped_acks,
            )
        if persist_sender is not None:
            print("TCP persist relay state:", persist_state)
        print("TCP relay trace:", [
            (event["source_side"], event["source_port"], event["destination_port"],
             hex(event["flags"]), event["sequence"], event["acknowledgement"],
             event["window"], len(event["payload"]), event["forwarded"], event["injected"])
            for event in diagnostics
        ])
        print("TCP server serial tail:", shell.serial_bytes(server[2])[-3500:])
        raise
    server_cursor, server_output = shell.wait_for(
        server[0], server[2], b"NORTHSTAR_NET_TCP_SERVER_SUCCESS", server_cursor, 60,
    )
    server_cursor, server_output = shell.wait_for(
        server[0], server[2], b"northstar# ", server_cursor, 15,
    )
    client_output = client_output[client_output_start:]
    server_output = server_output[server_output_start:]
    client_is_recovery_sender = drop_side == client_side and (
        fast_retransmit_data or bool(recovery_offsets)
    )
    server_is_recovery_sender = drop_side == server_side and (
        fast_retransmit_data or bool(recovery_offsets)
    )
    assert_congestion_audit(
        client_output,
        "client",
        port,
        require_fast_recovery=client_is_recovery_sender,
        partial_ack_count=(len(recovery_offsets) - 1
                           if recovery_offsets and drop_side == client_side else None),
        require_timeout=drop_data and drop_side == client_side,
    )
    assert_congestion_audit(
        server_output,
        "server",
        port,
        require_fast_recovery=server_is_recovery_sender,
        partial_ack_count=(len(recovery_offsets) - 1
                           if recovery_offsets and drop_side == server_side else None),
    )
    expected = str(len(payload)).encode()
    assert_contains(client_output, b"NORTHSTAR_NET_TCP_CONNECTED state=established", "Northstar TCP client handshake")
    client_chunk = min(64, advertised_window or 64)
    client_count = (len(payload) + client_chunk - 1) // client_chunk
    server_count = (len(payload) + 63) // 64
    if persist_sender == "client":
        client_count += 1
    elif persist_sender == "server":
        server_count += 1
    assert_contains(
        client_output,
        b"NORTHSTAR_NET_TCP_TX bytes=" + expected
        + b" segments=" + str(client_count).encode()
        + b" mss=64 acknowledged=all",
        "client segmented stream completion and cumulative ACK",
    )
    assert_contains(client_output, b"NORTHSTAR_NET_TCP_RX bytes=" + expected + b" checksum=valid sequence=contiguous", "client validated echo stream")
    assert_contains(client_output, b"NORTHSTAR_NET_TCP_SUCCESS bytes=" + expected + b" close=fin_ack_fin_ack", "Northstar client FIN close")
    assert_contains(server_output, b"NORTHSTAR_NET_TCP_SERVER_ACCEPT peer=" + client_ip.encode(), "Northstar TCP server accepted peer")
    assert_contains(server_output, b"NORTHSTAR_NET_TCP_SERVER_CONNECTED state=established checksum=valid", "Northstar TCP server handshake")
    assert_contains(server_output, b"NORTHSTAR_NET_TCP_SERVER_RX bytes=" + expected + b" checksum=valid sequence=contiguous", "Northstar server validated contiguous payload")
    assert_contains(
        server_output,
        b"NORTHSTAR_NET_TCP_SERVER_TX bytes=" + expected
        + b" segments=" + str(server_count).encode()
        + b" mss=64 acknowledged=all",
        "server segmented echo completion and cumulative ACK",
    )
    assert_contains(server_output, b"NORTHSTAR_NET_TCP_SERVER_SUCCESS bytes=" + expected + b" close=fin_ack_fin_ack", "Northstar TCP server FIN close")
    assert_contains(server_output, b"TCP server completed requested peers and closed", "OS_ROOT shell server completion")

    client_limit = advertised_window or 64
    client_segments = audit_data_stream(
        relay, client_side, port, payload, client_limit, as_client=True,
        require_every_boundary_ack=(
            hold_acks_until_data_segments is None
            and not fast_retransmit_data and not recovery_offsets
        ),
    )
    server_segments = audit_data_stream(
        relay, server_side, port, payload, 64, as_client=False,
        require_every_boundary_ack=(
            hold_acks_until_data_segments is None
            and not fast_retransmit_data and not recovery_offsets
        ),
    )
    if assert_actual_zero_window:
        assert_real_zero_window_ack(relay, client_side, port, len(payload))
        assert_real_zero_window_ack(relay, server_side, port, len(payload))
    assert_fin_sequence_and_ack(relay, client_side, port, len(payload), as_client=True)
    assert_fin_sequence_and_ack(relay, server_side, port, len(payload), as_client=False)
    if hold_acks_until_data_segments is not None:
        assert_ack_release_after_full_flight(
            relay, port, client_side, hold_acks_until_data_segments,
        )
    if partial_ack:
        assert_partial_ack_progress(
            relay, client_side, port, len(payload), as_client=True,
        )
    if sequence_wrap:
        assert_sequence_wrap(relay, client_side, port, len(payload), as_client=True)
        assert_sequence_wrap(relay, server_side, port, len(payload), as_client=False)
    if advertised_window is not None:
        with relay.lock:
            syn_acks = [event for event in relay.tcp_events
                        if event["source_side"] == server_side
                        and event["source_port"] == port
                        and event["flags"] & 0x12 == 0x12]
        if not syn_acks or any(event["window"] != advertised_window for event in syn_acks):
            raise RuntimeError("peer did not advertise the configured bounded receive window")
        if max(client_segments) != advertised_window:
            raise RuntimeError("sender did not segment to the advertised peer window")
    if persist_sender is not None and persist_open_threshold != 1:
        assert_zero_window_persist(
            relay,
            persist_sending_side,
            1 - persist_sending_side,
            port,
            client_output if persist_sender == "client" else server_output,
        )
        print(
            f"PASS: {persist_sender} TCP sender backed off zero-window probes, "
            "reopened the window and completed the exact stream"
        )
    elif persist_sender == "server":
        assert_first_server_probe_ack_not_sampled(relay, port, server_output)

    if corrupt_syn:
        assert_contains(server_output, b"NORTHSTAR_NET_TCP_SERVER_DROP reason=checksum", "server rejected a corrupt SYN checksum")
    if second_syn:
        assert_contains(server_output, b"NORTHSTAR_NET_TCP_SERVER_REJECT reason=backlog_full", "server reset a second connection while its one-slot backlog was full")
    if drop_syns or drop_synacks or corrupt_syn:
        if relay.dropped_syns != drop_syns:
            raise RuntimeError(f"relay dropped {relay.dropped_syns} client SYNs; expected {drop_syns}")
        if relay.dropped_synacks != drop_synacks:
            raise RuntimeError(f"relay dropped {relay.dropped_synacks} SYN-ACKs; expected {drop_synacks}")
        if drop_synacks:
            server_retry_intervals = [
                int(value) for value in re.findall(
                    rb"NORTHSTAR_NET_TCP_SERVER_RETRANSMIT slot=\d+ retry=\d+ flags=18 interval_ticks=(\d+)",
                    server_output,
                )
            ]
            duplicate_replies = server_output.count(
                b"NORTHSTAR_NET_TCP_SERVER_DUPLICATE_SYN retransmit=syn_ack"
            )
            expected_server_intervals = [300 * (2 ** retry) for retry in range(drop_synacks)]
            if server_retry_intervals != expected_server_intervals:
                raise RuntimeError(
                    f"server SYN-ACK timer intervals were {server_retry_intervals}, "
                    f"expected exponential prefix {expected_server_intervals}"
                )
            if duplicate_replies != 0:
                raise RuntimeError(
                    f"server produced {len(server_retry_intervals)} timer and "
                    f"{duplicate_replies} duplicate-SYN responses while the test "
                    "isolated server SYN-ACK timeout recovery"
                )
        expected_timeouts = drop_syns + int(corrupt_syn)
        expected_rto = {1: 600, 2: 1_200}.get(expected_timeouts)
        if expected_rto is not None:
            retry_intervals = [
                int(value) for value in re.findall(
                    rb"NORTHSTAR_NET_TCP_RETRANSMIT retry=\d+ flags=2 interval_ticks=(\d+)",
                    client_output,
                )
            ]
            expected_intervals = [300 * (2 ** retry) for retry in range(expected_timeouts)]
            if retry_intervals != expected_intervals:
                raise RuntimeError(
                    f"client SYN retransmission intervals were {retry_intervals}, "
                    f"expected {expected_intervals} for {expected_timeouts} dropped/corrupt SYNs"
                )
            reset_rtos = [
                int(value) for value in re.findall(
                    rb"NORTHSTAR_NET_TCP_RTO_RESET reason=syn_timeout ticks=(\d+)",
                    client_output,
                )
            ]
            if reset_rtos != [expected_rto]:
                raise RuntimeError(
                    f"client SYN timeout reset RTOs were {reset_rtos}, expected [{expected_rto}]"
                )
    if duplicate_syn:
        duplicate_replies = server_output.count(
            b"NORTHSTAR_NET_TCP_SERVER_DUPLICATE_SYN retransmit=syn_ack"
        )
        if duplicate_replies != 1:
            raise RuntimeError(
                f"server emitted {duplicate_replies} duplicate-SYN replies; expected exactly one"
            )
    if drop_data:
        if relay.dropped_data != 1:
            raise RuntimeError(f"relay dropped {relay.dropped_data} data segments; expected exactly one")
        assert_contains(client_output, b"NORTHSTAR_NET_TCP_RETRANSMIT retry=1 flags=16", "client recovered a lost data segment")
        if b"NORTHSTAR_NET_TCP_SERVER_SLOT_END" in server_output:
            raise RuntimeError("server expired its accepted connection before the client retry")
        print("PASS: server retained the accepted connection through the client's data retry")
    if fast_retransmit_data:
        if relay.dropped_data != 1:
            raise RuntimeError(
                f"fast-retransmit relay dropped {relay.dropped_data} segments; expected exactly one"
            )
        rto_fallback = False
        if drop_side == client_side:
            assert_contains(
                client_output, b"NORTHSTAR_NET_TCP_FAST_RETRANSMIT segment=oldest_unacknowledged",
                "client performed bounded duplicate-ACK fast retransmit",
            )
            if client_output.count(b"NORTHSTAR_NET_TCP_FAST_RETRANSMIT") != 1:
                raise RuntimeError("client fast-retransmitted more than once for one ACK edge")
            data_rto_lines = [
                line for line in client_output.splitlines()
                if b"NORTHSTAR_NET_TCP_RETRANSMIT retry=" in line
                and b"flags=16" in line
            ]
            if data_rto_lines:
                raise RuntimeError(
                    f"client used an RTO retry for the missing data segment: {data_rto_lines!r}"
                )
            assert_fast_retransmit(
                relay, drop_side, port, payload, drop_data_offset,
                as_client=True,
            )
        else:
            data_rto_lines = [
                line for line in server_output.splitlines()
                if b"NORTHSTAR_NET_TCP_SERVER_RETRANSMIT slot=" in line
                and b"flags=16" in line
            ]
            fast_marker = (
                b"NORTHSTAR_NET_TCP_SERVER_FAST_RETRANSMIT "
                b"slot=0 segment=oldest_unacknowledged"
            )
            if fast_marker not in server_output:
                try:
                    assert_fast_retransmit(
                        relay, drop_side, port, payload, drop_data_offset,
                        as_client=False, allow_rto_fallback=bool(data_rto_lines),
                    )
                except RuntimeError as diagnostic:
                    raise RuntimeError(
                        "server did not log fast retransmit; strict relay audit: "
                        f"{diagnostic}"
                    ) from diagnostic
                raise RuntimeError("server completed the relay audit without logging fast retransmit")
            assert_contains(
                server_output,
                fast_marker,
                "server performed bounded duplicate-ACK fast retransmit",
            )
            if server_output.count(b"NORTHSTAR_NET_TCP_SERVER_FAST_RETRANSMIT") != 1:
                raise RuntimeError("server fast-retransmitted more than once for one ACK edge")
            if len(data_rto_lines) > 1:
                raise RuntimeError(
                    f"server performed more than one data RTO fallback after fast recovery: "
                    f"{data_rto_lines!r}"
                )
            if data_rto_lines:
                if b"retry=1" not in data_rto_lines[0]:
                    raise RuntimeError(
                        f"server RTO fallback did not begin at retry=1: {data_rto_lines!r}"
                    )
                server_lines = server_output.splitlines()
                fast_marker_index = next(
                    index for index, line in enumerate(server_lines)
                    if b"NORTHSTAR_NET_TCP_SERVER_FAST_RETRANSMIT" in line
                )
                rto_marker_index = server_lines.index(data_rto_lines[0])
                if rto_marker_index <= fast_marker_index:
                    raise RuntimeError(
                        "server RTO fallback was logged before its fast retransmit"
                    )
                rto_fallback = True
            assert_fast_retransmit(
                relay, drop_side, port, payload, drop_data_offset,
                as_client=False, allow_rto_fallback=rto_fallback,
            )
        print(
            f"PASS: {('client' if drop_side == client_side else 'server')} retransmitted only "
            f"the missing interior segment at offset {drop_data_offset} after duplicate ACKs"
            + ("; one subsequent retry=1 RTO fallback was bounded" if rto_fallback
               else "; no data RTO fallback occurred")
        )
    if recovery_offsets:
        if relay.dropped_data_offsets != list(recovery_offsets):
            raise RuntimeError(
                f"relay dropped offsets {relay.dropped_data_offsets}; expected {list(recovery_offsets)}"
            )
        if drop_side == client_side:
            sender_output = client_output
            fast_marker = b"NORTHSTAR_NET_TCP_FAST_RETRANSMIT segment=oldest_unacknowledged"
            partial_marker = b"NORTHSTAR_NET_TCP_FAST_RECOVERY partial_ack=1 segment=oldest_unacknowledged"
            rto_lines = [line for line in sender_output.splitlines()
                         if b"NORTHSTAR_NET_TCP_RETRANSMIT retry=" in line
                         and b"flags=16" in line]
        else:
            sender_output = server_output
            fast_marker = (
                b"NORTHSTAR_NET_TCP_SERVER_FAST_RETRANSMIT "
                b"slot=0 segment=oldest_unacknowledged"
            )
            partial_marker = (
                b"NORTHSTAR_NET_TCP_SERVER_FAST_RECOVERY slot=0 partial_ack=1 "
                b"segment=oldest_unacknowledged"
            )
            rto_lines = [line for line in sender_output.splitlines()
                         if b"NORTHSTAR_NET_TCP_SERVER_RETRANSMIT slot=" in line
                         and b"flags=16" in line]
        assert_contains(sender_output, fast_marker, "sender entered bounded fast recovery")
        if sender_output.count(fast_marker) != 1:
            raise RuntimeError("one multi-loss flight entered fast recovery more than once")
        assert_contains(sender_output, partial_marker, "sender retransmitted after a partial ACK")
        if sender_output.count(partial_marker) != len(recovery_offsets) - 1:
            raise RuntimeError(
                "partial-ACK recovery did not retransmit each newly exposed hole exactly once"
            )
        if rto_lines:
            raise RuntimeError(f"multi-loss flight used a data RTO fallback: {rto_lines!r}")
        assert_partial_ack_recovery(
            relay, drop_side, port, payload, recovery_offsets,
            as_client=drop_side == client_side,
        )
        print(
            f"PASS: {('client' if drop_side == client_side else 'server')} recovered "
            f"separated holes {recovery_offsets} with partial ACKs, retransmitted only "
            "the missing sequences, and completed without data RTO fallback"
        )
    if drop_final_ack and relay.dropped_final_acks < 1:
        raise RuntimeError(
            f"relay dropped {relay.dropped_final_acks} final ACKs; expected at least one"
        )
    if drop_final_ack:
        assert_contains(
            server_output, b"NORTHSTAR_NET_TCP_SERVER_RX bytes=512",
            "server accepted stream data while recovering the lost final handshake ACK",
        )
        print("PASS: server accepted the first payload after the final handshake ACK was lost")
    if drop_window_reopen or drop_client_fin_window_reopen:
        if relay.dropped_window_reopens != 1:
            raise RuntimeError(
                f"relay dropped {relay.dropped_window_reopens} reopened-window ACKs; expected one"
            )
        with relay.lock:
            events = list(relay.tcp_events)
        fin_sender_side = client_side if drop_client_fin_window_reopen else server_side
        fin_sender_output = client_output if drop_client_fin_window_reopen else server_output
        fin_sender_data = [
            event for event in events
            if event["source_side"] == fin_sender_side
            and (event["destination_port"] == port if fin_sender_side == client_side
                 else event["source_port"] == port)
            and event["forwarded"]
            and not event["injected"]
            and event["payload"]
        ]
        if not fin_sender_data:
            raise RuntimeError("relay did not observe the FIN sender's data before probing")
        final_data = fin_sender_data[-1]
        expected_probe_sequence = (
            final_data["sequence"] + len(final_data["payload"]) - 1
        ) & 0xFFFFFFFF
        probes = [
            event for event in events
            if event["source_side"] == fin_sender_side
            and event["source_port"] == final_data["source_port"]
            and event["destination_port"] == final_data["destination_port"]
            and event["flags"] == 0x10
            and event["sequence"] == expected_probe_sequence
            and event["payload"] == final_data["payload"][-1:]
            and event["forwarded"]
        ]
        if len(probes) != 1:
            raise RuntimeError(
                f"relay observed {len(probes)} {('client' if fin_sender_side == client_side else 'server')} "
                "duplicate-last-byte FIN probes; expected one"
            )
        fin_probe_lines = [
            line for line in fin_sender_output.splitlines()
            if (b"NORTHSTAR_NET_TCP_FIN_PERSIST_PROBE side=client" in line
                if fin_sender_side == client_side
                else b"NORTHSTAR_NET_TCP_SERVER_FIN_PERSIST_PROBE" in line)
        ]
        # Both endpoints have a clean handshake RTT sample before FIN persist;
        # the estimator therefore uses the 100-tick minimum, not the 300-tick
        # unsampled initial RTO.
        expected_fin_probe_interval = 100
        if (len(fin_probe_lines) != 1
                or f"interval_ticks={expected_fin_probe_interval}".encode()
                not in fin_probe_lines[0]):
            raise RuntimeError(
                f"FIN persist probe did not use its exact initial RTO of "
                f"{expected_fin_probe_interval} ticks: {fin_probe_lines!r}"
            )
        print(
            f"PASS: lost window-reopen ACK recovered through one "
            f"{('client' if fin_sender_side == client_side else 'server')} FIN persist probe"
        )
    if duplicate_data:
        if relay.duplicated_data != 1:
            raise RuntimeError(f"relay duplicated {relay.duplicated_data} data segments; expected one")
        assert_contains(server_output, b"NORTHSTAR_NET_TCP_SERVER_DROP reason=duplicate_data", "server rejected duplicate data")
    if out_of_order_side is not None:
        if relay.injected_out_of_order != 1:
            raise RuntimeError(f"relay injected {relay.injected_out_of_order} out-of-order segments; expected one")
        if relay.out_of_order_acknowledged != 1:
            raise RuntimeError("receiver did not ACK the original sequence after injected out-of-order data")
        assert_out_of_order_ack_progress(relay, out_of_order_side, port)
        receiver_output = server_output if out_of_order_side == client_side else client_output
        assert_contains(
            receiver_output, b"NORTHSTAR_NET_TCP_REASSEMBLY action=buffered",
            "receiver buffered out-of-order data",
        )
        assert_contains(
            receiver_output, b"NORTHSTAR_NET_TCP_REASSEMBLY action=overlap duplicate=",
            "receiver retained first-arrival bytes across a filling overlap",
        )

    print(
        f"PASS: Northstar {client_ip} <-> {server_ip} exchanged {len(payload)} bytes; "
        f"client segments={client_segments}, server segments={server_segments}, "
        f"cumulative ACKs and FIN close verified"
    )
    if (drop_data or fast_retransmit_data or recovery_offsets or duplicate_data
            or out_of_order_side is not None or advertised_window is not None):
        print(
            f"PASS: transparent L2 relay fault injection loss={relay.dropped_data}, "
            f"duplicate={relay.duplicated_data}, out_of_order={relay.injected_out_of_order}, "
            f"advertised_window={advertised_window}, drop_offset={drop_data_offset}, "
            f"drop_offsets={recovery_offsets}"
        )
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
        # Guest .1 is the client; this 512-byte exchange also injects a corrupt
        # SYN checksum, a busy second connection, one data loss, a duplicate,
        # client-to-listener out-of-order data, and a small advertised window.
        cursors[0], cursors[1] = run_exchange(
            nodes[0], nodes[1], cursors[0], cursors[1],
            "192.0.2.2", "192.0.2.1", 8080, stream_payload(),
            relay, corrupt_syn=True, second_syn=True,
            drop_data=True, duplicate_data=True, out_of_order_data=True,
            advertised_window=32,
        )
        # Lose the midpoint client data segment but allow every later segment
        # through; the receiver's repeated cumulative ACK must recover it.
        cursors[0], cursors[1] = run_exchange(
            nodes[0], nodes[1], cursors[0], cursors[1],
            "192.0.2.2", "192.0.2.1", 8086, stream_payload(), relay,
            drop_data_direction="client_to_server", drop_data_offset=256,
            fast_retransmit_data=True,
        )
        # Repeat in the echo direction to exercise the listener's send path
        # and the client's duplicate-ACK recovery path independently.
        cursors[0], cursors[1] = run_exchange(
            nodes[0], nodes[1], cursors[0], cursors[1],
            "192.0.2.2", "192.0.2.1", 8087, stream_payload(), relay,
            drop_data_direction="server_to_client", drop_data_offset=256,
            fast_retransmit_data=True,
        )
        # Drop two separated segments in each sender direction. The first
        # fast retransmit must expose the second hole through a partial ACK.
        cursors[0], cursors[1] = run_exchange(
            nodes[0], nodes[1], cursors[0], cursors[1],
            "192.0.2.2", "192.0.2.1", 8088, stream_payload(), relay,
            drop_data_direction="client_to_server",
            fast_recovery_offsets=(128, 320),
        )
        cursors[0], cursors[1] = run_exchange(
            nodes[0], nodes[1], cursors[0], cursors[1],
            "192.0.2.2", "192.0.2.1", 8089, stream_payload(), relay,
            drop_data_direction="server_to_client",
            fast_recovery_offsets=(128, 320),
        )
        # Reverse roles and inject server-to-client out-of-order echo data, so
        # both the listener and the client receive path are exercised in QEMU.
        cursors[1], cursors[0] = run_exchange(
            nodes[1], nodes[0], cursors[1], cursors[0],
            "192.0.2.1", "192.0.2.2", 8081, stream_payload(),
            relay, drop_final_ack=True, drop_window_reopen=True,
            out_of_order_echo_data=True,
        )
        # Lose the server's ACK that reopens its full receive window after
        # client data is acknowledged; the client must probe before sending FIN.
        cursors[0], cursors[1] = run_exchange(
            nodes[0], nodes[1], cursors[0], cursors[1],
            "192.0.2.2", "192.0.2.1", 8100, stream_payload(), relay,
            drop_client_fin_window_reopen=True,
        )
        # Keep SYN-ACK loss tests on the relay's server-side path. Its RTO
        # retransmission must back off exactly even if it recovers before the
        # client's independent timer expires.
        cursors[0], cursors[1] = run_exchange(
            nodes[0], nodes[1], cursors[0], cursors[1],
            "192.0.2.2", "192.0.2.1", 8096, "rto", relay,
            drop_synacks=1, isolate_server_synack_rto=True,
        )
        # Two lost SYN-ACKs must exercise the server's 300/600-tick backoff.
        cursors[0], cursors[1] = run_exchange(
            nodes[0], nodes[1], cursors[0], cursors[1],
            "192.0.2.2", "192.0.2.1", 8095, "rto", relay,
            drop_synacks=2, isolate_server_synack_rto=True,
        )
        cursors[0], cursors[1] = run_exchange(
            nodes[0], nodes[1], cursors[0], cursors[1],
            "192.0.2.2", "192.0.2.1", 8097, "rto", relay,
            duplicate_syn=True,
        )
        # Drop two client SYNs to make the client itself time out twice; verify
        # exact 300/600-tick retries and the resulting 1200-tick post-timeout RTO.
        cursors[0], cursors[1] = run_exchange(
            nodes[0], nodes[1], cursors[0], cursors[1],
            "192.0.2.2", "192.0.2.1", 8098, "rto", relay,
            drop_syns=2,
        )

        # Withhold ACK progress in both directions until all eight 64-byte
        # segments are visible, inject a partial ACK, and force both wire
        # sequence spaces through 0xffffffff during the 512-byte exchange.
        cursors[0], cursors[1] = run_exchange(
            nodes[0], nodes[1], cursors[0], cursors[1],
            "192.0.2.2", "192.0.2.1", 8084, stream_payload(), relay,
            hold_acks_until_data_segments=8, partial_ack=True, sequence_wrap=True,
        )

        # Fill each guest's real 512-byte shell receive buffer without any
        # relay window rewrite; verify the actual zero-window ACK in both ways.
        cursors[0], cursors[1] = run_exchange(
            nodes[0], nodes[1], cursors[0], cursors[1],
            "192.0.2.2", "192.0.2.1", 8092, stream_payload(), relay,
            assert_actual_zero_window=True,
        )
        print("PASS: both QEMU guests advertised actual zero receive windows at the full 512-byte buffer edge")

        # Hold both advertised windows at zero, lose two probe ACKs, then
        # reopen before the third same-sequence probe is acknowledged.
        # Run both the shell client's transmit path and the listener echo path.
        cursors[0], cursors[1] = run_exchange(
            nodes[0], nodes[1], cursors[0], cursors[1],
            "192.0.2.2", "192.0.2.1", 8090, stream_payload(), relay,
            persist_sender="client",
        )
        cursors[0], cursors[1] = run_exchange(
            nodes[0], nodes[1], cursors[0], cursors[1],
            "192.0.2.2", "192.0.2.1", 8091, stream_payload(), relay,
            persist_sender="server",
        )
        cursors[0], cursors[1] = run_exchange(
            nodes[0], nodes[1], cursors[0], cursors[1],
            "192.0.2.2", "192.0.2.1", 8094, stream_payload(), relay,
            persist_sender="server", persist_open_after_probes=1,
            persist_drop_acks_before_open=False,
        )

        # Keep both advertised windows closed and drop every server ACK to the
        # client's one-byte probes. Both endpoints must remain bounded by their
        # own timeout limits; isolate each RST while verifying the server reset.
        relay.set_faults(
            window_clamp_side=0, window_clamp=0, server_port=8083,
            drop_ack_source_side=0, drop_ack_port=8083,
            drop_rst_source_side=(0, 1), drop_rst_port=8083,
            window_clamp_both=True,
        )
        shell.type_text(nodes[0][1], "tcp-serve 8083\n")
        cursors[0], zero_listen_output = shell.wait_for(
            nodes[0][0], nodes[0][2], b"NORTHSTAR_NET_TCP_LISTEN", cursors[0], 15,
        )
        zero_client_start = cursors[1]
        shell.type_text(nodes[1][1], "tcp-echo 192.0.2.2 8083 x\n")
        cursors[1], zero_client_output = shell.wait_for(
            nodes[1][0], nodes[1][2],
            b"error: TCP peer timed out or did not complete the bounded exchange",
            cursors[1], 600,
        )
        cursors[1], zero_client_output = shell.wait_for(
            nodes[1][0], nodes[1][2], b"northstar# ", cursors[1], 15,
        )
        zero_client_output = zero_client_output[zero_client_start:]
        # Peer probes must not reset the independent elapsed-time persist deadline.
        cursors[0], zero_server_output = shell.wait_for(
            nodes[0][0], nodes[0][2], b"error: TCP listener or peer timed out",
            cursors[0], 600,
        )
        cursors[0], zero_server_output = shell.wait_for(
            nodes[0][0], nodes[0][2], b"northstar# ", cursors[0], 15,
        )
        assert_contains(zero_client_output, b"NORTHSTAR_NET_TCP_FAILURE phase=stream_send reason=timeout", "client timeout at zero peer window")
        assert_contains(zero_server_output, b"NORTHSTAR_NET_TCP_FAILURE phase=server_receive reason=timeout", "server receive timeout after backpressure")
        assert_contains(zero_listen_output, b"max_stream=512 mss=64", "bounded listener configuration")
        assert_contains(zero_listen_output, b"persist_timeout_ticks=24000", "elapsed-time persist timeout configuration")
        with relay.lock:
            zero_window_synacks = [event for event in relay.tcp_events
                                   if event["source_side"] == 0
                                   and event["source_port"] == 8083
                                   and event["flags"] & 0x12 == 0x12]
            zero_window_data = [event for event in relay.tcp_events
                                if event["source_side"] == 1
                                and event["destination_port"] == 8083
                                and event["payload"]]
            zero_window_ack_drops = relay.dropped_acks
            zero_window_server_rst_drops = relay.dropped_rsts_by_side[0]
            zero_window_client_rst_drops = relay.dropped_rsts_by_side[1]
        if not zero_window_synacks or any(event["window"] != 0 for event in zero_window_synacks):
            raise RuntimeError("server failed to advertise the zero receive window")
        if len(zero_window_data) < 3:
            raise RuntimeError(
                f"client sent only {len(zero_window_data)} persist probes before timeout"
            )
        probe_sequence = zero_window_data[0]["sequence"]
        if (any(len(event["payload"]) != 1 or event["payload"] != b"x"
                or event["sequence"] != probe_sequence for event in zero_window_data)
                or zero_window_ack_drops < len(zero_window_data)
                or zero_window_server_rst_drops < 1):
            raise RuntimeError(
                "zero-window sender advanced beyond one-byte probes, an ACK was not dropped, "
                "or the server timeout RST was not isolated: "
                f"data={[(len(event['payload']), event['payload'], event['sequence']) for event in zero_window_data]!r} "
                f"ack_drops={zero_window_ack_drops} "
                f"server_rst_drops={zero_window_server_rst_drops} "
                f"client_rst_drops={zero_window_client_rst_drops}"
            )
        probe_intervals = [
            int(interval) for _, interval in re.findall(
                rb"NORTHSTAR_NET_TCP_PERSIST_PROBE side=client seq=(\d+) interval_ticks=(\d+)",
                zero_client_output,
            )
        ]
        if probe_intervals != [300, 600, 1_200, 2_400, 4_800]:
            raise RuntimeError(
                f"zero-window probe intervals did not back off exponentially: {probe_intervals}"
            )
        print("PASS: zero-window sender retransmitted one byte with exponential backoff; bounded client/server timeouts cleaned up the connection")

        relay.set_faults(server_port=8085, drop_ack_source_side=0, drop_ack_port=8085)
        shell.type_text(nodes[0][1], "tcp-serve 8085\n")
        cursors[0], _ = shell.wait_for(
            nodes[0][0], nodes[0][2], b"NORTHSTAR_NET_TCP_LISTEN", cursors[0], 15,
        )
        client_command_cursor = cursors[1]
        cursors[1], loss_client_output = shell.send_command(
            nodes[1][1], nodes[1][0], nodes[1][2], cursors[1],
            f"tcp-echo 192.0.2.2 8085 {stream_payload()}",
            b"error: TCP peer timed out or did not complete the bounded exchange",
        )
        loss_client_output = loss_client_output[client_command_cursor:]
        cursors[0], loss_server_output = shell.wait_for(
            nodes[0][0], nodes[0][2], b"error: TCP listener or peer timed out",
            cursors[0], 240,
        )
        cursors[0], loss_server_output = shell.wait_for(
            nodes[0][0], nodes[0][2], b"northstar# ", cursors[0], 15,
        )
        assert_contains(
            loss_client_output,
            b"NORTHSTAR_NET_TCP_FAILURE phase=stream_send reason=timeout",
            "client terminated the unacknowledged flight after bounded retries",
        )
        if loss_client_output.count(b"NORTHSTAR_NET_TCP_RETRANSMIT retry=") != 3:
            retry_lines = [line for line in loss_client_output.splitlines()
                           if b"NORTHSTAR_NET_TCP_RETRANSMIT" in line]
            raise RuntimeError(
                "client did not stop after exactly three bounded data retransmissions: "
                f"retry_lines={retry_lines!r}, client_tail={loss_client_output[-1600:]!r}, "
                f"dropped_acks={relay.dropped_acks}"
            )
        for retry in (1, 2, 3):
            assert_contains(
                loss_client_output,
                f"NORTHSTAR_NET_TCP_RETRANSMIT retry={retry} flags=16".encode(),
                f"client performed bounded retransmission {retry}",
            )
        if b"NORTHSTAR_NET_TCP_RETRANSMIT retry=4" in loss_client_output:
            raise RuntimeError("client exceeded the three-retransmission limit")
        with relay.lock:
            retry_frames = [event for event in relay.tcp_events
                            if event["source_side"] == 1
                            and event["destination_port"] == 8085
                            and event["forwarded"] and event["payload"]]
            if not retry_frames:
                raise RuntimeError("ACK-loss regression observed no client TCP data frames")
            retry_counts = {}
            for event in retry_frames:
                retry_counts[event["sequence"]] = retry_counts.get(event["sequence"], 0) + 1
            first_data_timestamp = min(
                (event["timestamp"] for event in retry_frames), default=float("inf"),
            )
            advanced_server_acks = [event for event in relay.tcp_events
                                    if event["source_side"] == 0
                                    and event["source_port"] == 8085
                                    and event["forwarded"] and event["flags"] & 0x10
                                    and not event["flags"] & 0x06
                                    and event["timestamp"] > first_data_timestamp
                                    and event["acknowledgement"] != retry_frames[0]["sequence"]]
            suppressed_ack_count = relay.dropped_acks
        # RFC 6298 §5.4 requires RTO to retransmit only the earliest
        # unacknowledged segment, not the entire outstanding flight.
        expected_retry_counts = {
            sequence: 4 if sequence == retry_frames[0]["sequence"] else 1
            for sequence in retry_counts
        }
        if len(retry_counts) != 8 or retry_counts != expected_retry_counts:
            raise RuntimeError(
                "bounded RTO did not retransmit only the earliest unacknowledged segment "
                f"exactly three times: {retry_counts}"
            )
        forwarded_ack_summary = [
            (event["source_port"], event["destination_port"], event["flags"],
             event["acknowledgement"], event["payload"][:8])
            for event in advanced_server_acks
        ]
        if suppressed_ack_count == 0 or advanced_server_acks:
            raise RuntimeError(
                "ACK-loss injection allowed cumulative progress to reach the client: "
                f"dropped_acks={suppressed_ack_count}, first_sequence={retry_frames[0]['sequence']}, "
                f"forwarded_server_acks={forwarded_ack_summary!r}"
            )
        print("PASS: full eight-segment flight was retransmitted exactly three times, then timed out without ACK progress")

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
        print("NORTHSTAR_TCP_TWO_GUEST_QEMU_OK northstar_client=1 northstar_server=1 bidirectional_512=1 final_ack_with_data=1 mss_boundaries=1 cumulative_ack=1 full_flight_8=1 partial_ack=1 partial_ack_multi_loss=2 sequence_wrap=1 fin_after_ack=1 data_retransmit=1 bounded_retries=3 duplicate_data=1 out_of_order=1 small_window=32 zero_window=1 fin_close=1 duplicate_syn=1 lost_synack=2 bad_checksum=1 second_connection_reset=1 unsupported_flags=1 invalid_port=1 server_timeout=1 python_tcp_endpoint=0")
    finally:
        shell.stop(nodes)
        if relay is not None:
            relay.close()


if __name__ == "__main__":
    main()
