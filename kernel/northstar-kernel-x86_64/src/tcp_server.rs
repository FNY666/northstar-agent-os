//! One bounded, synchronous TCP/IPv4 echo listener for the OS_ROOT shell.
//!
//! The parent module owns the sole control block and packet buffers. This module
//! only accepts one connection, buffers at most MAX_STREAM_BYTES, and never keeps
//! a user pointer or exposes a network buffer to a task.

use core::ptr::{addr_of, addr_of_mut};

use crate::e1000;
use crate::network::{self, MAX_ETHERNET_FRAME_BYTES};
use crate::tcp;

use super::{TcpControlBlock, TcpFailure, TcpState, TcpWaitCondition};

const MAX_PORT_TEXT_BYTES: usize = 5;
const TCP_SERVER_POLL_LIMIT: u32 = 40_000_000;

/// Listen for and echo one bounded application message on the given local port.
pub(super) fn serve(index: usize, address: u64) -> i64 {
    let mut port_text = [0u8; MAX_PORT_TEXT_BYTES];
    let length = match super::read_user_text(index, address, &mut port_text) {
        Ok(length) => length,
        Err(error) => return error,
    };
    let Some(port) = super::parse_udp_port(&port_text[..length]) else {
        return super::ERROR_INVALID_ARGUMENT;
    };
    if !unsafe { addr_of!(super::NETWORK_READY).read() } {
        crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_NO_DEVICE\r\n");
        return super::ERROR_NO_DEVICE;
    }

    let local_ip = unsafe { super::network_stack_mut() }.local_ip();
    unsafe {
        let connection = &mut *addr_of_mut!(super::TCP_CONNECTION);
        *connection = TcpControlBlock::new();
        connection.state = TcpState::Listen;
        connection.server_side = true;
        connection.local_ip = local_ip;
        connection.local_port = port;
    }

    crate::serial_write(b"NORTHSTAR_NET_TCP_LISTEN local=");
    super::write_ipv4(local_ip);
    crate::serial_write(b" port=");
    crate::serial_write_u32(port as u32);
    crate::serial_write(b" one_connection=1 max_stream=");
    crate::serial_write_u32(tcp::MAX_STREAM_BYTES as u32);
    crate::serial_write(b" mss=");
    crate::serial_write_u32(tcp::MSS_BYTES as u32);
    crate::serial_write(b" poll_limit=");
    crate::serial_write_u32(TCP_SERVER_POLL_LIMIT);
    crate::serial_write(b"\r\n");

    if let Err(failure) = super::tcp_wait_for(TcpWaitCondition::State(TcpState::Established)) {
        return super::tcp_fail(failure, b"server_accept");
    }
    crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_CONNECTED state=established checksum=valid\r\n");

    if let Err(failure) = super::tcp_wait_for(TcpWaitCondition::MessageReady) {
        return super::tcp_fail(failure, b"server_receive");
    }
    let (payload, length) = unsafe {
        let connection = &*addr_of!(super::TCP_CONNECTION);
        let mut payload = [0u8; tcp::MAX_STREAM_BYTES];
        let length = connection.received_length;
        payload[..length].copy_from_slice(&connection.received_payload[..length]);
        (payload, length)
    };
    if length == 0 {
        return super::tcp_fail(TcpFailure::Protocol, b"server_empty_message");
    }
    crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_RX bytes=");
    crate::serial_write_u32(length as u32);
    crate::serial_write(b" checksum=valid sequence=contiguous\r\n");

    let sent_segments = match super::tcp_send_stream(&payload[..length]) {
        Ok(segments) => segments,
        Err(failure) => return super::tcp_fail(failure, b"server_echo_stream"),
    };
    crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_TX bytes=");
    crate::serial_write_u32(length as u32);
    crate::serial_write(b" segments=");
    crate::serial_write_u32(sent_segments as u32);
    crate::serial_write(b" mss=");
    crate::serial_write_u32(tcp::MSS_BYTES as u32);
    crate::serial_write(b" acknowledged=all\r\n");

    if let Err(failure) = super::tcp_wait_for_peer_fin() {
        return super::tcp_fail(failure, b"server_peer_fin");
    }
    unsafe { (*addr_of_mut!(super::TCP_CONNECTION)).state = TcpState::LastAck };
    if let Err(failure) = super::tcp_queue_pending(tcp::FIN | tcp::ACK, &[]) {
        return super::tcp_fail(failure, b"server_fin_queue");
    }
    if let Err(failure) = super::tcp_send_pending() {
        return super::tcp_fail(failure, b"server_fin_send");
    }
    if let Err(failure) = super::tcp_wait_for_pending_clear() {
        return super::tcp_fail(failure, b"server_fin_ack");
    }

    crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_SUCCESS bytes=");
    crate::serial_write_u32(length as u32);
    crate::serial_write(b" close=fin_ack_fin_ack\r\n");
    crate::console_write(b"TCP server echoed: ");
    crate::console_write(&payload[..length]);
    crate::console_write(b"\r\n");
    unsafe { addr_of_mut!(super::TCP_CONNECTION).write(TcpControlBlock::new()) };
    0
}

/// Handle one IPv4/TCP frame while the OS_ROOT shell owns the listener syscall.
pub(super) fn service_frame(frame_length: usize) {
    let receive = unsafe { &*addr_of!(super::RECEIVE_BUFFER) };
    let Some(frame) = receive.get(..frame_length) else {
        return;
    };
    let Ok(ethernet) = network::parse_ethernet_header(frame) else {
        return;
    };
    if ethernet.ether_type != network::ETHERNET_TYPE_IPV4 {
        return;
    }
    let Ok(ipv4) = network::parse_ipv4_packet(&frame[network::ETHERNET_HEADER_BYTES..]) else {
        return;
    };
    if ipv4.protocol != 6 {
        return;
    }
    let local_ip = unsafe { super::network_stack_mut() }.local_ip();
    if ipv4.destination != local_ip {
        return;
    }
    let segment = match tcp::parse_segment(ipv4.source, ipv4.destination, ipv4.payload) {
        Ok(segment) => segment,
        Err(tcp::Error::InvalidChecksum) => {
            crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_DROP reason=checksum\r\n");
            return;
        }
        Err(_) => {
            crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_DROP reason=malformed_segment\r\n");
            return;
        }
    };
    let (state, local_port) = unsafe {
        let connection = &*addr_of!(super::TCP_CONNECTION);
        (connection.state, connection.local_port)
    };
    if segment.destination_port != local_port {
        return;
    }

    let next_hop = match unsafe { super::network_stack_mut().route_next_hop(ipv4.source) } {
        Ok(next_hop) => next_hop,
        Err(_) => {
            crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_DROP reason=no_route\r\n");
            return;
        }
    };
    if unsafe { super::network_stack_mut().arp_lookup(next_hop) } != Some(ethernet.source) {
        crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_DROP reason=neighbor_mac\r\n");
        return;
    }

    if state == TcpState::Listen {
        if segment.flags != tcp::SYN || !segment.payload.is_empty() {
            crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_REJECT reason=unsupported_syn\r\n");
            if segment.flags & tcp::RST == 0 {
                let _ = send_reset(
                    local_ip,
                    ipv4.source,
                    unsafe { super::network_stack_mut().local_mac() },
                    ethernet.source,
                    local_port,
                    segment.source_port,
                    segment,
                );
            }
            return;
        }
        accept_syn(ipv4.source, next_hop, segment);
        return;
    }

    let (remote_ip, remote_port, active_next_hop) = unsafe {
        let connection = &*addr_of!(super::TCP_CONNECTION);
        (
            connection.remote_ip,
            connection.remote_port,
            connection.next_hop,
        )
    };
    if ipv4.source != remote_ip || segment.source_port != remote_port {
        crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_REJECT reason=busy_one_connection\r\n");
        if segment.flags & tcp::RST == 0 {
            let _ = send_reset(
                local_ip,
                ipv4.source,
                unsafe { super::network_stack_mut().local_mac() },
                ethernet.source,
                local_port,
                segment.source_port,
                segment,
            );
        }
        return;
    }
    if unsafe { super::network_stack_mut().arp_lookup(active_next_hop) } != Some(ethernet.source) {
        crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_DROP reason=neighbor_mac\r\n");
        return;
    }
    if segment.flags & !0x1f != 0 {
        crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_REJECT reason=unsupported_flags\r\n");
        let _ = send_reset(
            local_ip,
            ipv4.source,
            unsafe { super::network_stack_mut().local_mac() },
            ethernet.source,
            local_port,
            segment.source_port,
            segment,
        );
        unsafe { (*addr_of_mut!(super::TCP_CONNECTION)).failure = Some(TcpFailure::Reset) };
        return;
    }
    handle_segment(segment);
}

fn accept_syn(remote_ip: [u8; 4], next_hop: [u8; 4], segment: tcp::Segment<'_>) {
    let local_ip = unsafe { super::network_stack_mut() }.local_ip();
    let local_port = unsafe { (*addr_of!(super::TCP_CONNECTION)).local_port };
    let sequence = unsafe {
        let value = addr_of!(super::TCP_SEQUENCE).read().wrapping_add(1);
        addr_of_mut!(super::TCP_SEQUENCE).write(value);
        value
    };
    let initial_sequence = 0x4e53_0000u32
        ^ u32::from_be_bytes(local_ip)
        ^ ((local_port as u32) << 8)
        ^ segment.source_port as u32
        ^ sequence as u32;
    unsafe {
        let connection = &mut *addr_of_mut!(super::TCP_CONNECTION);
        connection.state = TcpState::SynReceived;
        connection.server_side = true;
        connection.initial_sequence = initial_sequence;
        connection.remote_ip = remote_ip;
        connection.next_hop = next_hop;
        connection.remote_port = segment.source_port;
        connection.send_unacknowledged = initial_sequence;
        connection.send_next = initial_sequence;
        connection.receive_next = segment.sequence.wrapping_add(1);
        connection.peer_window = segment.window;
    }
    crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_ACCEPT peer=");
    super::write_ipv4(remote_ip);
    crate::serial_write(b" peer_port=");
    crate::serial_write_u32(segment.source_port as u32);
    crate::serial_write(b"\r\n");
    if let Err(failure) = super::tcp_queue_pending(tcp::SYN | tcp::ACK, &[]) {
        unsafe { (*addr_of_mut!(super::TCP_CONNECTION)).failure = Some(failure) };
        return;
    }
    if let Err(failure) = super::tcp_send_pending() {
        unsafe { (*addr_of_mut!(super::TCP_CONNECTION)).failure = Some(failure) };
    }
}

fn handle_segment(segment: tcp::Segment<'_>) {
    let mut send_ack = false;
    let mut retransmit_syn_ack = false;
    let mut drop_reason: Option<&'static [u8]> = None;
    unsafe {
        let connection = &mut *addr_of_mut!(super::TCP_CONNECTION);
        match connection.state {
            TcpState::SynReceived => {
                if segment.flags & tcp::RST != 0 {
                    if segment.sequence == connection.receive_next {
                        connection.failure = Some(TcpFailure::Reset);
                    } else {
                        drop_reason = Some(b"sequence");
                    }
                } else if segment.flags == tcp::SYN
                    && segment.sequence.wrapping_add(1) == connection.receive_next
                    && segment.payload.is_empty()
                {
                    retransmit_syn_ack = true;
                } else if segment.flags == tcp::ACK
                    && segment.payload.is_empty()
                    && segment.sequence == connection.receive_next
                    && segment.acknowledgement == connection.send_next
                {
                    connection.send_unacknowledged = segment.acknowledgement;
                    connection.pending = false;
                    connection.retries = 0;
                    connection.peer_window = segment.window;
                    connection.state = TcpState::Established;
                } else {
                    send_ack = true;
                    drop_reason = Some(b"handshake");
                }
            }
            TcpState::Established | TcpState::CloseWait | TcpState::LastAck => {
                if segment.flags & tcp::RST != 0 {
                    if segment.sequence == connection.receive_next {
                        connection.failure = Some(TcpFailure::Reset);
                    } else {
                        drop_reason = Some(b"sequence");
                    }
                } else if segment.flags == tcp::SYN
                    && segment.sequence.wrapping_add(1) == connection.receive_next
                    && segment.payload.is_empty()
                {
                    retransmit_syn_ack = true;
                } else if segment.flags & (tcp::URG | 0xc0) != 0 {
                    send_ack = true;
                    drop_reason = Some(b"unsupported_flags");
                } else if segment.flags & tcp::ACK == 0
                    || segment.sequence != connection.receive_next
                {
                    send_ack = true;
                    drop_reason = Some(if segment.flags & tcp::ACK == 0 {
                        &b"ack_flag"[..]
                    } else {
                        super::tcp_sequence_drop_reason(segment.sequence, connection.receive_next)
                    });
                } else if !super::tcp_ack_is_valid(connection, segment.acknowledgement) {
                    send_ack = true;
                    drop_reason = Some(b"acknowledgement");
                } else {
                    connection.peer_window = segment.window;
                    if segment.acknowledgement == connection.send_next && connection.pending {
                        let acknowledged_flags = connection.pending_flags;
                        connection.send_unacknowledged = segment.acknowledgement;
                        connection.pending = false;
                        connection.retries = 0;
                        if acknowledged_flags & tcp::FIN != 0
                            && connection.state == TcpState::LastAck
                        {
                            connection.state = TcpState::Closed;
                        }
                    }
                    if connection.peer_fin
                        && (!segment.payload.is_empty() || segment.flags & tcp::FIN != 0)
                    {
                        send_ack = true;
                        drop_reason = Some(b"after_fin");
                    } else {
                        let remaining = tcp::MAX_STREAM_BYTES
                            .saturating_sub(connection.received_length);
                        if segment.payload.len() > remaining {
                            send_ack = true;
                            drop_reason = Some(b"receive_window");
                        } else {
                            if !segment.payload.is_empty() {
                                let start = connection.received_length;
                                let end = start + segment.payload.len();
                                connection.received_payload[start..end]
                                    .copy_from_slice(segment.payload);
                                connection.received_length = end;
                                connection.receive_next = connection
                                    .receive_next
                                    .wrapping_add(segment.payload.len() as u32);
                                send_ack = true;
                                if segment.flags & tcp::PSH != 0 {
                                    connection.message_ready = true;
                                }
                            }
                            if segment.flags & tcp::FIN != 0 {
                                connection.receive_next = connection.receive_next.wrapping_add(1);
                                connection.peer_fin = true;
                                if connection.received_length != 0 {
                                    connection.message_ready = true;
                                }
                                if connection.state == TcpState::Established {
                                    connection.state = TcpState::CloseWait;
                                }
                                send_ack = true;
                            }
                        }
                    }
                }
            }
            _ => return,
        }
    }
    if let Some(reason) = drop_reason {
        crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_DROP reason=");
        crate::serial_write(reason);
        crate::serial_write(b"\r\n");
    }
    if retransmit_syn_ack {
        let (pending, initial_sequence, acknowledgement, window) = unsafe {
            let connection = &*addr_of!(super::TCP_CONNECTION);
            (
                connection.pending,
                connection.initial_sequence,
                connection.receive_next,
                super::tcp_receive_window(connection),
            )
        };
        let result = if pending {
            super::tcp_send_pending()
        } else {
            super::tcp_send_packet(
                initial_sequence,
                acknowledgement,
                tcp::SYN | tcp::ACK,
                window,
                &[],
            )
        };
        if let Err(failure) = result {
            unsafe { (*addr_of_mut!(super::TCP_CONNECTION)).failure = Some(failure) };
        } else {
            crate::serial_write(b"NORTHSTAR_NET_TCP_SERVER_DUPLICATE_SYN retransmit=syn_ack\r\n");
        }
    }
    if send_ack {
        if let Err(failure) = super::tcp_send_ack() {
            unsafe { (*addr_of_mut!(super::TCP_CONNECTION)).failure = Some(failure) };
        }
    }
}

fn send_reset(
    local_ip: [u8; 4],
    remote_ip: [u8; 4],
    local_mac: [u8; 6],
    remote_mac: [u8; 6],
    local_port: u16,
    remote_port: u16,
    received: tcp::Segment<'_>,
) -> Result<(), TcpFailure> {
    if received.flags & tcp::RST != 0 {
        return Ok(());
    }
    let (sequence, acknowledgement, flags) = if received.flags & tcp::ACK != 0 {
        (received.acknowledgement, 0, tcp::RST)
    } else {
        let consumed = received.payload.len() as u32
            + u32::from(received.flags & tcp::SYN != 0)
            + u32::from(received.flags & tcp::FIN != 0);
        (
            0,
            received.sequence.wrapping_add(consumed),
            tcp::RST | tcp::ACK,
        )
    };
    let output = unsafe { &mut *addr_of_mut!(super::TRANSMIT_BUFFER) };
    let tcp_start = network::ETHERNET_HEADER_BYTES + network::IPV4_HEADER_BYTES;
    output[..tcp_start].fill(0);
    let tcp_length = tcp::build_segment(
        local_ip,
        remote_ip,
        local_port,
        remote_port,
        sequence,
        acknowledgement,
        flags,
        0,
        &[],
        &mut output[tcp_start..],
    )
    .map_err(|_| TcpFailure::Protocol)?;
    let ip_length = network::IPV4_HEADER_BYTES + tcp_length;
    let frame_length =
        (network::ETHERNET_HEADER_BYTES + ip_length).max(network::MIN_ETHERNET_FRAME_BYTES);
    if frame_length > MAX_ETHERNET_FRAME_BYTES || ip_length > network::ETHERNET_MTU {
        return Err(TcpFailure::Protocol);
    }
    output[tcp_start + tcp_length..frame_length].fill(0);
    output[..6].copy_from_slice(&remote_mac);
    output[6..12].copy_from_slice(&local_mac);
    output[12..14].copy_from_slice(&network::ETHERNET_TYPE_IPV4.to_be_bytes());
    let ip =
        &mut output[network::ETHERNET_HEADER_BYTES..network::ETHERNET_HEADER_BYTES + ip_length];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(ip_length as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&0u16.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&local_ip);
    ip[16..20].copy_from_slice(&remote_ip);
    let checksum = network::internet_checksum(&ip[..network::IPV4_HEADER_BYTES]);
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());
    e1000::send_frame(&output[..frame_length]).map_err(|error| {
        super::report_tcp_io_error(error);
        TcpFailure::Io
    })
}
