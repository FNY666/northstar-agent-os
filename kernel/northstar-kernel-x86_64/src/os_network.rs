//! Narrow OS_ROOT IPv4/ICMP/UDP service over the bounded polling e1000 driver.
//!
//! The stack, DMA-copy buffers, and one pending UDP datagram remain supervisor-owned.
//! Callers are serialized on this single-core kernel: the shell polls from its read
//! syscall, and network commands run synchronously in that same syscall context.

use core::mem::MaybeUninit;
use core::ptr::{addr_of, addr_of_mut};

use crate::e1000::{self, DeviceInfo};
use crate::network::{self, FrameKind, NetworkStack, MAX_ETHERNET_FRAME_BYTES};

const PING_POLL_LIMIT: usize = 2_000_000;
const ARP_RETRY_POLLS: usize = 250_000;
const MAX_ARP_REQUESTS: usize = 4;
const UDP_POLL_LIMIT: usize = 2_000_000;
const MAX_UDP_COMMAND_BYTES: usize = 128;
const MAX_UDP_RECEIVE_BYTES: usize = 512;
const PING_IDENTIFIER_PREFIX: u16 = 0x4e00;
const PING_PAYLOAD: &[u8; 16] = b"NORTHSTAR-PING!!";

pub const ERROR_NO_DEVICE: i64 = -19;
pub const ERROR_TIMEOUT: i64 = -110;
pub const ERROR_NETWORK_UNREACHABLE: i64 = -101;
pub const ERROR_IO: i64 = -5;
pub const ERROR_MESSAGE_TOO_LARGE: i64 = -90;
const ERROR_INVALID_ARGUMENT: i64 = -22;
const ERROR_BAD_ADDRESS: i64 = -14;
const ERROR_TOO_LARGE: i64 = -7;

static mut NETWORK_STACK: MaybeUninit<NetworkStack> = MaybeUninit::uninit();
static mut NETWORK_READY: bool = false;
static mut RECEIVE_BUFFER: [u8; MAX_ETHERNET_FRAME_BYTES] = [0; MAX_ETHERNET_FRAME_BYTES];
static mut TRANSMIT_BUFFER: [u8; MAX_ETHERNET_FRAME_BYTES] = [0; MAX_ETHERNET_FRAME_BYTES];
static mut PING_SEQUENCE: u16 = 0;

struct PendingUdpDatagram {
    ready: bool,
    source_ip: [u8; 4],
    source_port: u16,
    destination_port: u16,
    length: usize,
    payload: [u8; network::MAX_UDP_PAYLOAD_BYTES],
}

static mut PENDING_UDP: PendingUdpDatagram = PendingUdpDatagram {
    ready: false,
    source_ip: [0; 4],
    source_port: 0,
    destination_port: 0,
    length: 0,
    payload: [0; network::MAX_UDP_PAYLOAD_BYTES],
};

/// Configure an RFC 5737 documentation-space address without DHCP or routing.
/// QEMU's paired integration MACs use .1 and .2; all other NICs default to .1.
pub fn initialize(result: &Result<Option<DeviceInfo>, e1000::Error>) {
    match result {
        Ok(Some(info)) => {
            let local_ip = if info.mac[..5] == [0x52, 0x54, 0x00, 0x12, 0x34] && info.mac[5] == 2 {
                [192, 0, 2, 2]
            } else {
                [192, 0, 2, 1]
            };
            unsafe {
                addr_of_mut!(NETWORK_STACK)
                    .write(MaybeUninit::new(NetworkStack::new(info.mac, local_ip)));
                addr_of_mut!(NETWORK_READY).write(true);
            }
            crate::serial_write(b"NORTHSTAR_NET_OS_READY device=e1000 ipv4=");
            write_ipv4(local_ip);
            crate::serial_write(b" prefix=24 routing=0 dhcp=0 protocols=arp,ipv4,icmpv4,udp\r\n");
        }
        Ok(None) => {
            crate::serial_write(b"NORTHSTAR_NET_OS_UNAVAILABLE reason=no_device\r\n");
        }
        Err(error) => {
            crate::serial_write(b"NORTHSTAR_NET_OS_UNAVAILABLE reason=e1000_init_");
            crate::serial_write(e1000::error_name(*error));
            crate::serial_write(b"\r\n");
        }
    }
}

/// Service at most one RX descriptor; called while the shell waits for input.
pub fn service_once() {
    let _ = poll_once();
}

/// Send one bounded same-link ICMP echo request and wait for its validated reply.
pub fn ping(index: usize, address: u64) -> i64 {
    let target = match read_user_ipv4(index, address) {
        Ok(ip) => ip,
        Err(error) => return error,
    };
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        crate::serial_write(b"NORTHSTAR_NET_PING_NO_DEVICE\r\n");
        return ERROR_NO_DEVICE;
    }

    let local_ip = unsafe { network_stack_mut() }.local_ip();
    if target[0] != 192
        || target[1] != 0
        || target[2] != 2
        || target[3] == 0
        || target[3] == 255
        || target == local_ip
    {
        crate::serial_write(b"NORTHSTAR_NET_PING_UNREACHABLE dst=");
        write_ipv4(target);
        crate::serial_write(b" reason=static_same_link_only\r\n");
        return ERROR_NETWORK_UNREACHABLE;
    }

    let sequence = unsafe {
        let next = addr_of!(PING_SEQUENCE).read().wrapping_add(1);
        addr_of_mut!(PING_SEQUENCE).write(next);
        next
    };
    let identifier = PING_IDENTIFIER_PREFIX | local_ip[3] as u16;
    let mut echo_sent = false;
    let mut arp_requests = 0usize;

    crate::serial_write(b"NORTHSTAR_NET_PING_START src=");
    write_ipv4(local_ip);
    crate::serial_write(b" dst=");
    write_ipv4(target);
    crate::serial_write(b" seq=");
    crate::serial_write_u32(sequence as u32);
    crate::serial_write(b"\r\n");

    for poll in 0..PING_POLL_LIMIT {
        let resolved = unsafe { network_stack_mut().arp_lookup(target).is_some() };
        if !resolved && poll % ARP_RETRY_POLLS == 0 && arp_requests < MAX_ARP_REQUESTS {
            let length = match unsafe {
                network_stack_mut().build_arp_request(target, &mut *addr_of_mut!(TRANSMIT_BUFFER))
            } {
                Ok(length) => length,
                Err(_) => return ERROR_IO,
            };
            if let Err(error) =
                unsafe { e1000::send_frame(&(&*addr_of!(TRANSMIT_BUFFER))[..length]) }
            {
                report_io_error(error);
                return ERROR_IO;
            }
            arp_requests += 1;
        }

        match poll_once() {
            Ok(Some((length, FrameKind::IcmpEchoReply))) => {
                if !echo_sent
                    || !matches_expected_reply(length, target, local_ip, identifier, sequence)
                {
                    continue;
                }
                crate::serial_write(b"NORTHSTAR_NET_PING_REPLY from=");
                write_ipv4(target);
                crate::serial_write(b" seq=");
                crate::serial_write_u32(sequence as u32);
                crate::serial_write(b" payload_bytes=");
                crate::serial_write_u32(PING_PAYLOAD.len() as u32);
                crate::serial_write(b" checksum=valid\r\n");
                return 0;
            }
            Ok(Some(_)) | Ok(None) => {}
            Err(error) => {
                report_io_error(error);
                return ERROR_IO;
            }
        }

        if !echo_sent && unsafe { network_stack_mut().arp_lookup(target).is_some() } {
            let length = match unsafe {
                network_stack_mut().build_echo_request(
                    target,
                    identifier,
                    sequence,
                    PING_PAYLOAD,
                    &mut *addr_of_mut!(TRANSMIT_BUFFER),
                )
            } {
                Ok(length) => length,
                Err(_) => return ERROR_IO,
            };
            if let Err(error) =
                unsafe { e1000::send_frame(&(&*addr_of!(TRANSMIT_BUFFER))[..length]) }
            {
                report_io_error(error);
                return ERROR_IO;
            }
            echo_sent = true;
        }
        core::hint::spin_loop();
    }

    crate::serial_write(b"NORTHSTAR_NET_PING_TIMEOUT dst=");
    write_ipv4(target);
    crate::serial_write(b" arp_requests=");
    crate::serial_write_u32(arp_requests as u32);
    crate::serial_write(b" polls=");
    crate::serial_write_u32(PING_POLL_LIMIT as u32);
    crate::serial_write(b"\r\n");
    ERROR_TIMEOUT
}

/// Send one bounded UDP datagram. Arguments are a shell-owned ASCII command tail:
/// `IPv4 SOURCE_PORT DESTINATION_PORT TEXT`; all network state stays in the kernel.
pub fn udp_send(index: usize, address: u64) -> i64 {
    let mut arguments = [0u8; MAX_UDP_COMMAND_BYTES];
    let length = match read_user_text(index, address, &mut arguments) {
        Ok(length) => length,
        Err(error) => return error,
    };
    let Some((target, source_port, destination_port, payload)) =
        parse_udp_send_arguments(&arguments[..length])
    else {
        return ERROR_INVALID_ARGUMENT;
    };
    if payload.len() > network::MAX_UDP_PAYLOAD_BYTES {
        return ERROR_MESSAGE_TOO_LARGE;
    }
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        crate::serial_write(b"NORTHSTAR_NET_UDP_SEND_NO_DEVICE\r\n");
        return ERROR_NO_DEVICE;
    }

    let local_ip = unsafe { network_stack_mut() }.local_ip();
    if !is_static_same_link_peer(target, local_ip) {
        crate::serial_write(b"NORTHSTAR_NET_UDP_SEND_UNREACHABLE dst=");
        write_ipv4(target);
        crate::serial_write(b" reason=static_same_link_only\r\n");
        return ERROR_NETWORK_UNREACHABLE;
    }
    crate::serial_write(b"NORTHSTAR_NET_UDP_SEND_START src=");
    write_ipv4(local_ip);
    crate::serial_write(b" dst=");
    write_ipv4(target);
    crate::serial_write(b" src_port=");
    crate::serial_write_u32(source_port as u32);
    crate::serial_write(b" dst_port=");
    crate::serial_write_u32(destination_port as u32);
    crate::serial_write(b" payload_bytes=");
    crate::serial_write_u32(payload.len() as u32);
    crate::serial_write(b"\r\n");

    let mut arp_requests = 0usize;
    for poll in 0..UDP_POLL_LIMIT {
        let resolved = unsafe { network_stack_mut().arp_lookup(target).is_some() };
        if !resolved && poll % ARP_RETRY_POLLS == 0 && arp_requests < MAX_ARP_REQUESTS {
            let length = match unsafe {
                network_stack_mut().build_arp_request(target, &mut *addr_of_mut!(TRANSMIT_BUFFER))
            } {
                Ok(length) => length,
                Err(_) => return ERROR_IO,
            };
            if let Err(error) =
                unsafe { e1000::send_frame(&(&*addr_of!(TRANSMIT_BUFFER))[..length]) }
            {
                report_udp_io_error(error);
                return ERROR_IO;
            }
            arp_requests += 1;
        }
        if let Err(error) = poll_once() {
            report_udp_io_error(error);
            return ERROR_IO;
        }
        if unsafe { network_stack_mut().arp_lookup(target).is_some() } {
            let length = match unsafe {
                network_stack_mut().build_udp_datagram(
                    target,
                    source_port,
                    destination_port,
                    payload,
                    &mut *addr_of_mut!(TRANSMIT_BUFFER),
                )
            } {
                Ok(length) => length,
                Err(network::ProtocolError::PayloadTooLarge)
                | Err(network::ProtocolError::OutputBufferTooSmall) => {
                    return ERROR_MESSAGE_TOO_LARGE
                }
                Err(_) => return ERROR_IO,
            };
            if let Err(error) =
                unsafe { e1000::send_frame(&(&*addr_of!(TRANSMIT_BUFFER))[..length]) }
            {
                report_udp_io_error(error);
                return ERROR_IO;
            }
            crate::serial_write(b"NORTHSTAR_NET_UDP_SENT bytes=");
            crate::serial_write_u32(payload.len() as u32);
            crate::serial_write(b" checksum=valid\r\n");
            return 0;
        }
        core::hint::spin_loop();
    }

    crate::serial_write(b"NORTHSTAR_NET_UDP_SEND_TIMEOUT dst=");
    write_ipv4(target);
    crate::serial_write(b" arp_requests=");
    crate::serial_write_u32(arp_requests as u32);
    crate::serial_write(b" polls=");
    crate::serial_write_u32(UDP_POLL_LIMIT as u32);
    crate::serial_write(b"\r\n");
    ERROR_TIMEOUT
}

/// Wait for one datagram addressed to `port`, copying it to a validated CPL3 buffer.
/// A datagram larger than that buffer is consumed and reported as EMSGSIZE; no prefix
/// is copied, so callers never mistake truncated application data for a full message.
pub fn udp_receive(index: usize, port_address: u64, output_address: u64, capacity: u64) -> i64 {
    let mut port_text = [0u8; 6];
    let port_length = match read_user_text(index, port_address, &mut port_text) {
        Ok(length) => length,
        Err(error) => return error,
    };
    let Some(port) = parse_udp_port(&port_text[..port_length]) else {
        return ERROR_INVALID_ARGUMENT;
    };
    let Ok(capacity) = usize::try_from(capacity) else {
        return ERROR_TOO_LARGE;
    };
    if capacity == 0 || capacity > MAX_UDP_RECEIVE_BYTES {
        return ERROR_TOO_LARGE;
    }
    if !super::user_range_is_accessible(index, output_address, capacity, true) {
        return ERROR_BAD_ADDRESS;
    }
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        crate::serial_write(b"NORTHSTAR_NET_UDP_RECV_NO_DEVICE\r\n");
        return ERROR_NO_DEVICE;
    }

    crate::serial_write(b"NORTHSTAR_NET_UDP_RECV_START port=");
    crate::serial_write_u32(port as u32);
    crate::serial_write(b" polls=");
    crate::serial_write_u32(UDP_POLL_LIMIT as u32);
    crate::serial_write(b"\r\n");
    for _ in 0..UDP_POLL_LIMIT {
        if let Some(result) = take_pending_udp(index, port, output_address, capacity) {
            return result;
        }
        match poll_once() {
            Ok(Some(_)) | Ok(None) => {}
            Err(error) => {
                report_udp_io_error(error);
                return ERROR_IO;
            }
        }
        core::hint::spin_loop();
    }
    crate::serial_write(b"NORTHSTAR_NET_UDP_RECV_TIMEOUT port=");
    crate::serial_write_u32(port as u32);
    crate::serial_write(b" polls=");
    crate::serial_write_u32(UDP_POLL_LIMIT as u32);
    crate::serial_write(b"\r\n");
    ERROR_TIMEOUT
}

fn poll_once() -> Result<Option<(usize, FrameKind)>, e1000::Error> {
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        return Ok(None);
    }
    let receive = unsafe { &mut *addr_of_mut!(RECEIVE_BUFFER) };
    let Some(length) = e1000::receive_frame(receive)? else {
        return Ok(None);
    };
    let outcome = unsafe {
        network_stack_mut().process_frame(&receive[..length], &mut *addr_of_mut!(TRANSMIT_BUFFER))
    };
    let Ok(outcome) = outcome else {
        // The receive descriptor has been recycled by the driver. Malformed or
        // unsupported frames are dropped without growing state or blocking.
        crate::serial_write(b"NORTHSTAR_NET_OS_DROP reason=malformed_or_unsupported_frame\r\n");
        return Ok(Some((length, FrameKind::Ignored)));
    };
    match outcome.kind {
        FrameKind::ArpRequest => crate::serial_write(b"NORTHSTAR_NET_OS_RX kind=arp_request\r\n"),
        FrameKind::ArpReply => crate::serial_write(b"NORTHSTAR_NET_OS_RX kind=arp_reply\r\n"),
        FrameKind::IcmpEchoRequest => {
            crate::serial_write(b"NORTHSTAR_NET_OS_RX kind=icmp_echo_request\r\n")
        }
        FrameKind::IcmpEchoReply => {
            crate::serial_write(b"NORTHSTAR_NET_OS_RX kind=icmp_echo_reply\r\n")
        }
        FrameKind::UdpDatagram => {
            crate::serial_write(b"NORTHSTAR_NET_OS_RX kind=udp_datagram\r\n");
            queue_pending_udp(length);
        }
        FrameKind::Ignored | FrameKind::OtherIpv4 => {}
    }
    if let Some(response_length) = outcome.response_len {
        e1000::send_frame(unsafe { &(&*addr_of!(TRANSMIT_BUFFER))[..response_length] })?;
        if outcome.kind == FrameKind::IcmpEchoRequest {
            crate::serial_write(b"NORTHSTAR_NET_ECHO_SERVED\r\n");
        }
    }
    Ok(Some((length, outcome.kind)))
}

fn queue_pending_udp(frame_length: usize) {
    let receive = unsafe { &*addr_of!(RECEIVE_BUFFER) };
    let Some(frame) = receive.get(..frame_length) else {
        return;
    };
    let Ok(ipv4) = network::parse_ipv4_packet(&frame[network::ETHERNET_HEADER_BYTES..]) else {
        return;
    };
    let Ok(udp) = network::parse_udp_packet(ipv4.source, ipv4.destination, ipv4.payload) else {
        return;
    };
    let pending = unsafe { &mut *addr_of_mut!(PENDING_UDP) };
    if pending.ready {
        crate::serial_write(b"NORTHSTAR_NET_UDP_QUEUE_DROP reason=one_slot_full\r\n");
        return;
    }
    pending.source_ip = ipv4.source;
    pending.source_port = udp.source_port;
    pending.destination_port = udp.destination_port;
    pending.length = udp.payload.len();
    pending.payload[..udp.payload.len()].copy_from_slice(udp.payload);
    pending.ready = true;
}

fn take_pending_udp(index: usize, port: u16, output_address: u64, capacity: usize) -> Option<i64> {
    let pending = unsafe { &mut *addr_of_mut!(PENDING_UDP) };
    if !pending.ready {
        return None;
    }
    if pending.destination_port != port {
        crate::serial_write(b"NORTHSTAR_NET_UDP_QUEUE_DROP reason=unmatched_port\r\n");
        pending.ready = false;
        return None;
    }
    if pending.length > capacity {
        crate::serial_write(b"NORTHSTAR_NET_UDP_RECV_TRUNCATED port=");
        crate::serial_write_u32(port as u32);
        crate::serial_write(b" bytes=");
        crate::serial_write_u32(pending.length as u32);
        crate::serial_write(b" capacity=");
        crate::serial_write_u32(capacity as u32);
        crate::serial_write(b"\r\n");
        pending.ready = false;
        return Some(ERROR_MESSAGE_TOO_LARGE);
    }
    let source_ip = pending.source_ip;
    let source_port = pending.source_port;
    let length = pending.length;
    let copied = super::copy_to_user(index, output_address, &pending.payload[..length]);
    pending.ready = false;
    if !copied {
        return Some(ERROR_BAD_ADDRESS);
    }
    crate::serial_write(b"NORTHSTAR_NET_UDP_RX src=");
    write_ipv4(source_ip);
    crate::serial_write(b" src_port=");
    crate::serial_write_u32(source_port as u32);
    crate::serial_write(b" dst_port=");
    crate::serial_write_u32(port as u32);
    crate::serial_write(b" bytes=");
    crate::serial_write_u32(length as u32);
    crate::serial_write(b" checksum=valid\r\n");
    Some(length as i64)
}

fn matches_expected_reply(
    length: usize,
    target: [u8; 4],
    local_ip: [u8; 4],
    identifier: u16,
    sequence: u16,
) -> bool {
    let receive = unsafe { &*addr_of!(RECEIVE_BUFFER) };
    let Some(frame) = receive.get(..length) else {
        return false;
    };
    let Ok(ethernet) = network::parse_ethernet_header(frame) else {
        return false;
    };
    if ethernet.ether_type != network::ETHERNET_TYPE_IPV4
        || unsafe { network_stack_mut().arp_lookup(target) } != Some(ethernet.source)
    {
        return false;
    }
    let Ok(ipv4) = network::parse_ipv4_packet(&frame[network::ETHERNET_HEADER_BYTES..]) else {
        return false;
    };
    if ipv4.source != target || ipv4.destination != local_ip || ipv4.protocol != 1 {
        return false;
    }
    let Ok(icmp) = network::parse_icmp_packet(ipv4.payload) else {
        return false;
    };
    icmp.kind == 0
        && icmp.code == 0
        && icmp.identifier == identifier
        && icmp.sequence == sequence
        && icmp.payload == PING_PAYLOAD
}

fn read_user_ipv4(index: usize, address: u64) -> Result<[u8; 4], i64> {
    let mut text = [0u8; 15];
    let mut length = 0usize;
    for offset in 0..=text.len() {
        let source = address.checked_add(offset as u64).ok_or(-14)?;
        let mut byte = [0u8; 1];
        if !super::copy_from_user(index, source, &mut byte) {
            return Err(-14);
        }
        if byte[0] == 0 {
            return parse_ipv4(&text[..length]).ok_or(-22);
        }
        if offset == text.len() {
            return Err(-22);
        }
        text[length] = byte[0];
        length += 1;
    }
    Err(-22)
}

fn parse_ipv4(text: &[u8]) -> Option<[u8; 4]> {
    let mut address = [0u8; 4];
    let mut octet = 0usize;
    let mut value = 0u16;
    let mut digits = 0usize;
    for &byte in text {
        if byte == b'.' {
            if digits == 0 || octet >= 3 {
                return None;
            }
            address[octet] = value as u8;
            octet += 1;
            value = 0;
            digits = 0;
        } else if (b'0'..=b'9').contains(&byte) {
            if digits >= 3 {
                return None;
            }
            value = value * 10 + (byte - b'0') as u16;
            if value > 255 {
                return None;
            }
            digits += 1;
        } else {
            return None;
        }
    }
    if octet != 3 || digits == 0 {
        return None;
    }
    address[3] = value as u8;
    Some(address)
}

fn read_user_text(index: usize, address: u64, output: &mut [u8]) -> Result<usize, i64> {
    for offset in 0..=output.len() {
        let source = address
            .checked_add(offset as u64)
            .ok_or(ERROR_BAD_ADDRESS)?;
        let mut byte = [0u8; 1];
        if !super::copy_from_user(index, source, &mut byte) {
            return Err(ERROR_BAD_ADDRESS);
        }
        if byte[0] == 0 {
            return Ok(offset);
        }
        if offset == output.len() {
            return Err(ERROR_TOO_LARGE);
        }
        output[offset] = byte[0];
    }
    Err(ERROR_TOO_LARGE)
}

fn parse_udp_send_arguments<'a>(text: &'a [u8]) -> Option<([u8; 4], u16, u16, &'a [u8])> {
    let mut cursor = 0usize;
    let address = take_udp_token(text, &mut cursor)?;
    let source_port = parse_udp_port(take_udp_token(text, &mut cursor)?)?;
    let destination_port = parse_udp_port(take_udp_token(text, &mut cursor)?)?;
    while cursor < text.len() && text[cursor] == b' ' {
        cursor += 1;
    }
    let payload = text.get(cursor..)?;
    if payload.is_empty() || payload.iter().any(|byte| !(0x20..=0x7e).contains(byte)) {
        return None;
    }
    Some((parse_ipv4(address)?, source_port, destination_port, payload))
}

fn take_udp_token<'a>(text: &'a [u8], cursor: &mut usize) -> Option<&'a [u8]> {
    while *cursor < text.len() && text[*cursor] == b' ' {
        *cursor += 1;
    }
    let start = *cursor;
    while *cursor < text.len() && text[*cursor] != b' ' {
        *cursor += 1;
    }
    (start < *cursor).then_some(&text[start..*cursor])
}

fn parse_udp_port(text: &[u8]) -> Option<u16> {
    if text.is_empty() || text.len() > 5 {
        return None;
    }
    let mut port = 0u16;
    for &byte in text {
        if !(b'0'..=b'9').contains(&byte) {
            return None;
        }
        port = port.checked_mul(10)?.checked_add((byte - b'0') as u16)?;
    }
    (port != 0).then_some(port)
}

fn is_static_same_link_peer(target: [u8; 4], local_ip: [u8; 4]) -> bool {
    target[0] == 192
        && target[1] == 0
        && target[2] == 2
        && target[3] != 0
        && target[3] != 255
        && target != local_ip
}

unsafe fn network_stack_mut() -> &'static mut NetworkStack {
    unsafe { (*addr_of_mut!(NETWORK_STACK)).assume_init_mut() }
}

fn write_ipv4(address: [u8; 4]) {
    for (index, octet) in address.into_iter().enumerate() {
        if index != 0 {
            crate::serial_write(b".");
        }
        crate::serial_write_u32(octet as u32);
    }
}

fn report_io_error(error: e1000::Error) {
    crate::serial_write(b"NORTHSTAR_NET_PING_IO_ERROR reason=");
    crate::serial_write(e1000::error_name(error));
    crate::serial_write(b"\r\n");
}

fn report_udp_io_error(error: e1000::Error) {
    crate::serial_write(b"NORTHSTAR_NET_UDP_IO_ERROR reason=");
    crate::serial_write(e1000::error_name(error));
    crate::serial_write(b"\r\n");
}
