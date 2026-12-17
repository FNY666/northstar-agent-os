//! Narrow OS_ROOT IPv4/ICMP/UDP service over the bounded polling e1000 driver.
//!
//! The stack, DMA-copy buffers, and one pending UDP datagram remain supervisor-owned.
//! Callers are serialized on this single-core kernel: the shell polls from its read
//! syscall, and network commands run synchronously in that same syscall context.

use core::mem::MaybeUninit;
use core::ptr::{addr_of, addr_of_mut};

use crate::dhcp::{self, MessageType};
use crate::dns;
use crate::e1000::{self, DeviceInfo};
use crate::network::{self, FrameKind, NetworkStack, MAX_ETHERNET_FRAME_BYTES};

const PING_POLL_LIMIT: usize = 2_000_000;
const ARP_RETRY_POLLS: usize = 250_000;
const MAX_ARP_REQUESTS: usize = 4;
const UDP_POLL_LIMIT: usize = 2_000_000;
const DHCP_POLL_LIMIT: usize = 2_000_000;
const DHCP_MAX_RETRIES: usize = 3;
const DNS_POLL_LIMIT: usize = 2_000_000;
const DNS_MAX_RETRIES: usize = 2;
const DNS_SERVER_PORT: u16 = 53;
const DNS_CLIENT_PORT: u16 = 53_000;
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
const ERROR_DHCP_REJECTED: i64 = -113;
const ERROR_DHCP_PROTOCOL: i64 = -71;
const ERROR_DHCP_ADDRESS: i64 = -99;
const ERROR_DNS_NO_SERVER: i64 = -6;
const ERROR_DNS_NAME_NOT_FOUND: i64 = -68;
const ERROR_DNS_PROTOCOL: i64 = -71;

static mut NETWORK_STACK: MaybeUninit<NetworkStack> = MaybeUninit::uninit();
static mut NETWORK_READY: bool = false;
static mut RECEIVE_BUFFER: [u8; MAX_ETHERNET_FRAME_BYTES] = [0; MAX_ETHERNET_FRAME_BYTES];
static mut TRANSMIT_BUFFER: [u8; MAX_ETHERNET_FRAME_BYTES] = [0; MAX_ETHERNET_FRAME_BYTES];
static mut PING_SEQUENCE: u16 = 0;
static mut DHCP_SEQUENCE: u32 = 0;
static mut DNS_SEQUENCE: u32 = 0;
static mut DNS_SERVER: Option<[u8; 4]> = None;
static mut DNS_QUERY_ACTIVE: bool = false;
static mut DNS_QUERY_SERVER: [u8; 4] = [0; 4];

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

/// Configure an RFC 5737 documentation-space address before DHCP installs a default route.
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
            crate::serial_write(
                b" prefix=24 routing=dhcp_default_gateway dhcp=client protocols=arp,ipv4,icmpv4,udp\r\n",
            );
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

/// Report the kernel-owned connected subnet and optional DHCP default route.
pub fn route_status() -> i64 {
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        crate::serial_write(b"NORTHSTAR_NET_ROUTE_STATUS unavailable=no_device\r\n");
        crate::console_write(b"IPv4 network unavailable (no device)\r\n");
        return 0;
    }
    let stack = unsafe { network_stack_mut() };
    let local_ip = stack.local_ip();
    let netmask = stack.netmask();
    let gateway = stack.gateway();
    let dns_server = unsafe { addr_of!(DNS_SERVER).read() };

    crate::serial_write(b"NORTHSTAR_NET_ROUTE_STATUS local=");
    write_ipv4(local_ip);
    crate::serial_write(b" netmask=");
    write_ipv4(netmask);
    crate::serial_write(b" gateway=");
    write_ipv4(gateway.unwrap_or([0; 4]));
    crate::serial_write(b" dns=");
    write_ipv4(dns_server.unwrap_or([0; 4]));
    crate::serial_write(b"\r\n");

    crate::console_write(b"IPv4 address ");
    console_write_ipv4(local_ip);
    crate::console_write(b" mask ");
    console_write_ipv4(netmask);
    crate::console_write(b"; default via ");
    if let Some(gateway) = gateway {
        console_write_ipv4(gateway);
    } else {
        crate::console_write(b"none");
    }
    crate::console_write(b"; DNS ");
    if let Some(server) = dns_server {
        console_write_ipv4(server);
    } else {
        crate::console_write(b"none");
    }
    crate::console_write(b"\r\n");
    0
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

    let next_hop = match unsafe { network_stack_mut().route_next_hop(target) } {
        Ok(next_hop) => next_hop,
        Err(_) => {
            crate::serial_write(b"NORTHSTAR_NET_PING_UNREACHABLE dst=");
            write_ipv4(target);
            crate::serial_write(b" reason=no_route\r\n");
            return ERROR_NETWORK_UNREACHABLE;
        }
    };
    let local_ip = unsafe { network_stack_mut() }.local_ip();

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
        let resolved = unsafe { network_stack_mut().arp_lookup(next_hop).is_some() };
        if !resolved && poll % ARP_RETRY_POLLS == 0 && arp_requests < MAX_ARP_REQUESTS {
            let length = match unsafe {
                network_stack_mut().build_arp_request(next_hop, &mut *addr_of_mut!(TRANSMIT_BUFFER))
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
                    || !matches_expected_reply(
                        length, target, next_hop, local_ip, identifier, sequence,
                    )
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

        if !echo_sent && unsafe { network_stack_mut().arp_lookup(next_hop).is_some() } {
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
    crate::serial_write(b" next_hop=");
    write_ipv4(next_hop);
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
    let is_broadcast =
        target == [255; 4] || target == unsafe { network_stack_mut().broadcast_ip() };
    let next_hop = if is_broadcast {
        target
    } else {
        match unsafe { network_stack_mut().route_next_hop(target) } {
            Ok(next_hop) => next_hop,
            Err(_) => {
                crate::serial_write(b"NORTHSTAR_NET_UDP_SEND_UNREACHABLE dst=");
                write_ipv4(target);
                crate::serial_write(b" reason=no_route\r\n");
                return ERROR_NETWORK_UNREACHABLE;
            }
        }
    };
    crate::serial_write(b"NORTHSTAR_NET_UDP_SEND_START src=");
    write_ipv4(local_ip);
    crate::serial_write(b" dst=");
    write_ipv4(target);
    if !is_broadcast {
        crate::serial_write(b" via=");
        write_ipv4(next_hop);
    }
    crate::serial_write(b" src_port=");
    crate::serial_write_u32(source_port as u32);
    crate::serial_write(b" dst_port=");
    crate::serial_write_u32(destination_port as u32);
    crate::serial_write(b" payload_bytes=");
    crate::serial_write_u32(payload.len() as u32);
    crate::serial_write(b"\r\n");

    let mut arp_requests = 0usize;
    for poll in 0..UDP_POLL_LIMIT {
        let resolved =
            is_broadcast || unsafe { network_stack_mut().arp_lookup(next_hop).is_some() };
        if !resolved && poll % ARP_RETRY_POLLS == 0 && arp_requests < MAX_ARP_REQUESTS {
            let length = match unsafe {
                network_stack_mut().build_arp_request(next_hop, &mut *addr_of_mut!(TRANSMIT_BUFFER))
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
        if is_broadcast || unsafe { network_stack_mut().arp_lookup(next_hop).is_some() } {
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
    if !is_broadcast {
        crate::serial_write(b" next_hop=");
        write_ipv4(next_hop);
    }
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

/// Acquire and install one bounded DHCPv4 lease. All packets and protocol state stay in CPL0.
pub fn dhcp() -> i64 {
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        crate::serial_write(b"NORTHSTAR_NET_DHCP_NO_DEVICE\r\n");
        return ERROR_NO_DEVICE;
    }
    let mac = unsafe { network_stack_mut().local_mac() };
    let transaction_id = unsafe {
        let sequence = addr_of!(DHCP_SEQUENCE).read().wrapping_add(1);
        addr_of_mut!(DHCP_SEQUENCE).write(sequence);
        (u32::from_be_bytes(mac[..4].try_into().unwrap())
            ^ u16::from_be_bytes([mac[4], mac[5]]) as u32
            ^ 0x4e53_0000)
            .wrapping_add(sequence)
    };
    crate::serial_write(b"NORTHSTAR_NET_DHCP_START xid=");
    crate::serial_write_u32(transaction_id);
    crate::serial_write(b" retries=");
    crate::serial_write_u32(DHCP_MAX_RETRIES as u32);
    crate::serial_write(b" polls_per_phase=");
    crate::serial_write_u32(DHCP_POLL_LIMIT as u32);
    crate::serial_write(b"\r\n");

    let mut payload = [0u8; dhcp::DHCP_PACKET_BYTES];
    let mut offered: Option<(dhcp::Reply, [u8; 4])> = None;
    for attempt in 1..=DHCP_MAX_RETRIES {
        if dhcp::build_discover(&mut payload, transaction_id, mac).is_err() {
            return ERROR_DHCP_PROTOCOL;
        }
        if let Err(error) = send_dhcp_packet(&payload) {
            report_udp_io_error(error);
            return ERROR_IO;
        }
        crate::serial_write(b"NORTHSTAR_NET_DHCP_DISCOVER attempt=");
        crate::serial_write_u32(attempt as u32);
        crate::serial_write(b"\r\n");
        for _ in 0..DHCP_POLL_LIMIT {
            match poll_once() {
                Ok(Some((length, FrameKind::DhcpDatagram))) => {
                    match read_dhcp_reply(length, transaction_id, mac) {
                        Ok((reply, source_ip)) if reply.message_type == MessageType::Offer => {
                            if source_ip != reply.server_identifier.unwrap_or([0; 4]) {
                                report_dhcp_ignore(b"offer_server_identity_mismatch");
                                continue;
                            }
                            match validate_lease(&reply) {
                                Ok(_) => {
                                    crate::serial_write(b"NORTHSTAR_NET_DHCP_OFFER address=");
                                    write_ipv4(reply.offered_address);
                                    crate::serial_write(b" server=");
                                    write_ipv4(reply.server_identifier.unwrap());
                                    crate::serial_write(b"\r\n");
                                    offered = Some((reply, source_ip));
                                    break;
                                }
                                Err(reason) => report_dhcp_ignore(reason),
                            }
                        }
                        Ok((_, _)) => report_dhcp_ignore(b"unexpected_message_type"),
                        Err(error) => report_dhcp_ignore(error.name()),
                    }
                }
                Ok(Some(_)) | Ok(None) => {}
                Err(error) => {
                    report_udp_io_error(error);
                    return ERROR_IO;
                }
            }
            core::hint::spin_loop();
        }
        if offered.is_some() {
            break;
        }
    }
    let Some((offer, offer_source)) = offered else {
        crate::serial_write(b"NORTHSTAR_NET_DHCP_TIMEOUT phase=offer retries=");
        crate::serial_write_u32(DHCP_MAX_RETRIES as u32);
        crate::serial_write(b"\r\n");
        return ERROR_TIMEOUT;
    };
    let server_identifier = offer.server_identifier.unwrap();
    let requested_address = offer.offered_address;
    let mut acknowledged: Option<dhcp::Reply> = None;
    for attempt in 1..=DHCP_MAX_RETRIES {
        if dhcp::build_request(
            &mut payload,
            transaction_id,
            mac,
            requested_address,
            server_identifier,
        )
        .is_err()
        {
            return ERROR_DHCP_PROTOCOL;
        }
        if let Err(error) = send_dhcp_packet(&payload) {
            report_udp_io_error(error);
            return ERROR_IO;
        }
        crate::serial_write(b"NORTHSTAR_NET_DHCP_REQUEST attempt=");
        crate::serial_write_u32(attempt as u32);
        crate::serial_write(b"\r\n");
        for _ in 0..DHCP_POLL_LIMIT {
            match poll_once() {
                Ok(Some((length, FrameKind::DhcpDatagram))) => {
                    match read_dhcp_reply(length, transaction_id, mac) {
                        Ok((reply, source_ip))
                            if reply.server_identifier == Some(server_identifier)
                                && source_ip == server_identifier =>
                        {
                            match reply.message_type {
                                MessageType::Nak => {
                                    crate::serial_write(b"NORTHSTAR_NET_DHCP_NAK server=");
                                    write_ipv4(server_identifier);
                                    crate::serial_write(b"\r\n");
                                    return ERROR_DHCP_REJECTED;
                                }
                                MessageType::Ack => {
                                    if reply.offered_address != requested_address {
                                        report_dhcp_ignore(b"ack_address_mismatch");
                                        continue;
                                    }
                                    match validate_lease(&reply) {
                                        Ok(lease) => {
                                            acknowledged = Some(reply);
                                            // Preserve the validated ACK configuration until the
                                            // commit below; the helper re-validates it there.
                                            let _ = lease;
                                            break;
                                        }
                                        Err(reason) => report_dhcp_ignore(reason),
                                    }
                                }
                                MessageType::Offer => {
                                    report_dhcp_ignore(b"unexpected_offer_during_request")
                                }
                            }
                        }
                        Ok(_) => report_dhcp_ignore(b"request_server_identity_mismatch"),
                        Err(error) => report_dhcp_ignore(error.name()),
                    }
                }
                Ok(Some(_)) | Ok(None) => {}
                Err(error) => {
                    report_udp_io_error(error);
                    return ERROR_IO;
                }
            }
            core::hint::spin_loop();
        }
        if acknowledged.is_some() {
            break;
        }
    }
    let Some(ack) = acknowledged else {
        crate::serial_write(b"NORTHSTAR_NET_DHCP_TIMEOUT phase=ack retries=");
        crate::serial_write_u32(DHCP_MAX_RETRIES as u32);
        crate::serial_write(b"\r\n");
        return ERROR_TIMEOUT;
    };
    if offer_source != server_identifier {
        report_dhcp_ignore(b"selected_server_identity_mismatch");
        return ERROR_DHCP_PROTOCOL;
    }
    let lease = match validate_lease(&ack) {
        Ok(lease) => lease,
        Err(reason) => {
            report_dhcp_ignore(reason);
            return ERROR_DHCP_ADDRESS;
        }
    };
    unsafe {
        network_stack_mut().configure_ipv4(lease.address, lease.netmask, lease.gateway);
        addr_of_mut!(DNS_SERVER).write(lease.dns_server);
    }
    crate::serial_write(b"NORTHSTAR_NET_DHCP_ACK address=");
    write_ipv4(lease.address);
    crate::serial_write(b" netmask=");
    write_ipv4(lease.netmask);
    crate::serial_write(b" broadcast=");
    write_ipv4(lease.broadcast);
    crate::serial_write(b" gateway=");
    write_ipv4(lease.gateway.unwrap_or([0; 4]));
    crate::serial_write(b" dns=");
    write_ipv4(lease.dns_server.unwrap_or([0; 4]));
    crate::serial_write(b" lease_seconds=");
    crate::serial_write_u32(lease.lease_seconds);
    if lease.gateway.is_some() {
        crate::serial_write(b" routing=default_via_gateway\r\n");
    } else {
        crate::serial_write(b" routing=no_default_gateway\r\n");
    }

    crate::console_write(b"DHCP lease acquired: address ");
    console_write_ipv4(lease.address);
    crate::console_write(b" mask ");
    console_write_ipv4(lease.netmask);
    crate::console_write(b" broadcast ");
    console_write_ipv4(lease.broadcast);
    crate::console_write(b" gateway ");
    console_write_ipv4(lease.gateway.unwrap_or([0; 4]));
    crate::console_write(b" DNS ");
    console_write_ipv4(lease.dns_server.unwrap_or([0; 4]));
    crate::console_write(b" lease ");
    console_write_u32(lease.lease_seconds);
    if lease.gateway.is_some() {
        crate::console_write(b"s (default route installed)\r\n");
    } else {
        crate::console_write(b"s (no default route)\r\n");
    }
    0
}

/// Resolve one hostname to a direct A record using the DNS server from the active lease.
/// Queries are bounded and remain entirely in supervisor-owned network buffers.
pub fn resolve_a(index: usize, address: u64) -> i64 {
    let mut hostname = [0u8; dns::MAX_DNS_NAME_BYTES + 1];
    let name_length = match read_user_text(index, address, &mut hostname) {
        Ok(length) => length,
        Err(error) => return error,
    };
    let name = &hostname[..name_length];
    if !unsafe { addr_of!(NETWORK_READY).read() } {
        crate::serial_write(b"NORTHSTAR_NET_DNS_NO_DEVICE\r\n");
        return ERROR_NO_DEVICE;
    }
    let Some(server) = (unsafe { addr_of!(DNS_SERVER).read() }) else {
        crate::serial_write(b"NORTHSTAR_NET_DNS_NO_SERVER reason=no_dhcp_dns_option\r\n");
        return ERROR_DNS_NO_SERVER;
    };
    let next_hop = match unsafe { network_stack_mut().route_next_hop(server) } {
        Ok(next_hop) => next_hop,
        Err(_) => {
            crate::serial_write(b"NORTHSTAR_NET_DNS_UNREACHABLE server=");
            write_ipv4(server);
            crate::serial_write(b" reason=no_route\r\n");
            return ERROR_NETWORK_UNREACHABLE;
        }
    };
    let local_ip = unsafe { network_stack_mut().local_ip() };
    let mac = unsafe { network_stack_mut().local_mac() };
    let transaction_id = unsafe {
        let sequence = addr_of!(DNS_SEQUENCE).read().wrapping_add(1);
        addr_of_mut!(DNS_SEQUENCE).write(sequence);
        u16::from_be_bytes([mac[4], mac[5]]) ^ sequence as u16 ^ 0x4e53
    };
    let mut query = [0u8; dns::MAX_DNS_PACKET_BYTES];
    let query_length = match dns::build_query(&mut query, transaction_id, name) {
        Ok(length) => length,
        Err(dns::Error::InvalidName) => return ERROR_INVALID_ARGUMENT,
        Err(_) => return ERROR_DNS_PROTOCOL,
    };
    crate::serial_write(b"NORTHSTAR_NET_DNS_START name=");
    crate::serial_write(name);
    crate::serial_write(b" server=");
    write_ipv4(server);
    crate::serial_write(b" xid=");
    crate::serial_write_u32(transaction_id as u32);
    crate::serial_write(b" retries=");
    crate::serial_write_u32(DNS_MAX_RETRIES as u32);
    crate::serial_write(b" polls_per_attempt=");
    crate::serial_write_u32(DNS_POLL_LIMIT as u32);
    crate::serial_write(b"\r\n");

    match resolve_dns_query(
        server,
        next_hop,
        local_ip,
        transaction_id,
        name,
        &query[..query_length],
    ) {
        Ok(result) => {
            crate::serial_write(b"NORTHSTAR_NET_DNS_SUCCESS name=");
            crate::serial_write(name);
            crate::serial_write(b" address=");
            write_ipv4(result);
            crate::serial_write(b"\r\n");
            crate::console_write(b"DNS A record for ");
            crate::console_write(name);
            crate::console_write(b": ");
            console_write_ipv4(result);
            crate::console_write(b"\r\n");
            0
        }
        Err(ERROR_DNS_NAME_NOT_FOUND) => {
            crate::serial_write(b"NORTHSTAR_NET_DNS_NOT_FOUND name=");
            crate::serial_write(name);
            crate::serial_write(b"\r\n");
            ERROR_DNS_NAME_NOT_FOUND
        }
        Err(ERROR_TIMEOUT) => {
            crate::serial_write(b"NORTHSTAR_NET_DNS_TIMEOUT name=");
            crate::serial_write(name);
            crate::serial_write(b" retries=");
            crate::serial_write_u32(DNS_MAX_RETRIES as u32);
            crate::serial_write(b"\r\n");
            ERROR_TIMEOUT
        }
        Err(error) => error,
    }
}

#[derive(Clone, Copy)]
struct DhcpLease {
    address: [u8; 4],
    netmask: [u8; 4],
    broadcast: [u8; 4],
    gateway: Option<[u8; 4]>,
    dns_server: Option<[u8; 4]>,
    lease_seconds: u32,
}

fn validate_lease(reply: &dhcp::Reply) -> Result<DhcpLease, &'static [u8]> {
    if !matches!(reply.message_type, MessageType::Offer | MessageType::Ack) {
        return Err(b"not_offer_or_ack");
    }
    let server = reply
        .server_identifier
        .ok_or(&b"missing_server_identifier"[..])?;
    if !dhcp::is_unicast_ipv4(server) {
        return Err(b"invalid_server_identifier");
    }
    if !dhcp::is_unicast_ipv4(reply.offered_address) {
        return Err(b"invalid_offered_address");
    }
    let netmask = reply.subnet_mask.ok_or(&b"missing_subnet_mask"[..])?;
    if !dhcp::is_usable_subnet_mask(netmask) {
        return Err(b"invalid_subnet_mask");
    }
    let lease_seconds = reply.lease_seconds.ok_or(&b"missing_lease_time"[..])?;
    if lease_seconds == 0 {
        return Err(b"zero_lease_time");
    }
    let broadcast = subnet_broadcast(reply.offered_address, netmask);
    let network = subnet_network(reply.offered_address, netmask);
    if reply.offered_address == network || reply.offered_address == broadcast {
        return Err(b"offered_network_or_broadcast_address");
    }
    let gateway = if let Some(router) = reply.router {
        if !dhcp::is_unicast_ipv4(router)
            || router == reply.offered_address
            || router == network
            || router == broadcast
            || !same_subnet(router, reply.offered_address, netmask)
        {
            return Err(b"invalid_router_option");
        }
        Some(router)
    } else {
        None
    };
    let dns_server = if let Some(server) = reply.dns_server {
        if !dhcp::is_unicast_ipv4(server) {
            return Err(b"invalid_dns_server");
        }
        Some(server)
    } else {
        None
    };
    Ok(DhcpLease {
        address: reply.offered_address,
        netmask,
        broadcast,
        gateway,
        dns_server,
        lease_seconds,
    })
}

fn resolve_dns_query(
    server: [u8; 4],
    next_hop: [u8; 4],
    local_ip: [u8; 4],
    transaction_id: u16,
    name: &[u8],
    query: &[u8],
) -> Result<[u8; 4], i64> {
    let mut arp_requests = 0usize;
    for poll in 0..DNS_POLL_LIMIT {
        if unsafe { network_stack_mut().arp_lookup(next_hop).is_some() } {
            break;
        }
        if poll % ARP_RETRY_POLLS == 0 && arp_requests < MAX_ARP_REQUESTS {
            let length = match unsafe {
                network_stack_mut().build_arp_request(next_hop, &mut *addr_of_mut!(TRANSMIT_BUFFER))
            } {
                Ok(length) => length,
                Err(_) => return Err(ERROR_IO),
            };
            if let Err(error) =
                unsafe { e1000::send_frame(&(&*addr_of!(TRANSMIT_BUFFER))[..length]) }
            {
                report_udp_io_error(error);
                return Err(ERROR_IO);
            }
            arp_requests += 1;
        }
        if let Err(error) = poll_once() {
            report_udp_io_error(error);
            return Err(ERROR_IO);
        }
        core::hint::spin_loop();
    }
    if unsafe { network_stack_mut().arp_lookup(next_hop).is_none() } {
        crate::serial_write(b"NORTHSTAR_NET_DNS_ARP_TIMEOUT server=");
        write_ipv4(server);
        crate::serial_write(b" next_hop=");
        write_ipv4(next_hop);
        crate::serial_write(b" requests=");
        crate::serial_write_u32(arp_requests as u32);
        crate::serial_write(b"\r\n");
        return Err(ERROR_TIMEOUT);
    }

    unsafe {
        addr_of_mut!(DNS_QUERY_SERVER).write(server);
        addr_of_mut!(DNS_QUERY_ACTIVE).write(true);
    }
    let result = resolve_dns_query_after_arp(server, local_ip, transaction_id, name, query);
    unsafe { addr_of_mut!(DNS_QUERY_ACTIVE).write(false) };
    result
}

fn resolve_dns_query_after_arp(
    server: [u8; 4],
    local_ip: [u8; 4],
    transaction_id: u16,
    name: &[u8],
    query: &[u8],
) -> Result<[u8; 4], i64> {
    for attempt in 1..=DNS_MAX_RETRIES {
        let frame_length = match unsafe {
            network_stack_mut().build_udp_datagram(
                server,
                DNS_CLIENT_PORT,
                DNS_SERVER_PORT,
                query,
                &mut *addr_of_mut!(TRANSMIT_BUFFER),
            )
        } {
            Ok(length) => length,
            Err(_) => return Err(ERROR_IO),
        };
        if let Err(error) =
            unsafe { e1000::send_frame(&(&*addr_of!(TRANSMIT_BUFFER))[..frame_length]) }
        {
            report_udp_io_error(error);
            return Err(ERROR_IO);
        }
        crate::serial_write(b"NORTHSTAR_NET_DNS_QUERY attempt=");
        crate::serial_write_u32(attempt as u32);
        crate::serial_write(b"\r\n");

        for _ in 0..DNS_POLL_LIMIT {
            match poll_once() {
                Ok(Some((length, FrameKind::UdpDatagram))) => {
                    if let Some(response) =
                        parse_dns_response_frame(length, server, local_ip, transaction_id, name)
                    {
                        match response {
                            Ok(address) => return Ok(address),
                            Err(dns::Error::NameNotFound) => return Err(ERROR_DNS_NAME_NOT_FOUND),
                            Err(
                                dns::Error::TransactionMismatch
                                | dns::Error::QuestionMismatch
                                | dns::Error::NotResponse,
                            ) => {
                                report_dns_ignore(b"identity_or_question_mismatch");
                            }
                            Err(dns::Error::PacketTooLarge) => {
                                crate::serial_write(b"NORTHSTAR_NET_DNS_TOO_LARGE limit=512\r\n");
                                return Err(ERROR_MESSAGE_TOO_LARGE);
                            }
                            Err(
                                dns::Error::ServerFailure | dns::Error::UnsupportedResponseCode(_),
                            ) => {
                                report_dns_ignore(b"unsupported_response_code");
                                return Err(ERROR_DNS_PROTOCOL);
                            }
                            Err(error) => {
                                crate::serial_write(b"NORTHSTAR_NET_DNS_MALFORMED reason=");
                                crate::serial_write(error.name());
                                crate::serial_write(b"\r\n");
                                return Err(ERROR_DNS_PROTOCOL);
                            }
                        }
                    }
                }
                Ok(Some(_)) | Ok(None) => {}
                Err(error) => {
                    report_udp_io_error(error);
                    return Err(ERROR_IO);
                }
            }
            core::hint::spin_loop();
        }
        crate::serial_write(b"NORTHSTAR_NET_DNS_ATTEMPT_TIMEOUT attempt=");
        crate::serial_write_u32(attempt as u32);
        crate::serial_write(b" polls=");
        crate::serial_write_u32(DNS_POLL_LIMIT as u32);
        crate::serial_write(b"\r\n");
    }
    Err(ERROR_TIMEOUT)
}

fn parse_dns_response_frame(
    frame_length: usize,
    server: [u8; 4],
    local_ip: [u8; 4],
    transaction_id: u16,
    name: &[u8],
) -> Option<Result<[u8; 4], dns::Error>> {
    let receive = unsafe { &*addr_of!(RECEIVE_BUFFER) };
    let frame = receive.get(..frame_length)?;
    let ethernet = network::parse_ethernet_header(frame).ok()?;
    let next_hop = unsafe { network_stack_mut().route_next_hop(server).ok() }?;
    let expected_mac = unsafe { network_stack_mut().arp_lookup(next_hop) }?;
    let local_mac = unsafe { network_stack_mut().local_mac() };
    if ethernet.ether_type != network::ETHERNET_TYPE_IPV4
        || ethernet.destination != local_mac
        || ethernet.source != expected_mac
    {
        return None;
    }
    let ipv4 = network::parse_ipv4_packet(&frame[network::ETHERNET_HEADER_BYTES..]).ok()?;
    if ipv4.source != server || ipv4.destination != local_ip || ipv4.protocol != 17 {
        return None;
    }
    let udp = network::parse_udp_packet(ipv4.source, ipv4.destination, ipv4.payload).ok()?;
    if udp.source_port != DNS_SERVER_PORT || udp.destination_port != DNS_CLIENT_PORT {
        return None;
    }
    Some(dns::parse_response(udp.payload, transaction_id, name))
}

fn report_dns_ignore(reason: &[u8]) {
    crate::serial_write(b"NORTHSTAR_NET_DNS_IGNORE reason=");
    crate::serial_write(reason);
    crate::serial_write(b"\r\n");
}

fn send_dhcp_packet(payload: &[u8]) -> Result<(), e1000::Error> {
    let frame_length = match unsafe {
        network_stack_mut().build_dhcp_datagram(payload, &mut *addr_of_mut!(TRANSMIT_BUFFER))
    } {
        Ok(length) => length,
        Err(_) => {
            return Err(e1000::Error::Frame(
                network::FrameError::DestinationBufferTooSmall,
            ))
        }
    };
    e1000::send_frame(unsafe { &(&*addr_of!(TRANSMIT_BUFFER))[..frame_length] })
}

fn read_dhcp_reply(
    frame_length: usize,
    transaction_id: u32,
    mac: [u8; 6],
) -> Result<(dhcp::Reply, [u8; 4]), dhcp::Error> {
    let receive = unsafe { &*addr_of!(RECEIVE_BUFFER) };
    let frame = receive
        .get(..frame_length)
        .ok_or(dhcp::Error::PacketTooShort)?;
    let ipv4 = network::parse_ipv4_packet(&frame[network::ETHERNET_HEADER_BYTES..])
        .map_err(|_| dhcp::Error::PacketTooShort)?;
    let udp = network::parse_udp_packet(ipv4.source, ipv4.destination, ipv4.payload)
        .map_err(|_| dhcp::Error::PacketTooShort)?;
    if udp.source_port != dhcp::DHCP_SERVER_PORT
        || udp.destination_port != dhcp::DHCP_CLIENT_PORT
        || (ipv4.destination != [255; 4]
            && ipv4.destination != unsafe { network_stack_mut().broadcast_ip() })
    {
        return Err(dhcp::Error::InvalidHardware);
    }
    let reply = dhcp::parse_reply(udp.payload, transaction_id, mac)?;
    Ok((reply, ipv4.source))
}

fn report_dhcp_ignore(reason: &[u8]) {
    crate::serial_write(b"NORTHSTAR_NET_DHCP_IGNORE reason=");
    crate::serial_write(reason);
    crate::serial_write(b"\r\n");
}

fn subnet_network(address: [u8; 4], netmask: [u8; 4]) -> [u8; 4] {
    let address = u32::from_be_bytes(address);
    let mask = u32::from_be_bytes(netmask);
    (address & mask).to_be_bytes()
}

fn subnet_broadcast(address: [u8; 4], netmask: [u8; 4]) -> [u8; 4] {
    let address = u32::from_be_bytes(address);
    let mask = u32::from_be_bytes(netmask);
    ((address & mask) | !mask).to_be_bytes()
}

fn same_subnet(left: [u8; 4], right: [u8; 4], netmask: [u8; 4]) -> bool {
    (u32::from_be_bytes(left) & u32::from_be_bytes(netmask))
        == (u32::from_be_bytes(right) & u32::from_be_bytes(netmask))
}

fn console_write_ipv4(address: [u8; 4]) {
    for (index, octet) in address.into_iter().enumerate() {
        if index != 0 {
            crate::console_write(b".");
        }
        console_write_u32(octet as u32);
    }
}

fn console_write_u32(mut value: u32) {
    let mut digits = [0u8; 10];
    let mut length = 0usize;
    loop {
        digits[length] = b'0' + (value % 10) as u8;
        length += 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    while length != 0 {
        length -= 1;
        crate::console_write(&digits[length..length + 1]);
    }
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
            let active_dns_reply = unsafe {
                addr_of!(DNS_QUERY_ACTIVE).read()
                    && is_active_dns_reply_candidate(length, addr_of!(DNS_QUERY_SERVER).read())
            };
            if active_dns_reply {
                crate::serial_write(b"NORTHSTAR_NET_DNS_RX candidate=1\r\n");
            } else {
                queue_pending_udp(length);
            }
        }
        FrameKind::DhcpDatagram => {
            crate::serial_write(b"NORTHSTAR_NET_OS_RX kind=dhcp_datagram\r\n");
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

fn is_active_dns_reply_candidate(frame_length: usize, server: [u8; 4]) -> bool {
    let receive = unsafe { &*addr_of!(RECEIVE_BUFFER) };
    let Some(frame) = receive.get(..frame_length) else {
        return false;
    };
    let Ok(ethernet) = network::parse_ethernet_header(frame) else {
        return false;
    };
    if ethernet.ether_type != network::ETHERNET_TYPE_IPV4 {
        return false;
    }
    let Ok(ipv4) = network::parse_ipv4_packet(&frame[network::ETHERNET_HEADER_BYTES..]) else {
        return false;
    };
    if ipv4.source != server
        || ipv4.destination != unsafe { network_stack_mut().local_ip() }
        || ipv4.protocol != 17
    {
        return false;
    }
    let Ok(udp) = network::parse_udp_packet(ipv4.source, ipv4.destination, ipv4.payload) else {
        return false;
    };
    udp.source_port == DNS_SERVER_PORT && udp.destination_port == DNS_CLIENT_PORT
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
    next_hop: [u8; 4],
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
        || unsafe { network_stack_mut().arp_lookup(next_hop) } != Some(ethernet.source)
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
