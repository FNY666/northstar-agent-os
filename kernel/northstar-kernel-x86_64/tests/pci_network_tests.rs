#[path = "../src/network.rs"]
mod network;
#[path = "../src/pci.rs"]
mod pci;

use pci::{ConfigError, PciAddress, PciDevice};
use std::collections::HashMap;

#[test]
fn mechanism_one_address_encoding_and_rejection_boundaries() {
    let address = PciAddress {
        bus: 0x12,
        device: 0x1f,
        function: 7,
    };
    assert_eq!(
        pci::config_address(address, 0xfc),
        Ok(0x8000_0000 | (0x12 << 16) | (0x1f << 11) | (7 << 8) | 0xfc)
    );
    assert_eq!(
        pci::config_address(
            PciAddress {
                device: 32,
                ..address
            },
            0
        ),
        Err(ConfigError::DeviceOutOfRange)
    );
    assert_eq!(
        pci::config_address(
            PciAddress {
                function: 8,
                ..address
            },
            0
        ),
        Err(ConfigError::FunctionOutOfRange)
    );
    assert_eq!(
        pci::config_address(address, 0xfd),
        Err(ConfigError::RegisterOutOfRange)
    );
    assert_eq!(
        pci::config_address(address, 2),
        Err(ConfigError::RegisterUnaligned)
    );
}

fn add_function(
    config: &mut HashMap<(u8, u8, u8, u8), u32>,
    bus: u8,
    device: u8,
    function: u8,
    vendor: u16,
    device_id: u16,
    class_code: u32,
    multifunction: bool,
) {
    config.insert(
        (bus, device, function, 0x00),
        ((device_id as u32) << 16) | vendor as u32,
    );
    config.insert((bus, device, function, 0x08), class_code << 8);
    config.insert(
        (bus, device, function, 0x0c),
        ((if multifunction { 0x80u32 } else { 0 }) << 16) | ((function as u32) << 16),
    );
}

#[test]
fn bounded_enumeration_obeys_multifunction_and_visits_bus_255() {
    let mut config = HashMap::new();
    add_function(&mut config, 0, 1, 0, 0x1234, 0x0001, 0x060000, false);
    // A populated function 1 must be ignored when function 0 does not advertise
    // a multifunction header.
    add_function(&mut config, 0, 1, 1, 0x1234, 0x0002, 0x020000, false);
    add_function(&mut config, 0, 2, 0, 0x8086, 0x100e, 0x020000, true);
    add_function(&mut config, 0, 2, 3, 0x8086, 0x100f, 0x020000, false);
    add_function(&mut config, 0, 2, 7, 0x8086, 0x10d3, 0x020000, false);
    add_function(&mut config, 255, 31, 0, 0xabcd, 0x9876, 0x010601, false);

    let mut found = Vec::new();
    let count = pci::enumerate(
        |address, register| {
            config
                .get(&(address.bus, address.device, address.function, register))
                .copied()
                .unwrap_or(u32::MAX)
        },
        |device| found.push(device),
    );
    assert_eq!(count, 5);
    assert_eq!(found.len(), 5);
    assert!(found.iter().any(|d| d.address
        == PciAddress {
            bus: 0,
            device: 2,
            function: 3
        }));
    assert!(found.iter().any(|d| d.address
        == PciAddress {
            bus: 0,
            device: 2,
            function: 7
        }));
    assert!(found.iter().any(|d| d.address
        == PciAddress {
            bus: 255,
            device: 31,
            function: 0
        }));
    assert!(!found.iter().any(|d| d.address
        == PciAddress {
            bus: 0,
            device: 1,
            function: 1
        }));
    let e1000 = found
        .iter()
        .find(|d| d.vendor_id == 0x8086 && d.device_id == 0x100e)
        .unwrap();
    assert_eq!(e1000.class_code, pci::ETHERNET_CLASS_CODE);
}

fn frame(length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    if length >= network::ETHERNET_HEADER_BYTES {
        bytes[..6].copy_from_slice(&[0x52, 0x54, 0, 1, 2, 3]);
        bytes[6..12].copy_from_slice(&[0x52, 0x54, 0, 4, 5, 6]);
        bytes[12..14].copy_from_slice(&0x88b5u16.to_be_bytes());
    }
    bytes
}

#[test]
fn ethernet_header_validates_truncation_mtu_and_destination_capacity() {
    assert_eq!(
        network::parse_ethernet_header(&[]),
        Err(network::FrameError::TruncatedHeader)
    );
    assert_eq!(
        network::parse_ethernet_header(&frame(13)),
        Err(network::FrameError::TruncatedHeader)
    );
    let minimum_header_only = frame(network::ETHERNET_HEADER_BYTES);
    let header = network::parse_ethernet_header(&minimum_header_only).unwrap();
    assert_eq!(header.destination, [0x52, 0x54, 0, 1, 2, 3]);
    assert_eq!(header.source, [0x52, 0x54, 0, 4, 5, 6]);
    assert_eq!(header.ether_type, 0x88b5);
    assert!(network::parse_ethernet_header(&frame(network::MAX_ETHERNET_FRAME_BYTES)).is_ok());
    assert_eq!(
        network::parse_ethernet_header(&frame(network::MAX_ETHERNET_FRAME_BYTES + 1)),
        Err(network::FrameError::Oversize)
    );

    let input = frame(1514);
    let mut short_output = vec![0xa5; 1513];
    assert_eq!(
        network::copy_ethernet_frame(&input, &mut short_output),
        Err(network::FrameError::DestinationBufferTooSmall)
    );
    assert!(short_output.iter().all(|byte| *byte == 0xa5));
    let mut output = vec![0u8; 1514];
    assert_eq!(network::copy_ethernet_frame(&input, &mut output), Ok(1514));
    assert_eq!(output, input);
}

#[test]
fn tx_ring_rejects_zero_capacity_full_invalid_and_duplicate_completion() {
    let mut empty: network::TxRingState<0> = network::TxRingState::new();
    assert_eq!(empty.next_index(), None);
    assert_eq!(empty.reserve(), Err(network::RingError::ZeroCapacity));
    assert_eq!(empty.complete(0), Err(network::RingError::ZeroCapacity));

    let mut ring = network::TxRingState::<8>::new();
    for index in 0..8 {
        assert_eq!(ring.reserve(), Ok(index));
        assert_eq!(ring.is_busy(index), Ok(true));
    }
    assert_eq!(ring.next_index(), Some(0));
    assert_eq!(ring.reserve(), Err(network::RingError::Full));
    assert_eq!(ring.complete(8), Err(network::RingError::IndexOutOfRange));
    assert_eq!(ring.complete(3), Ok(()));
    assert_eq!(ring.complete(3), Err(network::RingError::NotInFlight));
    assert_eq!(ring.reserve(), Err(network::RingError::Full));
    assert_eq!(ring.complete(0), Ok(()));
    assert_eq!(ring.reserve(), Ok(0));
    assert_eq!(ring.complete(0), Ok(()));
    assert_eq!(ring.next_index(), Some(1));
}

#[test]
fn tx_ring_wraps_repeatedly_without_losing_ownership() {
    let mut ring = network::TxRingState::<3>::new();
    for expected in [0, 1, 2, 0, 1, 2, 0] {
        let index = ring.reserve().unwrap();
        assert_eq!(index, expected);
        ring.complete(index).unwrap();
    }
    assert_eq!(ring.next_index(), Some(1));
}

#[allow(dead_code)]
fn _device_type_remains_plain_data(_: PciDevice) {}

fn valid_icmp(kind: u8, identifier: u16, sequence: u16, payload: &[u8]) -> Vec<u8> {
    let mut icmp = vec![0u8; network::ICMP_HEADER_BYTES + payload.len()];
    icmp[0] = kind;
    icmp[4..6].copy_from_slice(&identifier.to_be_bytes());
    icmp[6..8].copy_from_slice(&sequence.to_be_bytes());
    icmp[8..].copy_from_slice(payload);
    let checksum = network::internet_checksum(&icmp);
    icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
    icmp
}

fn valid_udp(
    source: [u8; 4],
    destination: [u8; 4],
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let length = network::UDP_HEADER_BYTES + payload.len();
    let mut udp = vec![0u8; length];
    udp[0..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&(length as u16).to_be_bytes());
    udp[network::UDP_HEADER_BYTES..].copy_from_slice(payload);
    let checksum = network::udp_checksum(source, destination, &udp);
    udp[6..8].copy_from_slice(&(if checksum == 0 { 0xffff } else { checksum }).to_be_bytes());
    udp
}

fn valid_ipv4(source: [u8; 4], destination: [u8; 4], protocol: u8, payload: &[u8]) -> Vec<u8> {
    let total = network::IPV4_HEADER_BYTES + payload.len();
    let mut packet = vec![0u8; total];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&7u16.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&source);
    packet[16..20].copy_from_slice(&destination);
    let checksum = network::internet_checksum(&packet[..network::IPV4_HEADER_BYTES]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet[network::IPV4_HEADER_BYTES..].copy_from_slice(payload);
    packet
}

fn ethernet_frame(destination: [u8; 6], source: [u8; 6], ether_type: u16, body: &[u8]) -> Vec<u8> {
    let length =
        (network::ETHERNET_HEADER_BYTES + body.len()).max(network::MIN_ETHERNET_FRAME_BYTES);
    let mut frame = vec![0u8; length];
    frame[..6].copy_from_slice(&destination);
    frame[6..12].copy_from_slice(&source);
    frame[12..14].copy_from_slice(&ether_type.to_be_bytes());
    frame[14..14 + body.len()].copy_from_slice(body);
    frame
}

fn valid_arp(
    operation: u16,
    sender_mac: [u8; 6],
    sender_ip: [u8; 4],
    target_mac: [u8; 6],
    target_ip: [u8; 4],
) -> Vec<u8> {
    let mut body = vec![0u8; network::ARP_PACKET_BYTES];
    body[0..2].copy_from_slice(&1u16.to_be_bytes());
    body[2..4].copy_from_slice(&network::ETHERNET_TYPE_IPV4.to_be_bytes());
    body[4] = 6;
    body[5] = 4;
    body[6..8].copy_from_slice(&operation.to_be_bytes());
    body[8..14].copy_from_slice(&sender_mac);
    body[14..18].copy_from_slice(&sender_ip);
    body[18..24].copy_from_slice(&target_mac);
    body[24..28].copy_from_slice(&target_ip);
    ethernet_frame(
        if operation == 1 {
            network::BROADCAST_MAC
        } else {
            target_mac
        },
        sender_mac,
        network::ETHERNET_TYPE_ARP,
        &body,
    )
}

#[test]
fn ipv4_parser_checks_version_ihl_total_length_checksum_and_fragments() {
    let packet = valid_ipv4([192, 0, 2, 1], [192, 0, 2, 2], 1, &[1, 2, 3]);
    let parsed = network::parse_ipv4_packet(&packet).unwrap();
    assert_eq!(parsed.source, [192, 0, 2, 1]);
    assert_eq!(parsed.destination, [192, 0, 2, 2]);
    assert_eq!(parsed.payload, &[1, 2, 3]);
    assert_eq!(network::internet_checksum(&packet[..20]), 0);
    assert_eq!(
        network::parse_ipv4_packet(&packet[..19]),
        Err(network::ProtocolError::Ipv4Truncated)
    );
    let mut bad = packet.clone();
    bad[0] = 0x65;
    assert_eq!(
        network::parse_ipv4_packet(&bad),
        Err(network::ProtocolError::Ipv4InvalidVersion)
    );
    bad = packet.clone();
    bad[0] = 0x44;
    assert_eq!(
        network::parse_ipv4_packet(&bad),
        Err(network::ProtocolError::Ipv4InvalidHeaderLength)
    );
    bad = packet.clone();
    bad[2..4].copy_from_slice(&19u16.to_be_bytes());
    assert_eq!(
        network::parse_ipv4_packet(&bad),
        Err(network::ProtocolError::Ipv4InvalidTotalLength)
    );
    bad = packet.clone();
    bad[2..4].copy_from_slice(&99u16.to_be_bytes());
    assert_eq!(
        network::parse_ipv4_packet(&bad),
        Err(network::ProtocolError::Ipv4InvalidTotalLength)
    );
    bad = packet.clone();
    bad[8] ^= 1;
    assert_eq!(
        network::parse_ipv4_packet(&bad),
        Err(network::ProtocolError::Ipv4HeaderChecksum)
    );
    bad = packet.clone();
    bad[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    bad[10..12].fill(0);
    let checksum = network::internet_checksum(&bad[..20]);
    bad[10..12].copy_from_slice(&checksum.to_be_bytes());
    assert_eq!(
        network::parse_ipv4_packet(&bad),
        Err(network::ProtocolError::Ipv4FragmentsUnsupported)
    );
}

#[test]
fn icmp_parser_checks_short_and_corrupt_messages_including_odd_payloads() {
    let good = valid_icmp(8, 0x1234, 9, &[0xa1, 0xb2, 0xc3]);
    let parsed = network::parse_icmp_packet(&good).unwrap();
    assert_eq!(
        (parsed.kind, parsed.code, parsed.identifier, parsed.sequence),
        (8, 0, 0x1234, 9)
    );
    assert_eq!(parsed.payload, &[0xa1, 0xb2, 0xc3]);
    assert_eq!(network::internet_checksum(&good), 0);
    assert_eq!(
        network::parse_icmp_packet(&good[..7]),
        Err(network::ProtocolError::IcmpTruncated)
    );
    let mut bad = good;
    bad[8] ^= 0x80;
    assert_eq!(
        network::parse_icmp_packet(&bad),
        Err(network::ProtocolError::IcmpChecksum)
    );
}

#[test]
fn udp_parser_checks_ports_lengths_and_pseudo_header_checksum() {
    let source = [192, 0, 2, 1];
    let destination = [192, 0, 2, 2];
    let good = valid_udp(source, destination, 12000, 9000, b"odd-bytes!");
    let parsed = network::parse_udp_packet(source, destination, &good).unwrap();
    assert_eq!((parsed.source_port, parsed.destination_port), (12000, 9000));
    assert_eq!(parsed.payload, b"odd-bytes!");
    assert_eq!(&good[6..8], &[0x0c, 0x2c]);
    assert_eq!(network::udp_checksum(source, destination, &good), 0);

    assert_eq!(
        network::parse_udp_packet(source, destination, &good[..7]),
        Err(network::ProtocolError::UdpTruncated)
    );
    let mut bad = good.clone();
    bad[4..6].copy_from_slice(&7u16.to_be_bytes());
    assert_eq!(
        network::parse_udp_packet(source, destination, &bad),
        Err(network::ProtocolError::UdpInvalidLength)
    );
    bad = good.clone();
    bad[4..6].copy_from_slice(&((good.len() + 1) as u16).to_be_bytes());
    assert_eq!(
        network::parse_udp_packet(source, destination, &bad),
        Err(network::ProtocolError::UdpInvalidLength)
    );
    bad = good.clone();
    bad[8] ^= 0x40;
    assert_eq!(
        network::parse_udp_packet(source, destination, &bad),
        Err(network::ProtocolError::UdpChecksum)
    );
    assert_eq!(
        network::parse_udp_packet(source, [192, 0, 2, 3], &good),
        Err(network::ProtocolError::UdpChecksum)
    );

    let mut checksum_omitted = good;
    checksum_omitted[6..8].fill(0);
    assert!(network::parse_udp_packet(source, destination, &checksum_omitted).is_ok());
}

#[test]
fn udp_datagram_round_trip_validates_ip_udp_checksums_and_ingress_classification() {
    let local_mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let peer_mac = [0x52, 0x54, 0, 0x12, 0x34, 2];
    let local_ip = [192, 0, 2, 1];
    let peer_ip = [192, 0, 2, 2];
    let mut local = network::NetworkStack::new(local_mac, local_ip);
    let mut peer = network::NetworkStack::new(peer_mac, peer_ip);
    let mut output = vec![0u8; network::MAX_ETHERNET_FRAME_BYTES];
    assert_eq!(
        local.build_udp_datagram(peer_ip, 12000, 9000, b"hello UDP", &mut output),
        Err(network::ProtocolError::ArpCacheMiss)
    );
    let request = valid_arp(1, peer_mac, peer_ip, [0; 6], local_ip);
    local.process_frame(&request, &mut output).unwrap();

    let length = local
        .build_udp_datagram(peer_ip, 12000, 9000, b"hello UDP", &mut output)
        .unwrap();
    let frame = output[..length].to_vec();
    let ethernet = network::parse_ethernet_header(&frame).unwrap();
    assert_eq!(
        (ethernet.destination, ethernet.source),
        (peer_mac, local_mac)
    );
    let ip = network::parse_ipv4_packet(&frame[network::ETHERNET_HEADER_BYTES..]).unwrap();
    assert_eq!(
        (ip.source, ip.destination, ip.protocol),
        (local_ip, peer_ip, 17)
    );
    assert_eq!(network::internet_checksum(&frame[14..34]), 0);
    let udp = network::parse_udp_packet(ip.source, ip.destination, ip.payload).unwrap();
    assert_eq!((udp.source_port, udp.destination_port), (12000, 9000));
    assert_eq!(udp.payload, b"hello UDP");

    let outcome = peer.process_frame(&frame, &mut output).unwrap();
    assert_eq!(outcome.kind, network::FrameKind::UdpDatagram);
    assert_eq!(outcome.response_len, None);
    let mut malformed = frame.clone();
    malformed[14 + network::IPV4_HEADER_BYTES + network::UDP_HEADER_BYTES] ^= 1;
    assert_eq!(
        peer.process_frame(&malformed, &mut output),
        Err(network::ProtocolError::UdpChecksum)
    );
    malformed = frame;
    malformed[14 + network::IPV4_HEADER_BYTES + 4..14 + network::IPV4_HEADER_BYTES + 6]
        .copy_from_slice(&7u16.to_be_bytes());
    assert_eq!(
        peer.process_frame(&malformed, &mut output),
        Err(network::ProtocolError::UdpInvalidLength)
    );
}

#[test]
fn udp_egress_enforces_mtu_and_output_buffer_bounds() {
    let local_mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let peer_mac = [0x52, 0x54, 0, 0x12, 0x34, 2];
    let local_ip = [192, 0, 2, 1];
    let peer_ip = [192, 0, 2, 2];
    let mut stack = network::NetworkStack::new(local_mac, local_ip);
    let mut output = vec![0u8; network::MAX_ETHERNET_FRAME_BYTES];
    let arp = valid_arp(1, peer_mac, peer_ip, [0; 6], local_ip);
    stack.process_frame(&arp, &mut output).unwrap();
    let max_payload = vec![0x5a; network::MAX_UDP_PAYLOAD_BYTES];
    let length = stack
        .build_udp_datagram(peer_ip, 1, 2, &max_payload, &mut output)
        .unwrap();
    assert_eq!(length, network::MAX_ETHERNET_FRAME_BYTES);
    assert!(network::parse_ipv4_packet(&output[14..]).is_ok());
    assert_eq!(
        stack.build_udp_datagram(
            peer_ip,
            1,
            2,
            &[0; network::MAX_UDP_PAYLOAD_BYTES + 1],
            &mut output,
        ),
        Err(network::ProtocolError::PayloadTooLarge)
    );
    let mut short = [0xa5; network::MIN_ETHERNET_FRAME_BYTES - 1];
    assert_eq!(
        stack.build_udp_datagram(peer_ip, 1, 2, b"tiny", &mut short),
        Err(network::ProtocolError::OutputBufferTooSmall)
    );
    assert!(short.iter().all(|byte| *byte == 0xa5));
}

#[test]
fn arp_parser_rejects_truncation_and_invalid_fields() {
    let valid = valid_arp(
        1,
        [0x52, 0x54, 0, 1, 2, 3],
        [192, 0, 2, 3],
        [0; 6],
        [192, 0, 2, 1],
    );
    assert!(network::parse_arp_packet(&valid[14..]).is_ok());
    assert_eq!(
        network::parse_arp_packet(&valid[14..20]),
        Err(network::ProtocolError::ArpTruncated)
    );
    let mut bad = valid[14..].to_vec();
    bad[1] = 2;
    assert_eq!(
        network::parse_arp_packet(&bad),
        Err(network::ProtocolError::ArpUnsupportedHardware)
    );
    bad = valid[14..].to_vec();
    bad[3] = 0x86;
    assert_eq!(
        network::parse_arp_packet(&bad),
        Err(network::ProtocolError::ArpUnsupportedProtocol)
    );
    bad = valid[14..].to_vec();
    bad[4] = 5;
    assert_eq!(
        network::parse_arp_packet(&bad),
        Err(network::ProtocolError::ArpInvalidAddressLengths)
    );
    bad = valid[14..].to_vec();
    bad[7] = 3;
    assert_eq!(
        network::parse_arp_packet(&bad),
        Err(network::ProtocolError::ArpUnsupportedOperation)
    );
}

#[test]
fn arp_cache_is_fixed_capacity_and_replaces_entries_round_robin() {
    let local_mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let local_ip = [192, 0, 2, 1];
    let mut stack = network::NetworkStack::new(local_mac, local_ip);
    let mut output = vec![0u8; network::MAX_ETHERNET_FRAME_BYTES];
    for index in 2..=(network::ARP_CACHE_CAPACITY as u8 + 1) {
        let ip = [192, 0, 2, index];
        let mac = [0x52, 0x54, 0, 0, 0, index];
        let frame = valid_arp(1, mac, ip, [0; 6], local_ip);
        stack.process_frame(&frame, &mut output).unwrap();
    }
    assert_eq!(stack.arp_cache_len(), network::ARP_CACHE_CAPACITY);
    assert_eq!(
        stack.arp_lookup([192, 0, 2, 2]),
        Some([0x52, 0x54, 0, 0, 0, 2])
    );
    let ip = [192, 0, 2, 99];
    let mac = [0x52, 0x54, 0, 0, 0, 99];
    let frame = valid_arp(1, mac, ip, [0; 6], local_ip);
    stack.process_frame(&frame, &mut output).unwrap();
    assert_eq!(stack.arp_cache_len(), network::ARP_CACHE_CAPACITY);
    assert_eq!(stack.arp_lookup([192, 0, 2, 2]), None);
    assert_eq!(stack.arp_lookup(ip), Some(mac));
}

#[test]
fn static_arp_and_icmp_echo_round_trip_validates_checksums_and_payload() {
    let local_mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let peer_mac = [0x52, 0x54, 0, 0x12, 0x34, 2];
    let local_ip = [192, 0, 2, 1];
    let peer_ip = [192, 0, 2, 2];
    let mut local = network::NetworkStack::new(local_mac, local_ip);
    let mut output = vec![0u8; network::MAX_ETHERNET_FRAME_BYTES];
    assert_eq!(
        local.build_echo_request(peer_ip, 0x77, 3, b"pre-arp", &mut output),
        Err(network::ProtocolError::ArpCacheMiss)
    );
    let request = valid_arp(1, peer_mac, peer_ip, [0; 6], local_ip);
    let outcome = local.process_frame(&request, &mut output).unwrap();
    assert_eq!(outcome.kind, network::FrameKind::ArpRequest);
    let arp_reply = output[..outcome.response_len.unwrap()].to_vec();
    let ethernet = network::parse_ethernet_header(&arp_reply).unwrap();
    assert_eq!(
        (ethernet.destination, ethernet.source, ethernet.ether_type),
        (peer_mac, local_mac, network::ETHERNET_TYPE_ARP)
    );
    let arp = network::parse_arp_packet(&arp_reply[14..]).unwrap();
    assert_eq!(
        (arp.operation, arp.sender_ip, arp.target_ip),
        (2, local_ip, peer_ip)
    );
    assert_eq!(local.arp_lookup(peer_ip), Some(peer_mac));

    let payload = b"Northstar ICMP payload / checksum";
    let request_len = local
        .build_echo_request(peer_ip, 0x77, 3, payload, &mut output)
        .unwrap();
    let echo_request = output[..request_len].to_vec();
    let ip = network::parse_ipv4_packet(&echo_request[14..]).unwrap();
    assert_eq!(network::internet_checksum(&echo_request[14..34]), 0);
    let icmp = network::parse_icmp_packet(ip.payload).unwrap();
    assert_eq!(network::internet_checksum(ip.payload), 0);
    assert_eq!(
        (icmp.kind, icmp.identifier, icmp.sequence, icmp.payload),
        (8, 0x77, 3, payload.as_slice())
    );
    let mut peer = network::NetworkStack::new(peer_mac, peer_ip);
    let outcome = peer.process_frame(&echo_request, &mut output).unwrap();
    assert_eq!(outcome.kind, network::FrameKind::IcmpEchoRequest);
    let echo_reply = output[..outcome.response_len.unwrap()].to_vec();
    let ethernet = network::parse_ethernet_header(&echo_reply).unwrap();
    assert_eq!(
        (ethernet.destination, ethernet.source),
        (local_mac, peer_mac)
    );
    let ip = network::parse_ipv4_packet(&echo_reply[14..]).unwrap();
    assert_eq!(
        (ip.source, ip.destination, ip.protocol),
        (peer_ip, local_ip, 1)
    );
    assert_eq!(network::internet_checksum(&echo_reply[14..34]), 0);
    let icmp = network::parse_icmp_packet(ip.payload).unwrap();
    assert_eq!(network::internet_checksum(ip.payload), 0);
    assert_eq!(
        (icmp.kind, icmp.code, icmp.identifier, icmp.sequence),
        (0, 0, 0x77, 3)
    );
    assert_eq!(icmp.payload, payload);
    assert_eq!(
        local.process_frame(&echo_reply, &mut output).unwrap().kind,
        network::FrameKind::IcmpEchoReply
    );
}

#[test]
fn process_frame_rejects_mismatched_arp_source_and_invalid_icmp_checksum() {
    let local_mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let peer_mac = [0x52, 0x54, 0, 0x12, 0x34, 2];
    let local_ip = [192, 0, 2, 1];
    let peer_ip = [192, 0, 2, 2];
    let mut stack = network::NetworkStack::new(local_mac, local_ip);
    let mut output = vec![0u8; network::MAX_ETHERNET_FRAME_BYTES];
    let mut arp = valid_arp(1, peer_mac, peer_ip, [0; 6], local_ip);
    arp[6] ^= 2;
    assert_eq!(
        stack.process_frame(&arp, &mut output),
        Err(network::ProtocolError::ArpInvalidSourceMac)
    );
    let mut icmp = valid_icmp(8, 1, 2, b"bad");
    icmp[8] ^= 1;
    let ip = valid_ipv4(peer_ip, local_ip, 1, &icmp);
    let frame = ethernet_frame(local_mac, peer_mac, network::ETHERNET_TYPE_IPV4, &ip);
    assert_eq!(
        stack.process_frame(&frame, &mut output),
        Err(network::ProtocolError::IcmpChecksum)
    );
}

#[test]
fn ipv4_and_ethernet_egress_reject_oversize_and_short_output_buffers() {
    let mut oversized = vec![0u8; network::ETHERNET_MTU + 1];
    oversized[0] = 0x45;
    oversized[2..4].copy_from_slice(&((network::ETHERNET_MTU + 1) as u16).to_be_bytes());
    oversized[8] = 64;
    oversized[9] = 1;
    let checksum = network::internet_checksum(&oversized[..network::IPV4_HEADER_BYTES]);
    oversized[10..12].copy_from_slice(&checksum.to_be_bytes());
    assert_eq!(
        network::parse_ipv4_packet(&oversized),
        Err(network::ProtocolError::Ipv4InvalidTotalLength)
    );

    let local_mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let peer_mac = [0x52, 0x54, 0, 0x12, 0x34, 2];
    let local_ip = [192, 0, 2, 1];
    let peer_ip = [192, 0, 2, 2];
    let mut stack = network::NetworkStack::new(local_mac, local_ip);
    let mut short = [0xa5; network::MIN_ETHERNET_FRAME_BYTES - 1];
    assert_eq!(
        stack.build_arp_request(peer_ip, &mut short),
        Err(network::ProtocolError::OutputBufferTooSmall)
    );
    let mut output = vec![0u8; network::MAX_ETHERNET_FRAME_BYTES];
    let request = valid_arp(1, peer_mac, peer_ip, [0; 6], local_ip);
    stack.process_frame(&request, &mut output).unwrap();
    assert_eq!(
        stack.build_echo_request(peer_ip, 1, 1, b"small", &mut short),
        Err(network::ProtocolError::OutputBufferTooSmall)
    );
    let too_large_payload =
        vec![
            0u8;
            network::ETHERNET_MTU - network::IPV4_HEADER_BYTES - network::ICMP_HEADER_BYTES + 1
        ];
    assert_eq!(
        stack.build_echo_request(peer_ip, 1, 1, &too_large_payload, &mut output),
        Err(network::ProtocolError::PayloadTooLarge)
    );
}
