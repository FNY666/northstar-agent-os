#[path = "../src/dhcp.rs"]
mod dhcp;
#[path = "../src/dns.rs"]
mod dns;
#[path = "../src/ipv4_fragment.rs"]
mod ipv4_fragment;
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
    valid_ipv4_with_options(source, destination, protocol, &[], payload)
}

fn valid_ipv4_with_options(
    source: [u8; 4],
    destination: [u8; 4],
    protocol: u8,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    assert!(options.len() <= 40 && options.len() % 4 == 0);
    let header_length = network::IPV4_HEADER_BYTES + options.len();
    let total = header_length + payload.len();
    let mut packet = vec![0u8; total];
    packet[0] = 0x40 | (header_length / 4) as u8;
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&7u16.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&source);
    packet[16..20].copy_from_slice(&destination);
    packet[network::IPV4_HEADER_BYTES..header_length].copy_from_slice(options);
    let checksum = network::internet_checksum(&packet[..header_length]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet[header_length..].copy_from_slice(payload);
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

fn clear_ipv4_df(packet: &mut [u8]) {
    packet[6..8].fill(0);
    packet[10..12].fill(0);
    let header_length = ((packet[0] & 0x0f) as usize) * 4;
    let checksum = network::internet_checksum(&packet[..header_length]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
}

fn fragment_ipv4_datagram(
    packet: &[u8],
    destination_mac: [u8; 6],
    source_mac: [u8; 6],
) -> Vec<Vec<u8>> {
    let mut fragmenter = network::Ipv4Fragmenter::new(packet).unwrap();
    let mut fragment = [0u8; network::ETHERNET_MTU];
    let mut frames = Vec::new();
    while let Some(length) = fragmenter.next_fragment(&mut fragment).unwrap() {
        frames.push(ethernet_frame(
            destination_mac,
            source_mac,
            network::ETHERNET_TYPE_IPV4,
            &fragment[..length],
        ));
    }
    frames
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
fn ipv4_fragmenter_emits_mtu_bounded_fragments_with_valid_offsets_and_checksums() {
    let payload: Vec<u8> = (0..4_097)
        .map(|index| (index as u8).wrapping_mul(17))
        .collect();
    let mut datagram = valid_ipv4([192, 0, 2, 1], [192, 0, 2, 2], 99, &payload);
    clear_ipv4_df(&mut datagram);
    datagram[4..6].copy_from_slice(&0x4a31u16.to_be_bytes());
    datagram[10..12].fill(0);
    let checksum = network::internet_checksum(&datagram[..network::IPV4_HEADER_BYTES]);
    datagram[10..12].copy_from_slice(&checksum.to_be_bytes());

    let fragments = fragment_ipv4_datagram(
        &datagram,
        [0x52, 0x54, 0, 0x12, 0x34, 2],
        [0x52, 0x54, 0, 0x12, 0x34, 1],
    );
    assert!(fragments.len() >= 3);
    let mut reconstructed = vec![0u8; payload.len()];
    let mut covered = vec![false; payload.len()];
    for (index, frame) in fragments.iter().enumerate() {
        assert!(frame.len() <= network::MAX_ETHERNET_FRAME_BYTES);
        let ip = &frame[network::ETHERNET_HEADER_BYTES..];
        let header_length = ((ip[0] & 0x0f) as usize) * 4;
        let total_length = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        let flags_offset = u16::from_be_bytes([ip[6], ip[7]]);
        assert_eq!(network::internet_checksum(&ip[..header_length]), 0);
        assert_eq!(u16::from_be_bytes([ip[4], ip[5]]), 0x4a31);
        assert_eq!(flags_offset & 0x8000, 0);
        assert_eq!(flags_offset & 0x4000, 0);
        assert_eq!(flags_offset & 0x2000 != 0, index + 1 != fragments.len());
        let offset = (flags_offset as usize & 0x1fff) * 8;
        let bytes = total_length - header_length;
        if index + 1 != fragments.len() {
            assert_eq!(bytes % 8, 0);
        }
        assert!(offset + bytes <= payload.len());
        reconstructed[offset..offset + bytes].copy_from_slice(&ip[header_length..total_length]);
        covered[offset..offset + bytes].fill(true);
    }
    assert!(covered.iter().all(|byte| *byte));
    assert_eq!(reconstructed, payload);

    let small = valid_ipv4([192, 0, 2, 1], [192, 0, 2, 2], 99, &[7; 100]);
    let mut fragmenter = network::Ipv4Fragmenter::new(&small).unwrap();
    let mut output = [0u8; network::ETHERNET_MTU];
    assert_eq!(
        fragmenter.next_fragment(&mut output).unwrap(),
        Some(small.len())
    );
    assert_eq!(&output[..small.len()], small);
    assert_eq!(fragmenter.next_fragment(&mut output).unwrap(), None);
}

#[test]
fn ipv4_reassembler_waits_for_all_out_of_order_fragments_before_udp_delivery() {
    let local_mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let peer_mac = [0x52, 0x54, 0, 0x12, 0x34, 2];
    let local_ip = [192, 0, 2, 1];
    let peer_ip = [192, 0, 2, 2];
    let payload: Vec<u8> = (0..4_096)
        .map(|index| (index as u8).wrapping_mul(29))
        .collect();
    let udp = valid_udp(peer_ip, local_ip, 45_000, 9000, &payload);
    let mut datagram = valid_ipv4(peer_ip, local_ip, 17, &udp);
    clear_ipv4_df(&mut datagram);
    let fragments = fragment_ipv4_datagram(&datagram, local_mac, peer_mac);
    assert!(fragments.len() >= 3);

    let mut reassembler = network::Ipv4Reassembler::new();
    let mut complete = None;
    for (arrival, index) in (0..fragments.len()).rev().enumerate() {
        let outcome = reassembler.ingest(
            &fragments[index],
            100 + arrival as u64,
            local_mac,
            local_ip,
            [192, 0, 2, 255],
        );
        if index == 0 {
            assert!(matches!(
                outcome,
                network::Ipv4ReassemblyOutcome::Complete(_)
            ));
            complete = match outcome {
                network::Ipv4ReassemblyOutcome::Complete(context) => Some(context),
                _ => unreachable!(),
            };
        } else {
            assert_eq!(outcome, network::Ipv4ReassemblyOutcome::Pending);
            assert_eq!(
                network::parse_ipv4_packet(&fragments[index][14..]),
                Err(network::ProtocolError::Ipv4FragmentsUnsupported)
            );
        }
    }
    assert_eq!(reassembler.active_contexts(), 1);
    let mut assembled_frame = vec![0u8; network::MAX_IPV4_ETHERNET_FRAME_BYTES];
    let length = reassembler
        .finish_into(complete.unwrap(), &mut assembled_frame)
        .unwrap();
    assert_eq!(reassembler.active_contexts(), 0);
    let ethernet = network::parse_ethernet_header_reassembled(&assembled_frame[..length]).unwrap();
    assert_eq!(
        (ethernet.destination, ethernet.source),
        (local_mac, peer_mac)
    );
    let ip = network::parse_ipv4_packet(&assembled_frame[14..length]).unwrap();
    assert_eq!(
        (ip.source, ip.destination, ip.protocol),
        (peer_ip, local_ip, 17)
    );
    assert_eq!(network::internet_checksum(&assembled_frame[14..34]), 0);
    let received = network::parse_udp_packet(ip.source, ip.destination, ip.payload).unwrap();
    assert_eq!(
        (received.source_port, received.destination_port),
        (45_000, 9000)
    );
    assert_eq!(received.payload, payload);
}

#[test]
fn ipv4_reassembler_rejects_overlaps_conflicts_nonlocal_fragments_and_expires_contexts() {
    let local_mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let peer_mac = [0x52, 0x54, 0, 0x12, 0x34, 2];
    let local_ip = [192, 0, 2, 1];
    let peer_ip = [192, 0, 2, 2];
    let mut datagram = valid_ipv4(peer_ip, local_ip, 99, &[0x33; 3_000]);
    clear_ipv4_df(&mut datagram);
    let fragments = fragment_ipv4_datagram(&datagram, local_mac, peer_mac);
    let mut reassembler = network::Ipv4Reassembler::new();

    assert_eq!(
        reassembler.ingest(
            &fragments[0],
            10,
            local_mac,
            [192, 0, 2, 99],
            [192, 0, 2, 255]
        ),
        network::Ipv4ReassemblyOutcome::Dropped(
            network::Ipv4ReassemblyDropReason::NonLocalDestination
        )
    );
    assert_eq!(reassembler.active_contexts(), 0);
    assert_eq!(
        reassembler.ingest(&fragments[0], 11, local_mac, local_ip, [192, 0, 2, 255]),
        network::Ipv4ReassemblyOutcome::Pending
    );
    assert_eq!(
        reassembler.ingest(&fragments[0], 12, local_mac, local_ip, [192, 0, 2, 255]),
        network::Ipv4ReassemblyOutcome::Dropped(network::Ipv4ReassemblyDropReason::Overlap)
    );
    assert_eq!(reassembler.active_contexts(), 0);

    assert_eq!(
        reassembler.ingest(&fragments[0], 100, local_mac, local_ip, [192, 0, 2, 255]),
        network::Ipv4ReassemblyOutcome::Pending
    );
    reassembler.expire(100 + network::IPV4_REASSEMBLY_TIMEOUT_TICKS - 1);
    assert_eq!(reassembler.active_contexts(), 1);
    reassembler.expire(100 + network::IPV4_REASSEMBLY_TIMEOUT_TICKS);
    assert_eq!(reassembler.active_contexts(), 0);

    let final_fragment = fragments.last().unwrap();
    assert_eq!(
        reassembler.ingest(final_fragment, 500, local_mac, local_ip, [192, 0, 2, 255]),
        network::Ipv4ReassemblyOutcome::Pending
    );
    let mut conflicting_final = final_fragment.clone();
    let ip = &mut conflicting_final[14..];
    let header_length = ((ip[0] & 0x0f) as usize) * 4;
    let total_length = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let shortened = total_length - 8;
    ip[2..4].copy_from_slice(&(shortened as u16).to_be_bytes());
    ip[10..12].fill(0);
    let checksum = network::internet_checksum(&ip[..header_length]);
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());
    conflicting_final.truncate(14 + shortened);
    assert_eq!(
        reassembler.ingest(
            &conflicting_final,
            501,
            local_mac,
            local_ip,
            [192, 0, 2, 255]
        ),
        network::Ipv4ReassemblyOutcome::Dropped(
            network::Ipv4ReassemblyDropReason::ConflictingFragments
        )
    );
    assert_eq!(reassembler.active_contexts(), 0);
}

#[test]
fn ipv4_reassembler_enforces_context_capacity_and_copied_option_rules() {
    let local_mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let peer_mac = [0x52, 0x54, 0, 0x12, 0x34, 2];
    let local_ip = [192, 0, 2, 1];
    let peer_ip = [192, 0, 2, 2];
    let mut reassembler = network::Ipv4Reassembler::new();
    for identification in 1..=network::IPV4_REASSEMBLY_CONTEXT_CAPACITY {
        let mut ip = valid_ipv4(peer_ip, local_ip, 99, &[identification as u8; 3_000]);
        clear_ipv4_df(&mut ip);
        ip[4..6].copy_from_slice(&(identification as u16).to_be_bytes());
        ip[10..12].fill(0);
        let checksum = network::internet_checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&checksum.to_be_bytes());
        let frame = fragment_ipv4_datagram(&ip, local_mac, peer_mac).remove(0);
        assert_eq!(
            reassembler.ingest(
                &frame,
                identification as u64,
                local_mac,
                local_ip,
                [192, 0, 2, 255]
            ),
            network::Ipv4ReassemblyOutcome::Pending
        );
    }
    assert_eq!(
        reassembler.active_contexts(),
        network::IPV4_REASSEMBLY_CONTEXT_CAPACITY
    );
    let mut ip = valid_ipv4(peer_ip, local_ip, 99, &[0x55; 3_000]);
    clear_ipv4_df(&mut ip);
    ip[4..6].copy_from_slice(&99u16.to_be_bytes());
    ip[10..12].fill(0);
    let checksum = network::internet_checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());
    let fifth = fragment_ipv4_datagram(&ip, local_mac, peer_mac).remove(0);
    assert_eq!(
        reassembler.ingest(&fifth, 99, local_mac, local_ip, [192, 0, 2, 255]),
        network::Ipv4ReassemblyOutcome::Pending
    );
    assert_eq!(
        reassembler.active_contexts(),
        network::IPV4_REASSEMBLY_CONTEXT_CAPACITY
    );

    let options = [0x82, 4, 0x12, 0x34, 0, 0, 0, 0];
    let mut option_packet =
        valid_ipv4_with_options(peer_ip, local_ip, 99, &options, &[0x77; 3_000]);
    clear_ipv4_df(&mut option_packet);
    let option_fragments = fragment_ipv4_datagram(&option_packet, local_mac, peer_mac);
    assert_eq!(((option_fragments[0][14] & 0x0f) as usize) * 4, 28);
    for frame in option_fragments.iter().skip(1) {
        let ip = &frame[14..];
        assert_eq!(((ip[0] & 0x0f) as usize) * 4, 24);
        assert_eq!(&ip[20..24], &[0x82, 4, 0x12, 0x34]);
        assert_eq!(network::internet_checksum(&ip[..24]), 0);
    }
    let mut option_reassembler = network::Ipv4Reassembler::new();
    assert_eq!(
        option_reassembler.ingest(
            &option_fragments[0],
            1,
            local_mac,
            local_ip,
            [192, 0, 2, 255]
        ),
        network::Ipv4ReassemblyOutcome::Pending
    );
    let mut invalid_later_option = option_fragments[1].clone();
    invalid_later_option[14 + 20] = 0x02;
    invalid_later_option[14 + 10..14 + 12].fill(0);
    let checksum = network::internet_checksum(&invalid_later_option[14..14 + 24]);
    invalid_later_option[14 + 10..14 + 12].copy_from_slice(&checksum.to_be_bytes());
    assert_eq!(
        option_reassembler.ingest(
            &invalid_later_option,
            2,
            local_mac,
            local_ip,
            [192, 0, 2, 255]
        ),
        network::Ipv4ReassemblyOutcome::Dropped(network::Ipv4ReassemblyDropReason::Malformed)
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
fn unsupported_local_ipv4_protocol_returns_rfc792_protocol_unreachable() {
    let local_mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let peer_mac = [0x52, 0x54, 0, 0x12, 0x34, 2];
    let local_ip = [192, 0, 2, 1];
    let peer_ip = [192, 0, 2, 2];
    let original_payload = b"first-eight-and-more";
    let original_ip =
        valid_ipv4_with_options(peer_ip, local_ip, 99, &[1, 1, 1, 1], original_payload);
    let incoming = ethernet_frame(
        local_mac,
        peer_mac,
        network::ETHERNET_TYPE_IPV4,
        &original_ip,
    );
    let mut stack = network::NetworkStack::new(local_mac, local_ip);
    let mut output = vec![0u8; network::MAX_ETHERNET_FRAME_BYTES];

    let outcome = stack.process_frame(&incoming, &mut output).unwrap();
    assert_eq!(outcome.kind, network::FrameKind::UnsupportedIpv4Protocol);
    let response_length = outcome
        .response_len
        .expect("eligible packet gets one ICMP reply");
    let response = output[..response_length].to_vec();
    let ethernet = network::parse_ethernet_header(&response).unwrap();
    assert_eq!(
        (ethernet.destination, ethernet.source, ethernet.ether_type),
        (peer_mac, local_mac, network::ETHERNET_TYPE_IPV4)
    );
    let outer_ip = network::parse_ipv4_packet(&response[network::ETHERNET_HEADER_BYTES..]).unwrap();
    assert_eq!(
        (
            outer_ip.source,
            outer_ip.destination,
            outer_ip.protocol,
            outer_ip.ttl
        ),
        (local_ip, peer_ip, 1, 64)
    );
    assert_eq!(
        network::internet_checksum(&response[network::ETHERNET_HEADER_BYTES..][..20]),
        0
    );
    let icmp = network::parse_icmp_packet(outer_ip.payload).unwrap();
    assert_eq!((icmp.kind, icmp.code), (3, 2));
    assert_eq!(network::internet_checksum(outer_ip.payload), 0);
    assert_eq!(&outer_ip.payload[4..8], &[0; 4]);
    assert_eq!(
        icmp.payload,
        &original_ip[..network::IPV4_HEADER_BYTES + 4 + 8]
    );
    assert_eq!(
        &icmp.payload[20..24],
        &[1, 1, 1, 1],
        "the quoted IPv4 options remain byte-for-byte unchanged"
    );
}

#[test]
fn protocol_unreachable_suppresses_for_invalid_broadcast_or_supported_traffic() {
    let local_mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let peer_mac = [0x52, 0x54, 0, 0x12, 0x34, 2];
    let local_ip = [192, 0, 2, 1];
    let peer_ip = [192, 0, 2, 2];
    let mut stack = network::NetworkStack::new(local_mac, local_ip);
    let mut output = vec![0u8; network::MAX_ETHERNET_FRAME_BYTES];

    let valid_unknown = valid_ipv4(peer_ip, local_ip, 99, b"unknown");
    let link_broadcast = ethernet_frame(
        network::BROADCAST_MAC,
        peer_mac,
        network::ETHERNET_TYPE_IPV4,
        &valid_unknown,
    );
    assert_eq!(
        stack
            .process_frame(&link_broadcast, &mut output)
            .unwrap()
            .response_len,
        None,
        "RFC 1122 forbids ICMP errors for link-layer broadcasts"
    );

    for invalid_source in [
        [0, 0, 0, 0],
        [127, 0, 0, 1],
        [192, 0, 2, 0],
        [192, 0, 2, 255],
        [224, 0, 0, 1],
        [240, 0, 0, 1],
    ] {
        let packet = valid_ipv4(invalid_source, local_ip, 99, b"unknown");
        let frame = ethernet_frame(local_mac, peer_mac, network::ETHERNET_TYPE_IPV4, &packet);
        let outcome = stack.process_frame(&frame, &mut output).unwrap();
        assert_eq!(outcome.kind, network::FrameKind::UnsupportedIpv4Protocol);
        assert_eq!(
            outcome.response_len, None,
            "invalid source {invalid_source:?}"
        );
    }

    let broadcast_ip = valid_ipv4(peer_ip, [255; 4], 99, b"unknown");
    let frame = ethernet_frame(
        network::BROADCAST_MAC,
        peer_mac,
        network::ETHERNET_TYPE_IPV4,
        &broadcast_ip,
    );
    assert_eq!(
        stack.process_frame(&frame, &mut output).unwrap().kind,
        network::FrameKind::Ignored
    );

    let multicast_ip = valid_ipv4(peer_ip, [224, 0, 0, 1], 99, b"unknown");
    let frame = ethernet_frame(
        local_mac,
        peer_mac,
        network::ETHERNET_TYPE_IPV4,
        &multicast_ip,
    );
    assert_eq!(
        stack.process_frame(&frame, &mut output).unwrap().kind,
        network::FrameKind::Ignored
    );

    let tcp = valid_ipv4(peer_ip, local_ip, 6, &[0; 20]);
    let frame = ethernet_frame(local_mac, peer_mac, network::ETHERNET_TYPE_IPV4, &tcp);
    let outcome = stack.process_frame(&frame, &mut output).unwrap();
    assert_eq!(outcome.kind, network::FrameKind::TcpSegment);
    assert_eq!(
        outcome.response_len, None,
        "TCP remains on its RST/service path"
    );

    let udp = valid_udp(peer_ip, local_ip, 12000, 9000, b"udp");
    let udp_ip = valid_ipv4(peer_ip, local_ip, 17, &udp);
    let frame = ethernet_frame(local_mac, peer_mac, network::ETHERNET_TYPE_IPV4, &udp_ip);
    let outcome = stack.process_frame(&frame, &mut output).unwrap();
    assert_eq!(outcome.kind, network::FrameKind::UdpDatagram);
    assert_eq!(outcome.response_len, None);

    let icmp_error = valid_ipv4(peer_ip, local_ip, 1, &valid_icmp(3, 0, 0, b"quote"));
    let frame = ethernet_frame(
        local_mac,
        peer_mac,
        network::ETHERNET_TYPE_IPV4,
        &icmp_error,
    );
    assert_eq!(
        stack.process_frame(&frame, &mut output).unwrap().kind,
        network::FrameKind::Ignored,
        "an incoming ICMP error is never answered with another error"
    );

    let mut fragmented = valid_unknown;
    fragmented[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    fragmented[10..12].fill(0);
    let checksum = network::internet_checksum(&fragmented[..network::IPV4_HEADER_BYTES]);
    fragmented[10..12].copy_from_slice(&checksum.to_be_bytes());
    let frame = ethernet_frame(
        local_mac,
        peer_mac,
        network::ETHERNET_TYPE_IPV4,
        &fragmented,
    );
    assert_eq!(
        stack.process_frame(&frame, &mut output),
        Err(network::ProtocolError::Ipv4FragmentsUnsupported)
    );
}

#[test]
fn protocol_unreachable_routes_to_validated_gateway_and_respects_output_bounds() {
    let local_mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let gateway_mac = [0x52, 0x54, 0, 0x12, 0x34, 2];
    let spoof_mac = [0x52, 0x54, 0, 0x12, 0x34, 3];
    let local_ip = [10, 55, 0, 100];
    let gateway_ip = [10, 55, 0, 1];
    let remote_ip = [198, 51, 100, 42];
    let mut stack = network::NetworkStack::new(local_mac, [192, 0, 2, 1]);
    let mut output = vec![0u8; network::MAX_ETHERNET_FRAME_BYTES];
    stack.configure_ipv4(local_ip, [255, 255, 255, 0], None);
    let remote_packet = valid_ipv4(remote_ip, local_ip, 99, b"unknown");
    let remote_frame = ethernet_frame(
        local_mac,
        gateway_mac,
        network::ETHERNET_TYPE_IPV4,
        &remote_packet,
    );
    assert_eq!(
        stack
            .process_frame(&remote_frame, &mut output)
            .unwrap()
            .response_len,
        None,
        "no default route means no error packet can be returned"
    );

    stack.configure_ipv4(local_ip, [255, 255, 255, 0], Some(gateway_ip));
    assert_eq!(
        stack
            .process_frame(
                &valid_arp(1, gateway_mac, gateway_ip, [0; 6], local_ip),
                &mut output,
            )
            .unwrap()
            .kind,
        network::FrameKind::ArpRequest
    );
    let spoofed_frame = ethernet_frame(
        local_mac,
        spoof_mac,
        network::ETHERNET_TYPE_IPV4,
        &remote_packet,
    );
    assert_eq!(
        stack
            .process_frame(&spoofed_frame, &mut output)
            .unwrap()
            .response_len,
        None,
        "remote-source replies require the cached next-hop MAC"
    );

    let outcome = stack.process_frame(&remote_frame, &mut output).unwrap();
    let response = &output[..outcome.response_len.unwrap()];
    let ethernet = network::parse_ethernet_header(response).unwrap();
    assert_eq!(ethernet.destination, gateway_mac);
    let outer_ip = network::parse_ipv4_packet(&response[network::ETHERNET_HEADER_BYTES..]).unwrap();
    assert_eq!(
        (outer_ip.source, outer_ip.destination),
        (local_ip, remote_ip)
    );

    let local_peer = [10, 55, 0, 2];
    let local_peer_mac = [0x52, 0x54, 0, 0x12, 0x34, 4];
    let local_packet = valid_ipv4(local_peer, local_ip, 99, b"unknown");
    let local_frame = ethernet_frame(
        local_mac,
        local_peer_mac,
        network::ETHERNET_TYPE_IPV4,
        &local_packet,
    );
    let mut short_output = [0xa5; network::MIN_ETHERNET_FRAME_BYTES - 1];
    assert_eq!(
        stack.process_frame(&local_frame, &mut short_output),
        Err(network::ProtocolError::OutputBufferTooSmall)
    );
    assert!(short_output.iter().all(|byte| *byte == 0xa5));
}

#[test]
fn udp_egress_supports_ipv4_maximum_and_output_buffer_bounds() {
    let local_mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let peer_mac = [0x52, 0x54, 0, 0x12, 0x34, 2];
    let local_ip = [192, 0, 2, 1];
    let peer_ip = [192, 0, 2, 2];
    let mut stack = network::NetworkStack::new(local_mac, local_ip);
    let mut output = vec![0u8; network::MAX_IPV4_ETHERNET_FRAME_BYTES];
    let arp = valid_arp(1, peer_mac, peer_ip, [0; 6], local_ip);
    stack.process_frame(&arp, &mut output).unwrap();
    let max_payload = vec![0x5a; network::MAX_UDP_PAYLOAD_BYTES];
    let length = stack
        .build_udp_datagram(peer_ip, 1, 2, &max_payload, &mut output)
        .unwrap();
    assert_eq!(length, network::MAX_IPV4_ETHERNET_FRAME_BYTES);
    let ip = network::parse_ipv4_packet(&output[network::ETHERNET_HEADER_BYTES..]).unwrap();
    assert_eq!(
        ip.payload.len(),
        network::MAX_IPV4_DATAGRAM_BYTES - network::IPV4_HEADER_BYTES
    );
    let udp = network::parse_udp_packet(ip.source, ip.destination, ip.payload).unwrap();
    assert_eq!((udp.source_port, udp.destination_port), (1, 2));
    assert_eq!(udp.payload, max_payload);

    let fragments = fragment_ipv4_datagram(
        &output[network::ETHERNET_HEADER_BYTES..length],
        peer_mac,
        local_mac,
    );
    assert!(fragments.len() > 2);
    assert!(fragments
        .iter()
        .all(|frame| frame.len() <= network::MAX_ETHERNET_FRAME_BYTES));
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
    let parsed = network::parse_ipv4_packet(&oversized).unwrap();
    assert_eq!(
        parsed.payload.len(),
        network::ETHERNET_MTU + 1 - network::IPV4_HEADER_BYTES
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
    let maximum_echo_payload = vec![
        0u8;
        network::MAX_IPV4_DATAGRAM_BYTES
            - network::IPV4_HEADER_BYTES
            - network::ICMP_HEADER_BYTES
    ];
    let mut large_output = vec![0u8; network::MAX_IPV4_ETHERNET_FRAME_BYTES];
    let maximum_length = stack
        .build_echo_request(peer_ip, 1, 1, &maximum_echo_payload, &mut large_output)
        .unwrap();
    assert_eq!(maximum_length, network::MAX_IPV4_ETHERNET_FRAME_BYTES);
    assert_eq!(
        network::parse_ipv4_packet(&large_output[network::ETHERNET_HEADER_BYTES..])
            .unwrap()
            .payload
            .len(),
        network::MAX_IPV4_DATAGRAM_BYTES - network::IPV4_HEADER_BYTES
    );
    let too_large_payload = vec![0u8; maximum_echo_payload.len() + 1];
    assert_eq!(
        stack.build_echo_request(peer_ip, 1, 1, &too_large_payload, &mut large_output),
        Err(network::ProtocolError::PayloadTooLarge)
    );
}

fn dhcp_server_reply(
    transaction_id: u32,
    client_mac: [u8; 6],
    kind: u8,
    offered_ip: [u8; 4],
    server_id: [u8; 4],
    mask: [u8; 4],
    router: [u8; 4],
    lease_seconds: u32,
) -> Vec<u8> {
    let mut packet = vec![0u8; dhcp::DHCP_PACKET_BYTES];
    packet[0] = 2;
    packet[1] = 1;
    packet[2] = 6;
    packet[4..8].copy_from_slice(&transaction_id.to_be_bytes());
    packet[16..20].copy_from_slice(&offered_ip);
    packet[28..34].copy_from_slice(&client_mac);
    packet[236..240].copy_from_slice(&[99, 130, 83, 99]);
    let mut cursor = dhcp::DHCP_OPTIONS_OFFSET;
    for (code, value) in [
        (53, vec![kind]),
        (54, server_id.to_vec()),
        (1, mask.to_vec()),
        (3, router.to_vec()),
        (6, vec![10, 55, 0, 1, 8, 8, 8, 8]),
        (51, lease_seconds.to_be_bytes().to_vec()),
    ] {
        packet[cursor] = code;
        packet[cursor + 1] = value.len() as u8;
        packet[cursor + 2..cursor + 2 + value.len()].copy_from_slice(&value);
        cursor += 2 + value.len();
    }
    packet[cursor] = 255;
    packet
}

fn dhcp_end_option_offset(packet: &[u8]) -> usize {
    let mut cursor = dhcp::DHCP_OPTIONS_OFFSET;
    loop {
        let code = packet[cursor];
        if code == 255 {
            return cursor;
        }
        if code == 0 {
            cursor += 1;
        } else {
            cursor += 2 + packet[cursor + 1] as usize;
        }
    }
}

#[test]
fn dhcp_builders_emit_bounded_broadcast_discover_and_selected_request() {
    let mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let xid = 0x1234_5678;
    let mut packet = [0u8; dhcp::DHCP_PACKET_BYTES];
    assert_eq!(dhcp::build_discover(&mut packet, xid, mac), Ok(300));
    assert_eq!(&packet[0..4], &[1, 1, 6, 0]);
    assert_eq!(u32::from_be_bytes(packet[4..8].try_into().unwrap()), xid);
    assert_eq!(&packet[10..12], &0x8000u16.to_be_bytes());
    assert_eq!(&packet[28..34], &mac);
    assert_eq!(&packet[236..240], &[99, 130, 83, 99]);
    assert!(packet[dhcp::DHCP_OPTIONS_OFFSET..]
        .windows(9)
        .any(|option| option == [55, 7, 1, 3, 6, 51, 54, 58, 59]));

    let stack = network::NetworkStack::new(mac, [192, 0, 2, 1]);
    let mut frame = vec![0u8; network::MAX_ETHERNET_FRAME_BYTES];
    let frame_length = stack.build_dhcp_datagram(&packet, &mut frame).unwrap();
    let ethernet = network::parse_ethernet_header(&frame[..frame_length]).unwrap();
    assert_eq!(ethernet.destination, network::BROADCAST_MAC);
    let ip = network::parse_ipv4_packet(&frame[14..frame_length]).unwrap();
    assert_eq!(
        (ip.source, ip.destination, ip.protocol),
        ([0; 4], [255; 4], 17)
    );
    let udp = network::parse_udp_packet(ip.source, ip.destination, ip.payload).unwrap();
    assert_eq!((udp.source_port, udp.destination_port), (68, 67));
    assert_eq!(udp.payload, packet);

    assert_eq!(
        dhcp::build_request(&mut packet, xid, mac, [10, 55, 0, 100], [10, 55, 0, 1]),
        Ok(300)
    );
    assert_eq!(&packet[10..12], &0x8000u16.to_be_bytes());
    assert!(packet[dhcp::DHCP_OPTIONS_OFFSET..]
        .windows(9)
        .any(|option| option == [55, 7, 1, 3, 6, 51, 54, 58, 59]));
    let mut short = [0xa5u8; 299];
    assert_eq!(
        dhcp::build_discover(&mut short, xid, mac),
        Err(dhcp::Error::BufferTooSmall)
    );
    assert!(short.iter().all(|byte| *byte == 0xa5));
}

#[test]
fn dhcp_parser_accepts_valid_offer_ack_and_rejects_identity_and_tlv_corruption() {
    let mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let server = [10, 55, 0, 1];
    let address = [10, 55, 0, 100];
    let mask = [255, 255, 255, 0];
    let xid = 0x7654_3210;
    let offer = dhcp_server_reply(xid, mac, 2, address, server, mask, server, 3600);
    let parsed = dhcp::parse_reply(&offer, xid, mac).unwrap();
    assert_eq!(parsed.message_type, dhcp::MessageType::Offer);
    assert_eq!(parsed.offered_address, address);
    assert_eq!(parsed.server_identifier, Some(server));
    assert_eq!(parsed.subnet_mask, Some(mask));
    assert_eq!(parsed.router, Some(server));
    assert_eq!(parsed.dns_server, Some(server));
    assert_eq!(parsed.lease_seconds, Some(3600));
    let ack = dhcp_server_reply(xid, mac, 5, address, server, mask, server, 3600);
    assert_eq!(
        dhcp::parse_reply(&ack, xid, mac).unwrap().message_type,
        dhcp::MessageType::Ack
    );
    let nak = dhcp_server_reply(xid, mac, 6, address, server, mask, server, 3600);
    assert_eq!(
        dhcp::parse_reply(&nak, xid, mac).unwrap().message_type,
        dhcp::MessageType::Nak
    );

    assert_eq!(
        dhcp::parse_reply(&offer, xid + 1, mac),
        Err(dhcp::Error::TransactionMismatch)
    );
    assert_eq!(
        dhcp::parse_reply(&offer, xid, [0x52, 0x54, 0, 0x12, 0x34, 2]),
        Err(dhcp::Error::HardwareAddressMismatch)
    );
    assert_eq!(
        dhcp::parse_reply(&offer[..239], xid, mac),
        Err(dhcp::Error::PacketTooShort)
    );
    let mut bad = offer.clone();
    bad[236] ^= 1;
    assert_eq!(
        dhcp::parse_reply(&bad, xid, mac),
        Err(dhcp::Error::InvalidCookie)
    );
    bad = offer.clone();
    let end = dhcp_end_option_offset(&bad);
    bad[end] = 0;
    assert_eq!(
        dhcp::parse_reply(&bad, xid, mac),
        Err(dhcp::Error::MissingEnd)
    );
    bad = offer.clone();
    let end = dhcp_end_option_offset(&bad);
    bad[end] = 200;
    bad[end + 1] = 255;
    assert_eq!(
        dhcp::parse_reply(&bad, xid, mac),
        Err(dhcp::Error::TruncatedOption)
    );
    bad = offer.clone();
    let mut cursor = dhcp_end_option_offset(&bad);
    bad[cursor] = 53;
    bad[cursor + 1] = 1;
    bad[cursor + 2] = 2;
    cursor += 3;
    bad[cursor] = 255;
    assert_eq!(
        dhcp::parse_reply(&bad, xid, mac),
        Err(dhcp::Error::DuplicateOption)
    );
    bad = offer.clone();
    bad[dhcp::DHCP_OPTIONS_OFFSET + 1] = 2;
    assert_eq!(
        dhcp::parse_reply(&bad, xid, mac),
        Err(dhcp::Error::InvalidOptionLength)
    );
    bad = offer.clone();
    let mut cursor = dhcp::DHCP_OPTIONS_OFFSET;
    while bad[cursor] != 255 {
        if bad[cursor] == 6 {
            bad[cursor + 1] = 5;
            break;
        }
        cursor += if bad[cursor] == 0 {
            1
        } else {
            2 + bad[cursor + 1] as usize
        };
    }
    assert_eq!(
        dhcp::parse_reply(&bad, xid, mac),
        Err(dhcp::Error::InvalidOptionLength)
    );
    bad = offer.clone();
    let end = dhcp_end_option_offset(&bad);
    bad[end + 1] = 1;
    assert_eq!(
        dhcp::parse_reply(&bad, xid, mac),
        Err(dhcp::Error::NonzeroTrailingData)
    );
    let mut tiny = [0u8; dhcp::DHCP_OPTIONS_OFFSET];
    tiny[..4].copy_from_slice(&[2, 1, 6, 0]);
    tiny[4..8].copy_from_slice(&xid.to_be_bytes());
    tiny[28..34].copy_from_slice(&mac);
    tiny[236..240].copy_from_slice(&[99, 130, 83, 99]);
    assert_eq!(
        dhcp::parse_reply(&tiny, xid, mac),
        Err(dhcp::Error::MissingEnd)
    );
    assert!(dhcp::is_usable_subnet_mask(mask));
    assert!(dhcp::is_usable_subnet_mask([255, 255, 255, 252]));
    assert!(!dhcp::is_usable_subnet_mask([255, 255, 255, 254]));
    assert!(!dhcp::is_usable_subnet_mask([255, 255, 255, 255]));
    assert!(!dhcp::is_usable_subnet_mask([255, 0, 255, 0]));
    assert!(!dhcp::is_usable_subnet_mask([0; 4]));
    assert!(!dhcp::is_unicast_ipv4([224, 0, 0, 1]));
    assert!(!dhcp::is_unicast_ipv4([240, 0, 0, 1]));
    assert!(!dhcp::is_unicast_ipv4([255, 0, 0, 1]));
}

#[test]
fn dynamic_ipv4_configuration_updates_subnet_broadcast_and_clears_old_arp() {
    let local_mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let old_peer_mac = [0x52, 0x54, 0, 0x12, 0x34, 2];
    let old_peer = [192, 0, 2, 2];
    let mut stack = network::NetworkStack::new(local_mac, [192, 0, 2, 1]);
    let mut output = vec![0u8; network::MAX_ETHERNET_FRAME_BYTES];
    stack
        .process_frame(
            &valid_arp(1, old_peer_mac, old_peer, [0; 6], [192, 0, 2, 1]),
            &mut output,
        )
        .unwrap();
    assert_eq!(stack.arp_lookup(old_peer), Some(old_peer_mac));

    let address = [10, 55, 0, 100];
    let gateway = [10, 55, 0, 1];
    stack.configure_ipv4(address, [255, 255, 255, 0], Some(gateway));
    assert_eq!(stack.local_ip(), address);
    assert_eq!(stack.netmask(), [255, 255, 255, 0]);
    assert_eq!(stack.broadcast_ip(), [10, 55, 0, 255]);
    assert_eq!(stack.gateway(), Some(gateway));
    assert_eq!(stack.arp_lookup(old_peer), None);
    assert!(stack.is_on_link_unicast(gateway));
    assert!(!stack.is_on_link_unicast([10, 55, 1, 1]));
    assert!(!stack.is_on_link_unicast([10, 55, 0, 255]));

    let frame_length = stack
        .build_udp_datagram([10, 55, 0, 255], 12000, 9000, b"broadcast", &mut output)
        .unwrap();
    let ethernet = network::parse_ethernet_header(&output[..frame_length]).unwrap();
    assert_eq!(ethernet.destination, network::BROADCAST_MAC);
    let ip = network::parse_ipv4_packet(&output[14..frame_length]).unwrap();
    assert_eq!((ip.source, ip.destination), (address, [10, 55, 0, 255]));

    let udp = valid_udp(address, [10, 55, 0, 255], 9000, 9001, b"incoming broadcast");
    let ip = valid_ipv4(address, [10, 55, 0, 255], 17, &udp);
    let incoming = ethernet_frame(
        network::BROADCAST_MAC,
        old_peer_mac,
        network::ETHERNET_TYPE_IPV4,
        &ip,
    );
    assert_eq!(
        stack.process_frame(&incoming, &mut output).unwrap().kind,
        network::FrameKind::UdpDatagram
    );
    let dhcp_udp = valid_udp([10, 55, 0, 1], [255; 4], 67, 68, b"reply");
    let dhcp_ip = valid_ipv4([10, 55, 0, 1], [255; 4], 17, &dhcp_udp);
    let dhcp_frame = ethernet_frame(
        network::BROADCAST_MAC,
        old_peer_mac,
        network::ETHERNET_TYPE_IPV4,
        &dhcp_ip,
    );
    assert_eq!(
        stack.process_frame(&dhcp_frame, &mut output).unwrap().kind,
        network::FrameKind::DhcpDatagram
    );
}

#[test]
fn ipv4_route_uses_dhcp_gateway_mac_without_rewriting_destination_ip() {
    let client_mac = [0x52, 0x54, 0, 0x12, 0x34, 4];
    let gateway_mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let on_link_mac = [0x52, 0x54, 0, 0x12, 0x34, 2];
    let address = [10, 55, 0, 100];
    let gateway = [10, 55, 0, 1];
    let on_link = [10, 55, 0, 2];
    let remote = [198, 51, 100, 42];
    let mut stack = network::NetworkStack::new(client_mac, [192, 0, 2, 1]);
    let mut output = vec![0u8; network::MAX_ETHERNET_FRAME_BYTES];

    assert_eq!(
        stack.route_next_hop(remote),
        Err(network::ProtocolError::NetworkUnreachable)
    );
    stack.configure_ipv4(address, [255, 255, 255, 0], Some(gateway));
    assert_eq!(stack.route_next_hop(on_link), Ok(on_link));
    assert_eq!(stack.route_next_hop(remote), Ok(gateway));
    for unroutable in [
        address,
        [10, 55, 0, 0],
        [10, 55, 0, 255],
        [198, 51, 100, 255],
    ] {
        assert_eq!(
            stack.route_next_hop(unroutable),
            Err(network::ProtocolError::NetworkUnreachable)
        );
    }
    assert_eq!(
        stack.route_next_hop([224, 0, 0, 1]),
        Err(network::ProtocolError::NetworkUnreachable)
    );

    stack
        .process_frame(
            &valid_arp(1, gateway_mac, gateway, [0; 6], address),
            &mut output,
        )
        .unwrap();
    stack
        .process_frame(
            &valid_arp(1, on_link_mac, on_link, [0; 6], address),
            &mut output,
        )
        .unwrap();

    let length = stack
        .build_echo_request(remote, 0x4e53, 7, b"routed-echo", &mut output)
        .unwrap();
    let ethernet = network::parse_ethernet_header(&output[..length]).unwrap();
    assert_eq!(
        (ethernet.destination, ethernet.source),
        (gateway_mac, client_mac)
    );
    let ip = network::parse_ipv4_packet(&output[14..length]).unwrap();
    assert_eq!((ip.source, ip.destination), (address, remote));
    assert_eq!(network::internet_checksum(&output[14..34]), 0);
    assert_eq!(network::internet_checksum(ip.payload), 0);

    let length = stack
        .build_udp_datagram(remote, 12000, 9000, b"routed-udp", &mut output)
        .unwrap();
    let ethernet = network::parse_ethernet_header(&output[..length]).unwrap();
    assert_eq!(
        (ethernet.destination, ethernet.source),
        (gateway_mac, client_mac)
    );
    let ip = network::parse_ipv4_packet(&output[14..length]).unwrap();
    assert_eq!((ip.source, ip.destination), (address, remote));
    assert_eq!(network::internet_checksum(&output[14..34]), 0);
    assert_eq!(
        network::parse_udp_packet(ip.source, ip.destination, ip.payload)
            .unwrap()
            .payload,
        b"routed-udp"
    );

    let length = stack
        .build_echo_request(on_link, 0x4e53, 8, b"direct-echo", &mut output)
        .unwrap();
    let ethernet = network::parse_ethernet_header(&output[..length]).unwrap();
    assert_eq!(ethernet.destination, on_link_mac);
    let ip = network::parse_ipv4_packet(&output[14..length]).unwrap();
    assert_eq!(ip.destination, on_link);
}

#[test]
fn ipv4_route_without_gateway_keeps_on_link_and_broadcast_paths_only() {
    let mut stack = network::NetworkStack::new([0x52, 0x54, 0, 0x12, 0x34, 4], [10, 55, 0, 100]);
    stack.configure_ipv4([10, 55, 0, 100], [255, 255, 255, 0], None);
    assert_eq!(stack.route_next_hop([10, 55, 0, 2]), Ok([10, 55, 0, 2]));
    assert_eq!(
        stack.route_next_hop([198, 51, 100, 42]),
        Err(network::ProtocolError::NetworkUnreachable)
    );
    stack.configure_ipv4([10, 55, 0, 100], [255, 255, 255, 0], Some([10, 55, 1, 1]));
    assert_eq!(
        stack.route_next_hop([198, 51, 100, 42]),
        Err(network::ProtocolError::NetworkUnreachable)
    );
}

#[test]
fn lease_renewal_and_rebinding_requests_set_ciaddr_and_phase_broadcast() {
    let mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let address = [10, 55, 0, 100];
    let mut packet = [0u8; dhcp::DHCP_PACKET_BYTES];

    for broadcast in [false, true] {
        assert_eq!(
            dhcp::build_lease_request(&mut packet, 0x1234_5678, mac, address, broadcast),
            Ok(300)
        );
        assert_eq!(&packet[0..4], &[1, 1, 6, 0]);
        assert_eq!(&packet[4..8], &0x1234_5678u32.to_be_bytes());
        assert_eq!(
            &packet[10..12],
            &(if broadcast { 0x8000u16 } else { 0 }).to_be_bytes()
        );
        assert_eq!(&packet[12..16], &address);
        assert_eq!(&packet[28..34], &mac);

        let mut options = [false; 256];
        let mut parameter_request_has_timers = false;
        let mut cursor = dhcp::DHCP_OPTIONS_OFFSET;
        while cursor < packet.len() {
            let code = packet[cursor];
            cursor += 1;
            if code == 0 {
                continue;
            }
            if code == 255 {
                break;
            }
            let length = packet[cursor] as usize;
            cursor += 1;
            let value = &packet[cursor..cursor + length];
            options[code as usize] = true;
            if code == 55 {
                parameter_request_has_timers = value.contains(&58) && value.contains(&59);
            }
            cursor += length;
        }
        assert!(options[53] && options[61] && options[55] && options[57]);
        assert!(!options[50] && !options[54]);
        assert!(parameter_request_has_timers);
    }
}

#[test]
fn dhcp_reply_to_lease_address_is_classified_as_dhcp_unicast() {
    let client_mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let server_mac = [0x52, 0x54, 0, 0x12, 0x34, 2];
    let client_ip = [10, 55, 0, 100];
    let server_ip = [10, 55, 0, 1];
    let mut stack = network::NetworkStack::new(client_mac, [192, 0, 2, 1]);
    let mut output = vec![0u8; network::MAX_ETHERNET_FRAME_BYTES];
    stack.configure_ipv4(client_ip, [255, 255, 255, 0], Some(server_ip));

    let udp = valid_udp(server_ip, client_ip, 67, 68, b"renewal ACK");
    let ip = valid_ipv4(server_ip, client_ip, 17, &udp);
    let frame = ethernet_frame(client_mac, server_mac, network::ETHERNET_TYPE_IPV4, &ip);
    assert_eq!(
        stack.process_frame(&frame, &mut output).unwrap().kind,
        network::FrameKind::DhcpDatagram
    );
}

#[test]
fn clearing_dhcp_ipv4_withdraws_route_and_neighbor_state() {
    let client_mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let peer_mac = [0x52, 0x54, 0, 0x12, 0x34, 2];
    let client_ip = [10, 55, 0, 100];
    let peer_ip = [10, 55, 0, 2];
    let gateway = [10, 55, 0, 1];
    let remote = [198, 51, 100, 42];
    let mut stack = network::NetworkStack::new(client_mac, [192, 0, 2, 1]);
    let mut output = vec![0u8; network::MAX_ETHERNET_FRAME_BYTES];
    stack.configure_ipv4(client_ip, [255, 255, 255, 0], Some(gateway));
    stack
        .process_frame(
            &valid_arp(1, peer_mac, peer_ip, [0; 6], client_ip),
            &mut output,
        )
        .unwrap();
    assert_eq!(stack.arp_lookup(peer_ip), Some(peer_mac));
    assert_eq!(stack.route_next_hop(remote), Ok(gateway));

    stack.clear_ipv4();

    assert_eq!(stack.local_ip(), [0; 4]);
    assert_eq!(stack.netmask(), [0; 4]);
    assert_eq!(stack.gateway(), None);
    assert_eq!(stack.arp_cache_len(), 0);
    assert_eq!(stack.arp_lookup(peer_ip), None);
    assert_eq!(
        stack.route_next_hop(remote),
        Err(network::ProtocolError::NetworkUnreachable)
    );
    assert_eq!(
        stack.build_udp_datagram(remote, 12000, 9000, b"stale route", &mut output),
        Err(network::ProtocolError::NetworkUnreachable)
    );
}

#[test]
fn dhcp_parser_reads_t1_t2_and_rejects_malformed_timer_options() {
    let mac = [0x52, 0x54, 0, 0x12, 0x34, 1];
    let server = [10, 55, 0, 1];
    let address = [10, 55, 0, 100];
    let mut reply = dhcp_server_reply(
        0x7654_3210,
        mac,
        5,
        address,
        server,
        [255, 255, 255, 0],
        server,
        100,
    );
    let end = dhcp_end_option_offset(&reply);
    let mut cursor = end;
    for (code, value) in [(58u8, 20u32), (59u8, 80u32)] {
        reply[cursor] = code;
        reply[cursor + 1] = 4;
        reply[cursor + 2..cursor + 6].copy_from_slice(&value.to_be_bytes());
        cursor += 6;
    }
    reply[cursor] = 255;
    let parsed = dhcp::parse_reply(&reply, 0x7654_3210, mac).unwrap();
    assert_eq!(parsed.renewal_seconds, Some(20));
    assert_eq!(parsed.rebinding_seconds, Some(80));

    reply[end + 1] = 3;
    assert_eq!(
        dhcp::parse_reply(&reply, 0x7654_3210, mac),
        Err(dhcp::Error::InvalidOptionLength)
    );
}
