//! Boot-time integration tests for the interrupt-driven e1000 driver.

use crate::e1000::{self, DeviceInfo, Error};
use crate::network::{
    parse_ethernet_header, FrameError, E1000_RING_DESCRIPTORS, MAX_ETHERNET_FRAME_BYTES,
};

const TEST_ETHERTYPE: u16 = 0x88b5;
// Two rounds of 33 unique frames force each 64-entry ring through wraparound.
const TEST_FRAME_COUNT: usize = 33;
const TEST_ROUNDS: usize = 2;
const TEST_RETRIES: usize = 8;
const TEST_POLL_SPINS: usize = 250_000;
const TEST_STARTUP_SPINS: usize = 20_000_000;
const NO_LINK_POLL_LIMIT: usize = 250_000;
const PAYLOAD_MAGIC: &[u8; 8] = b"NSTARL2!";

#[unsafe(no_mangle)]
extern "C" fn e1000_test_irq_dispatch() {
    let _ = e1000::handle_interrupt();
    if let Some(irq_line) = e1000::interrupt_line() {
        if irq_line >= 8 {
            crate::port_out(0xa0, 0x20);
        }
    }
    crate::port_out(0x20, 0x20);
    e1000::note_pic_eoi();
}

pub fn run(result: Result<Option<DeviceInfo>, Error>, scenario: &str) -> ! {
    match scenario {
        "absent" => match result {
            Ok(None) => {
                crate::serial_write(
                    b"NORTHSTAR_E1000_ABSENT pci_mechanism=1 enumerated=1 expected=1\r\n",
                );
                crate::serial_write(b"NORTHSTAR_E1000_TEST_OK scenario=absent\r\n");
                crate::exit_qemu(0x10)
            }
            Ok(Some(info)) => fail_with_mac(b"unexpected_e1000", info.mac),
            Err(error) => fail(error),
        },
        "pair" => match result {
            Ok(Some(info)) => run_pair(info),
            Ok(None) => fail_message(b"expected_e1000_not_found"),
            Err(error) => fail(error),
        },
        "link_timeout" => match result {
            Ok(Some(info)) => run_link_timeout(info),
            Ok(None) => fail_message(b"expected_e1000_not_found"),
            Err(error) => fail(error),
        },
        _ => fail_message(b"invalid_test_scenario"),
    }
}

fn run_pair(info: DeviceInfo) -> ! {
    if !info.link_up {
        crate::serial_write(b"NORTHSTAR_E1000_LINK_DOWN scenario=pair\r\n");
        fail_message(b"pair_link_down");
    }
    let peer = match peer_mac(info.mac) {
        Some(peer) => peer,
        None => fail_with_mac(b"unexpected_test_mac", info.mac),
    };
    crate::serial_write(b"NORTHSTAR_E1000_TEST_START mode=two_node mac=");
    write_mac(info.mac);
    crate::serial_write(b" peer=");
    write_mac(peer);
    crate::serial_write(b" ring=");
    crate::serial_write_u32(E1000_RING_DESCRIPTORS as u32);
    crate::serial_write(b" max_frame=1514\r\n");
    let mut empty_probe = [0u8; MAX_ETHERNET_FRAME_BYTES];
    let reads_before_empty_probe = e1000::interrupt_counters().2;
    for _ in 0..4_096 {
        match e1000::receive_frame(&mut empty_probe) {
            Ok(None) => {}
            Ok(Some(_)) => fail_message(b"unexpected_rx_before_peer_transmit"),
            Err(error) => fail(error),
        }
    }
    let reads_after_empty_probe = e1000::interrupt_counters().2;
    if reads_after_empty_probe != reads_before_empty_probe {
        crate::serial_write(b"NORTHSTAR_E1000_EMPTY_RX_DESCRIPTOR_READ_FAIL before=");
        crate::serial_write_u32(reads_before_empty_probe as u32);
        crate::serial_write(b" after=");
        crate::serial_write_u32(reads_after_empty_probe as u32);
        crate::serial_write(b"\r\n");
        crate::exit_qemu(0x11);
    }
    crate::serial_write(b"NORTHSTAR_E1000_EMPTY_RX_EVENT_GATED descriptor_reads=0\r\n");
    // Both QEMU VMs are resumed by separate QMP connections. Give the slower
    // peer time to finish reset, PCI bus-master enable, and RX ring setup before
    // the first test frame can be sent and dropped during initialization.
    for _ in 0..TEST_STARTUP_SPINS {
        core::hint::spin_loop();
    }

    let mut seen = 0u64;
    let mut matched_bytes = 0u64;
    let mut tx_frame = [0u8; MAX_ETHERNET_FRAME_BYTES];
    let mut rx_frame = [0u8; MAX_ETHERNET_FRAME_BYTES];
    let mut tx_count = 0usize;
    let mut invalid_rx = 0u32;

    for _round in 0..TEST_ROUNDS {
        for sequence in 0..TEST_FRAME_COUNT {
            let frame_len = make_test_frame(info.mac, peer, sequence, &mut tx_frame);
            let mut peer_acknowledged = false;
            for _retry in 0..TEST_RETRIES {
                if let Err(error) = e1000::send_frame(&tx_frame[..frame_len]) {
                    fail(error);
                }
                tx_count += 1;
                for _ in 0..TEST_POLL_SPINS {
                    match e1000::receive_frame(&mut rx_frame) {
                        Ok(Some(length)) => {
                            let received_sequence =
                                match validate_test_frame(&rx_frame[..length], info.mac, peer) {
                                    Ok(sequence) => sequence,
                                    Err(reason) => {
                                        crate::serial_write(b"NORTHSTAR_E1000_RX_MISMATCH reason=");
                                        crate::serial_write(reason);
                                        crate::serial_write(b"\r\n");
                                        crate::exit_qemu(0x11)
                                    }
                                };
                            seen |= 1u64 << received_sequence;
                            matched_bytes = matched_bytes.saturating_add(length as u64);
                            if received_sequence == sequence {
                                peer_acknowledged = true;
                                break;
                            }
                        }
                        Ok(None) => core::hint::spin_loop(),
                        Err(error) => {
                            invalid_rx = invalid_rx.saturating_add(1);
                            crate::serial_write(b"NORTHSTAR_E1000_RX_DROP reason=");
                            write_error(error);
                            crate::serial_write(b"\r\n");
                        }
                    }
                }
                if peer_acknowledged {
                    break;
                }
            }
            if !peer_acknowledged {
                let counters = e1000::counters().unwrap_or((0, 0, 0, 0, 0));
                crate::serial_write(b"NORTHSTAR_E1000_RX_TIMEOUT scenario=pair sequence=");
                crate::serial_write_u32(sequence as u32);
                crate::serial_write(b" round=");
                crate::serial_write_u32(_round as u32);
                crate::serial_write(b" seen_mask=");
                crate::serial_write_hex(seen as u64);
                crate::serial_write(b" tx_attempts=");
                crate::serial_write_u32(tx_count as u32);
                crate::serial_write(b" hw_tx=");
                crate::serial_write_u32(counters.0 as u32);
                crate::serial_write(b" hw_rx=");
                crate::serial_write_u32(counters.1 as u32);
                crate::serial_write(b" rx_wraps=");
                crate::serial_write_u32(counters.4);
                let rx_state = e1000::rx_debug_state().unwrap_or((0, 0, 0, 0, 0, 0));
                crate::serial_write(b" rctl=");
                crate::serial_write_hex(rx_state.0 as u64);
                crate::serial_write(b" rdh=");
                crate::serial_write_hex(rx_state.1 as u64);
                crate::serial_write(b" rdt=");
                crate::serial_write_hex(rx_state.2 as u64);
                crate::serial_write(b" rdbal=");
                crate::serial_write_hex(rx_state.3 as u64);
                crate::serial_write(b" desc0_status=");
                crate::serial_write_hex(rx_state.4 as u64);
                crate::serial_write(b" desc0_len=");
                crate::serial_write_hex(rx_state.5 as u64);
                crate::serial_write(b" invalid_rx=");
                crate::serial_write_u32(invalid_rx);
                crate::serial_write(b"\r\n");
                crate::exit_qemu(0x11)
            }
        }
    }

    if seen != complete_mask() {
        let counters = e1000::counters().unwrap_or((0, 0, 0, 0, 0));
        crate::serial_write(b"NORTHSTAR_E1000_RX_TIMEOUT scenario=pair seen_mask=");
        crate::serial_write_hex(seen as u64);
        crate::serial_write(b" tx_attempts=");
        crate::serial_write_u32(tx_count as u32);
        crate::serial_write(b" hw_tx=");
        crate::serial_write_u32(counters.0 as u32);
        crate::serial_write(b" hw_rx=");
        crate::serial_write_u32(counters.1 as u32);
        crate::serial_write(b" rx_wraps=");
        crate::serial_write_u32(counters.4);
        crate::serial_write(b" invalid_rx=");
        crate::serial_write_u32(invalid_rx);
        crate::serial_write(b"\r\n");
        crate::exit_qemu(0x11)
    }
    if let Err(error) = e1000::drain_tx() {
        fail(error);
    }
    let (tx_packets, rx_packets, rx_errors, tx_wraps, rx_wraps) = match e1000::counters() {
        Ok(counters) => counters,
        Err(error) => fail(error),
    };
    if tx_packets < TEST_FRAME_COUNT as u64
        || rx_packets < TEST_FRAME_COUNT as u64
        || tx_wraps == 0
        || rx_wraps == 0
    {
        crate::serial_write(b"NORTHSTAR_E1000_RING_EVIDENCE_FAIL tx=");
        crate::serial_write_u32(tx_packets as u32);
        crate::serial_write(b" rx=");
        crate::serial_write_u32(rx_packets as u32);
        crate::serial_write(b" tx_wraps=");
        crate::serial_write_u32(tx_wraps);
        crate::serial_write(b" rx_wraps=");
        crate::serial_write_u32(rx_wraps);
        crate::serial_write(b"\r\n");
        crate::exit_qemu(0x11)
    }
    crate::serial_write(b"NORTHSTAR_E1000_TX_MATCH frames=");
    crate::serial_write_u32(tx_packets as u32);
    crate::serial_write(b" payload=byte_exact tx_ring_wraps=");
    crate::serial_write_u32(tx_wraps);
    crate::serial_write(b"\r\n");
    let (irq_entries, rx_irq_entries, descriptor_reads, idle_hlt_waits, pic_eois) =
        e1000::interrupt_counters();
    if irq_entries == 0
        || rx_irq_entries == 0
        || descriptor_reads < rx_packets
        || pic_eois < irq_entries
    {
        crate::serial_write(b"NORTHSTAR_E1000_IRQ_EVIDENCE_FAIL irq=");
        crate::serial_write_u32(irq_entries as u32);
        crate::serial_write(b" rx_irq=");
        crate::serial_write_u32(rx_irq_entries as u32);
        crate::serial_write(b" desc_reads=");
        crate::serial_write_u32(descriptor_reads as u32);
        crate::serial_write(b" pic_eoi=");
        crate::serial_write_u32(pic_eois as u32);
        crate::serial_write(b"\r\n");
        crate::exit_qemu(0x11);
    }
    crate::serial_write(b"NORTHSTAR_E1000_IRQ_RX_EVIDENCE irq=");
    crate::serial_write_u32(irq_entries as u32);
    crate::serial_write(b" rx_irq=");
    crate::serial_write_u32(rx_irq_entries as u32);
    crate::serial_write(b" desc_reads=");
    crate::serial_write_u32(descriptor_reads as u32);
    crate::serial_write(b" pic_eoi=");
    crate::serial_write_u32(pic_eois as u32);
    crate::serial_write(b" idle_hlt=");
    crate::serial_write_u32(idle_hlt_waits as u32);
    crate::serial_write(b"\r\n");
    crate::serial_write(b"NORTHSTAR_E1000_RX_MATCH frames=");
    crate::serial_write_u32(rx_packets as u32);
    crate::serial_write(b" matched_bytes=");
    crate::serial_write_u32(matched_bytes.min(u32::MAX as u64) as u32);
    crate::serial_write(b" payload=byte_exact rx_ring_wraps=");
    crate::serial_write_u32(rx_wraps);
    crate::serial_write(b" rx_errors=");
    crate::serial_write_u32(rx_errors as u32);
    crate::serial_write(b"\r\n");
    run_network_pair(info.mac, peer);
    crate::serial_write(b"NORTHSTAR_E1000_TWO_NODE_OK protocol=raw_ethernet ethertype=0x88b5 nodes=2 tx_rx=bidirectional payload_match=exact\r\n");
    crate::serial_write(
        b"NORTHSTAR_NET_STACK_OK protocols=arp,ipv4,icmpv4,udp static_ipv4=1 udp=1 tcp=0\r\n",
    );
    crate::serial_write(b"NORTHSTAR_E1000_TEST_OK scenario=pair\r\n");
    crate::exit_qemu(0x10)
}

fn run_link_timeout(info: DeviceInfo) -> ! {
    if info.link_up {
        crate::serial_write(b"NORTHSTAR_E1000_TEST_FAIL reason=link_not_down link_up=1\r\n");
        crate::exit_qemu(0x11);
    }
    let peer = match peer_mac(info.mac) {
        Some(peer) => peer,
        None => fail_with_mac(b"unexpected_test_mac", info.mac),
    };
    let mut frame = [0u8; MAX_ETHERNET_FRAME_BYTES];
    let length = make_test_frame(info.mac, peer, 0, &mut frame);
    if let Err(error) = e1000::send_frame(&frame[..length]) {
        fail(error);
    }
    let mut rx = [0u8; MAX_ETHERNET_FRAME_BYTES];
    for poll in 0..NO_LINK_POLL_LIMIT {
        match e1000::receive_frame(&mut rx) {
            Ok(Some(_)) => {
                crate::serial_write(b"NORTHSTAR_E1000_UNEXPECTED_RX scenario=link_timeout poll=");
                crate::serial_write_u32(poll as u32);
                crate::serial_write(b"\r\n");
                crate::exit_qemu(0x11)
            }
            Ok(None) => {}
            Err(error) => {
                crate::serial_write(b"NORTHSTAR_E1000_RX_DROP scenario=link_timeout reason=");
                write_error(error);
                crate::serial_write(b"\r\n");
            }
        }
        core::hint::spin_loop();
    }
    let (irq_entries, rx_irq_entries, descriptor_reads, _, pic_eois) = e1000::interrupt_counters();
    if rx_irq_entries != 0 || descriptor_reads != 0 || pic_eois != irq_entries {
        crate::serial_write(b"NORTHSTAR_E1000_NO_LINK_IRQ_BOUND_FAIL irq=");
        crate::serial_write_u32(irq_entries as u32);
        crate::serial_write(b" rx_irq=");
        crate::serial_write_u32(rx_irq_entries as u32);
        crate::serial_write(b" desc_reads=");
        crate::serial_write_u32(descriptor_reads as u32);
        crate::serial_write(b" pic_eoi=");
        crate::serial_write_u32(pic_eois as u32);
        crate::serial_write(b"\r\n");
        crate::exit_qemu(0x11);
    }
    if let Err(error) = e1000::drain_tx() {
        fail(error);
    }
    crate::serial_write(b"NORTHSTAR_E1000_RX_TIMEOUT scenario=link_timeout polls=");
    crate::serial_write_u32(NO_LINK_POLL_LIMIT as u32);
    crate::serial_write(b" link_up=");
    crate::serial_write(if info.link_up { b"1" } else { b"0" });
    crate::serial_write(b" result=bounded_error\r\n");
    crate::serial_write(b"NORTHSTAR_E1000_TEST_OK scenario=link_timeout\r\n");
    crate::exit_qemu(0x10)
}

fn make_test_frame(
    source: [u8; 6],
    destination: [u8; 6],
    sequence: usize,
    output: &mut [u8],
) -> usize {
    let frame_len = test_frame_len(sequence);
    output[..6].copy_from_slice(&destination);
    output[6..12].copy_from_slice(&source);
    output[12..14].copy_from_slice(&TEST_ETHERTYPE.to_be_bytes());
    output[14..22].copy_from_slice(PAYLOAD_MAGIC);
    output[22] = source[5];
    output[23] = sequence as u8;
    output[24..26].copy_from_slice(&(frame_len as u16).to_be_bytes());
    output[26..30].copy_from_slice(&(sequence as u32).to_le_bytes());
    for (index, byte) in output[30..frame_len].iter_mut().enumerate() {
        *byte = (index as u8)
            .wrapping_mul(31)
            .wrapping_add(source[5])
            .wrapping_add(sequence as u8);
    }
    frame_len
}

fn test_frame_len(sequence: usize) -> usize {
    if sequence + 1 == TEST_FRAME_COUNT {
        MAX_ETHERNET_FRAME_BYTES
    } else {
        60 + sequence * 3
    }
}

fn validate_test_frame(
    frame: &[u8],
    local: [u8; 6],
    peer: [u8; 6],
) -> Result<usize, &'static [u8]> {
    let header = parse_ethernet_header(frame).map_err(|error| match error {
        FrameError::TruncatedHeader => b"short_header" as &'static [u8],
        FrameError::Oversize => b"oversize" as &'static [u8],
        FrameError::DestinationBufferTooSmall => b"buffer_small" as &'static [u8],
    })?;
    if header.destination != local || header.source != peer {
        return Err(b"mac_mismatch");
    }
    if header.ether_type != TEST_ETHERTYPE || frame.len() < 30 {
        return Err(b"protocol_header");
    }
    if &frame[14..22] != PAYLOAD_MAGIC || frame[22] != peer[5] {
        return Err(b"payload_magic");
    }
    let sequence = frame[23] as usize;
    if sequence >= TEST_FRAME_COUNT
        || frame.len() != test_frame_len(sequence)
        || u16::from_be_bytes([frame[24], frame[25]]) as usize != frame.len()
        || u32::from_le_bytes([frame[26], frame[27], frame[28], frame[29]]) as usize != sequence
    {
        return Err(b"sequence_or_length");
    }
    for (index, byte) in frame[30..].iter().enumerate() {
        let expected = (index as u8)
            .wrapping_mul(31)
            .wrapping_add(peer[5])
            .wrapping_add(sequence as u8);
        if *byte != expected {
            return Err(b"payload_bytes");
        }
    }
    Ok(sequence)
}

fn peer_mac(local: [u8; 6]) -> Option<[u8; 6]> {
    if local[..5] != [0x52, 0x54, 0x00, 0x12, 0x34] {
        return None;
    }
    let peer_last = match local[5] {
        1 => 2,
        2 => 1,
        _ => return None,
    };
    let mut peer = local;
    peer[5] = peer_last;
    Some(peer)
}

const fn complete_mask() -> u64 {
    (1u64 << TEST_FRAME_COUNT) - 1
}

fn write_mac(mac: [u8; 6]) {
    for (index, byte) in mac.into_iter().enumerate() {
        if index != 0 {
            crate::serial_write(b":");
        }
        crate::serial_write_hex(byte as u64);
    }
}

fn write_error(error: Error) {
    crate::serial_write(match error {
        Error::UnsupportedPciDevice => b"unsupported_pci_device",
        Error::UnsupportedPciClass => b"unsupported_pci_class",
        Error::Config(_) => b"pci_config",
        Error::IoBarUnsupported => b"io_bar",
        Error::WideBarUnsupported => b"wide_bar",
        Error::InvalidBar => b"invalid_bar",
        Error::MmioMapFailed => b"mmio_map",
        Error::DmaAddressOutOfRange => b"dma_bounds",
        Error::ResetTimeout => b"reset_timeout",
        Error::InvalidMacAddress => b"invalid_mac",
        Error::InvalidInterruptRoute => b"invalid_irq_route",
        Error::NotInitialized => b"not_initialized",
        Error::TxTimeout => b"tx_timeout",
        Error::TxDeviceError => b"tx_device_error",
        Error::RxDeviceError => b"rx_device_error",
        Error::MalformedDescriptor => b"malformed_descriptor",
        Error::Frame(FrameError::TruncatedHeader) => b"frame_truncated",
        Error::Frame(FrameError::Oversize) => b"frame_oversize",
        Error::Frame(FrameError::DestinationBufferTooSmall) => b"rx_buffer_small",
        Error::Ring(_) => b"ring_error",
    });
}

fn fail(error: Error) -> ! {
    crate::serial_write(b"NORTHSTAR_E1000_TEST_FAIL reason=");
    write_error(error);
    crate::serial_write(b"\r\n");
    crate::exit_qemu(0x11)
}

fn fail_with_mac(reason: &[u8], mac: [u8; 6]) -> ! {
    crate::serial_write(b"NORTHSTAR_E1000_TEST_FAIL reason=");
    crate::serial_write(reason);
    crate::serial_write(b" mac=");
    write_mac(mac);
    crate::serial_write(b"\r\n");
    crate::exit_qemu(0x11)
}

fn fail_message(reason: &[u8]) -> ! {
    crate::serial_write(b"NORTHSTAR_E1000_TEST_FAIL reason=");
    crate::serial_write(reason);
    crate::serial_write(b"\r\n");
    crate::exit_qemu(0x11)
}

const NETWORK_ARP_POLL_LIMIT: usize = 500_000;
const NETWORK_ARP_RETRY_POLLS: usize = 25_000;
const NETWORK_PING_POLL_LIMIT: usize = 300_000;
const NETWORK_MALFORMED_POLL_LIMIT: usize = 200_000;
const NETWORK_ABSENT_POLL_LIMIT: usize = 40_000;
const NETWORK_ABSENT_RETRY_POLLS: usize = 10_000;
const NETWORK_ICMP_SEQUENCE: u16 = 7;
const NETWORK_TEST_PAYLOAD_MAGIC: &[u8; 16] = b"NSTAR-ICMP-ECHO!";
const NETWORK_FRAGMENTED_UDP_PAYLOAD_BYTES: usize = 4_097;
const NETWORK_FRAGMENTED_UDP_FRAME_BYTES: usize = crate::network::ETHERNET_HEADER_BYTES
    + crate::network::IPV4_HEADER_BYTES
    + crate::network::UDP_HEADER_BYTES
    + NETWORK_FRAGMENTED_UDP_PAYLOAD_BYTES;
const NETWORK_FRAGMENTED_UDP_POLL_LIMIT: usize = 500_000;
static mut NETWORK_FRAGMENTED_UDP_PAYLOAD: [u8; NETWORK_FRAGMENTED_UDP_PAYLOAD_BYTES] =
    [0; NETWORK_FRAGMENTED_UDP_PAYLOAD_BYTES];
static mut NETWORK_FRAGMENTED_UDP_TX: [u8; NETWORK_FRAGMENTED_UDP_FRAME_BYTES] =
    [0; NETWORK_FRAGMENTED_UDP_FRAME_BYTES];
static mut NETWORK_FRAGMENTED_UDP_REASSEMBLED: [u8; NETWORK_FRAGMENTED_UDP_FRAME_BYTES] =
    [0; NETWORK_FRAGMENTED_UDP_FRAME_BYTES];
static mut NETWORK_FRAGMENTED_UDP_REASSEMBLER: crate::network::Ipv4Reassembler =
    crate::network::Ipv4Reassembler::new();

enum NetworkTestError {
    Device(Error),
    Protocol(crate::network::ProtocolError),
}

fn network_ip_for_mac(mac: [u8; 6]) -> Option<[u8; 4]> {
    match mac[5] {
        1 => Some([192, 0, 2, 1]),
        2 => Some([192, 0, 2, 2]),
        _ => None,
    }
}

fn network_test_error(error: NetworkTestError) -> ! {
    crate::serial_write(b"NORTHSTAR_NET_TEST_FAIL reason=");
    match error {
        NetworkTestError::Device(error) => write_error(error),
        NetworkTestError::Protocol(error) => crate::serial_write(match error {
            crate::network::ProtocolError::Ethernet(FrameError::TruncatedHeader) => {
                b"ethernet_truncated"
            }
            crate::network::ProtocolError::Ethernet(FrameError::Oversize) => b"ethernet_oversize",
            crate::network::ProtocolError::Ethernet(FrameError::DestinationBufferTooSmall) => {
                b"ethernet_output_small"
            }
            crate::network::ProtocolError::ArpTruncated => b"arp_truncated",
            crate::network::ProtocolError::ArpUnsupportedHardware => b"arp_hardware_type",
            crate::network::ProtocolError::ArpUnsupportedProtocol => b"arp_protocol_type",
            crate::network::ProtocolError::ArpInvalidAddressLengths => b"arp_address_lengths",
            crate::network::ProtocolError::ArpUnsupportedOperation => b"arp_operation",
            crate::network::ProtocolError::ArpInvalidSourceMac => b"arp_source_mac",
            crate::network::ProtocolError::ArpInvalidSourceIp => b"arp_source_ip",
            crate::network::ProtocolError::Ipv4Truncated => b"ipv4_truncated",
            crate::network::ProtocolError::Ipv4InvalidVersion => b"ipv4_version",
            crate::network::ProtocolError::Ipv4InvalidHeaderLength => b"ipv4_ihl",
            crate::network::ProtocolError::Ipv4InvalidTotalLength => b"ipv4_total_length",
            crate::network::ProtocolError::Ipv4HeaderChecksum => b"ipv4_checksum",
            crate::network::ProtocolError::Ipv4FragmentsUnsupported => b"ipv4_fragment",
            crate::network::ProtocolError::Ipv4FragmentInvalid => b"ipv4_fragment_invalid",
            crate::network::ProtocolError::Ipv4FragmentationNeeded => b"ipv4_fragmentation_needed",
            crate::network::ProtocolError::Ipv4InvalidOptions => b"ipv4_options",
            crate::network::ProtocolError::IcmpTruncated => b"icmp_truncated",
            crate::network::ProtocolError::IcmpChecksum => b"icmp_checksum",
            crate::network::ProtocolError::UdpTruncated => b"udp_truncated",
            crate::network::ProtocolError::UdpInvalidLength => b"udp_length",
            crate::network::ProtocolError::UdpChecksum => b"udp_checksum",
            crate::network::ProtocolError::OutputBufferTooSmall => b"output_small",
            crate::network::ProtocolError::ArpCacheMiss => b"arp_cache_miss",
            crate::network::ProtocolError::NetworkUnreachable => b"network_unreachable",
            crate::network::ProtocolError::PayloadTooLarge => b"payload_oversize",
        }),
    }
    crate::serial_write(b"\r\n");
    crate::exit_qemu(0x11)
}

fn poll_network_frame(
    stack: &mut crate::network::NetworkStack,
    receive: &mut [u8; MAX_ETHERNET_FRAME_BYTES],
    transmit: &mut [u8; MAX_ETHERNET_FRAME_BYTES],
) -> Result<Option<(usize, crate::network::FrameKind)>, NetworkTestError> {
    let length = match e1000::receive_frame(receive) {
        Ok(Some(length)) => length,
        Ok(None) => return Ok(None),
        Err(error) => return Err(NetworkTestError::Device(error)),
    };
    let outcome = stack
        .process_frame(&receive[..length], transmit)
        .map_err(NetworkTestError::Protocol)?;
    if let Some(response_length) = outcome.response_len {
        e1000::send_frame(&transmit[..response_length]).map_err(NetworkTestError::Device)?;
    }
    Ok(Some((length, outcome.kind)))
}

fn run_network_pair(local_mac: [u8; 6], peer_mac: [u8; 6]) {
    let Some(local_ip) = network_ip_for_mac(local_mac) else {
        fail_message(b"network_unexpected_local_mac");
    };
    let Some(peer_ip) = network_ip_for_mac(peer_mac) else {
        fail_message(b"network_unexpected_peer_mac");
    };
    let mut stack = crate::network::NetworkStack::new(local_mac, local_ip);
    let mut receive = [0u8; MAX_ETHERNET_FRAME_BYTES];
    let mut transmit = [0u8; MAX_ETHERNET_FRAME_BYTES];
    let mut saw_peer_request = false;
    let mut saw_peer_reply = false;
    for poll in 0..NETWORK_ARP_POLL_LIMIT {
        if poll % NETWORK_ARP_RETRY_POLLS == 0 {
            let length = stack
                .build_arp_request(peer_ip, &mut transmit)
                .unwrap_or_else(|error| network_test_error(NetworkTestError::Protocol(error)));
            e1000::send_frame(&transmit[..length])
                .unwrap_or_else(|error| network_test_error(NetworkTestError::Device(error)));
        }
        match poll_network_frame(&mut stack, &mut receive, &mut transmit) {
            Ok(Some((_, crate::network::FrameKind::ArpRequest))) => saw_peer_request = true,
            Ok(Some((_, crate::network::FrameKind::ArpReply))) => saw_peer_reply = true,
            Ok(Some(_)) | Ok(None) => {}
            Err(error) => network_test_error(error),
        }
        if saw_peer_request && saw_peer_reply && stack.arp_lookup(peer_ip) == Some(peer_mac) {
            break;
        }
        core::hint::spin_loop();
    }
    if !saw_peer_request || !saw_peer_reply || stack.arp_lookup(peer_ip) != Some(peer_mac) {
        crate::serial_write(b"NORTHSTAR_NET_ARP_TIMEOUT ip=");
        crate::serial_write_u32(peer_ip[3] as u32);
        crate::serial_write(b" request=");
        crate::serial_write(if saw_peer_request { b"1" } else { b"0" });
        crate::serial_write(b" reply=");
        crate::serial_write(if saw_peer_reply { b"1" } else { b"0" });
        crate::serial_write(b" polls=");
        crate::serial_write_u32(NETWORK_ARP_POLL_LIMIT as u32);
        crate::serial_write(b"\r\n");
        crate::exit_qemu(0x11);
    }
    crate::serial_write(b"NORTHSTAR_NET_ARP_OK request_reply=1 cache_entries=");
    crate::serial_write_u32(stack.arp_cache_len() as u32);
    crate::serial_write(b" cache_capacity=");
    crate::serial_write_u32(stack.arp_cache_capacity() as u32);
    crate::serial_write(b"\r\n");

    let identifier = 0x4e00 | local_mac[5] as u16;
    let peer_identifier = 0x4e00 | peer_mac[5] as u16;
    let payload = network_test_payload(local_ip);
    let ping_length = stack
        .build_echo_request(
            peer_ip,
            identifier,
            NETWORK_ICMP_SEQUENCE,
            &payload,
            &mut transmit,
        )
        .unwrap_or_else(|error| network_test_error(NetworkTestError::Protocol(error)));
    e1000::send_frame(&transmit[..ping_length])
        .unwrap_or_else(|error| network_test_error(NetworkTestError::Device(error)));
    let peer_payload = network_test_payload(peer_ip);
    let mut saw_peer_echo = false;
    let mut saw_local_reply = false;
    for _ in 0..NETWORK_PING_POLL_LIMIT {
        match poll_network_frame(&mut stack, &mut receive, &mut transmit) {
            Ok(Some((length, crate::network::FrameKind::IcmpEchoRequest))) => {
                if !validate_echo_frame(
                    &receive[..length],
                    local_mac,
                    peer_mac,
                    peer_ip,
                    local_ip,
                    8,
                    peer_identifier,
                    NETWORK_ICMP_SEQUENCE,
                    &peer_payload,
                ) {
                    fail_message(b"network_peer_echo_request_mismatch");
                }
                saw_peer_echo = true;
            }
            Ok(Some((length, crate::network::FrameKind::IcmpEchoReply))) => {
                if !validate_echo_frame(
                    &receive[..length],
                    local_mac,
                    peer_mac,
                    peer_ip,
                    local_ip,
                    0,
                    identifier,
                    NETWORK_ICMP_SEQUENCE,
                    &payload,
                ) {
                    fail_message(b"network_echo_reply_mismatch");
                }
                saw_local_reply = true;
            }
            Ok(Some(_)) | Ok(None) => {}
            Err(error) => network_test_error(error),
        }
        if saw_peer_echo && saw_local_reply {
            break;
        }
        core::hint::spin_loop();
    }
    if !saw_peer_echo || !saw_local_reply {
        crate::serial_write(b"NORTHSTAR_NET_ICMP_TIMEOUT peer_request=");
        crate::serial_write(if saw_peer_echo { b"1" } else { b"0" });
        crate::serial_write(b" reply=");
        crate::serial_write(if saw_local_reply { b"1" } else { b"0" });
        crate::serial_write(b" polls=");
        crate::serial_write_u32(NETWORK_PING_POLL_LIMIT as u32);
        crate::serial_write(b"\r\n");
        crate::exit_qemu(0x11);
    }
    crate::serial_write(b"NORTHSTAR_NET_IPV4_ICMP_OK source=static payload=verified ip_checksum=valid icmp_checksum=valid udp=1 tcp=0\r\n");

    run_fragmented_udp_pair(
        &mut stack,
        local_mac,
        peer_mac,
        local_ip,
        peer_ip,
        &mut transmit,
    );

    send_malformed_network_frames(&mut stack, peer_ip, &mut transmit);
    let mut malformed_mask = 0u8;
    for _ in 0..NETWORK_MALFORMED_POLL_LIMIT {
        match e1000::receive_frame(&mut receive) {
            Ok(Some(length)) => match stack.process_frame(&receive[..length], &mut transmit) {
                Err(crate::network::ProtocolError::Ipv4HeaderChecksum) => malformed_mask |= 1,
                Err(crate::network::ProtocolError::IcmpChecksum) => malformed_mask |= 2,
                Err(crate::network::ProtocolError::Ipv4FragmentsUnsupported) => malformed_mask |= 4,
                Err(error) => network_test_error(NetworkTestError::Protocol(error)),
                Ok(_) => fail_message(b"malformed_network_frame_accepted"),
            },
            Ok(None) => {}
            Err(error) => network_test_error(NetworkTestError::Device(error)),
        }
        if malformed_mask == 7 {
            break;
        }
        core::hint::spin_loop();
    }
    if malformed_mask != 7 {
        crate::serial_write(b"NORTHSTAR_NET_MALFORMED_TIMEOUT mask=");
        crate::serial_write_hex(malformed_mask as u64);
        crate::serial_write(b"\r\n");
        crate::exit_qemu(0x11);
    }
    crate::serial_write(
        b"NORTHSTAR_NET_MALFORMED_OK ipv4_checksum=drop icmp_checksum=drop fragment=drop\r\n",
    );

    let absent_ip = [192, 0, 2, 99];
    let mut unexpected_reply = false;
    for poll in 0..NETWORK_ABSENT_POLL_LIMIT {
        if poll % NETWORK_ABSENT_RETRY_POLLS == 0 {
            let length = stack
                .build_arp_request(absent_ip, &mut transmit)
                .unwrap_or_else(|error| network_test_error(NetworkTestError::Protocol(error)));
            e1000::send_frame(&transmit[..length])
                .unwrap_or_else(|error| network_test_error(NetworkTestError::Device(error)));
        }
        match poll_network_frame(&mut stack, &mut receive, &mut transmit) {
            Ok(Some((_, crate::network::FrameKind::ArpReply))) => unexpected_reply = true,
            Ok(Some(_)) | Ok(None) => {}
            Err(error) => network_test_error(error),
        }
        if unexpected_reply {
            fail_message(b"absent_peer_unexpected_arp_reply");
        }
        if stack.arp_lookup(absent_ip).is_some() {
            fail_message(b"absent_peer_entered_arp_cache");
        }
        core::hint::spin_loop();
    }
    e1000::drain_tx().unwrap_or_else(|error| network_test_error(NetworkTestError::Device(error)));
    crate::serial_write(b"NORTHSTAR_NET_ABSENT_PEER_TIMEOUT polls=");
    crate::serial_write_u32(NETWORK_ABSENT_POLL_LIMIT as u32);
    crate::serial_write(b" retries=");
    crate::serial_write_u32((NETWORK_ABSENT_POLL_LIMIT / NETWORK_ABSENT_RETRY_POLLS) as u32);
    crate::serial_write(b" result=bounded_no_cache\r\n");
}

fn run_fragmented_udp_pair(
    stack: &mut crate::network::NetworkStack,
    local_mac: [u8; 6],
    peer_mac: [u8; 6],
    local_ip: [u8; 4],
    peer_ip: [u8; 4],
    transmit: &mut [u8; MAX_ETHERNET_FRAME_BYTES],
) {
    let source_port = 41_000 + local_mac[5] as u16;
    let destination_port = 42_000 + peer_mac[5] as u16;
    let payload = unsafe { &mut *core::ptr::addr_of_mut!(NETWORK_FRAGMENTED_UDP_PAYLOAD) };
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte = fragmented_udp_payload_byte(index, local_ip);
    }
    let tx = unsafe { &mut *core::ptr::addr_of_mut!(NETWORK_FRAGMENTED_UDP_TX) };
    let frame_length = stack
        .build_udp_datagram(peer_ip, source_port, destination_port, payload, tx)
        .unwrap_or_else(|error| network_test_error(NetworkTestError::Protocol(error)));
    match crate::network::send_fragmented_ethernet_frame(&tx[..frame_length], e1000::send_frame) {
        Ok(()) => {}
        Err(crate::network::Ipv4TransmitError::Device(error)) => {
            network_test_error(NetworkTestError::Device(error));
        }
        Err(crate::network::Ipv4TransmitError::Protocol(error)) => {
            network_test_error(NetworkTestError::Protocol(error));
        }
    }
    if let Err(error) = e1000::drain_tx() {
        network_test_error(NetworkTestError::Device(error));
    }
    unsafe {
        (&mut *core::ptr::addr_of_mut!(NETWORK_FRAGMENTED_UDP_REASSEMBLER)).reset();
    }

    let mut receive = [0u8; MAX_ETHERNET_FRAME_BYTES];
    let mut fragments_seen = 0u32;
    let mut received = false;
    for _ in 0..NETWORK_FRAGMENTED_UDP_POLL_LIMIT {
        let length = match e1000::receive_frame(&mut receive) {
            Ok(Some(length)) => length,
            Ok(None) => {
                core::hint::spin_loop();
                continue;
            }
            Err(error) => network_test_error(NetworkTestError::Device(error)),
        };
        let reassembly = unsafe {
            (&mut *core::ptr::addr_of_mut!(NETWORK_FRAGMENTED_UDP_REASSEMBLER)).ingest(
                &receive[..length],
                1,
                local_mac,
                local_ip,
                stack.broadcast_ip(),
            )
        };
        match reassembly {
            crate::network::Ipv4ReassemblyOutcome::NotFragment => {}
            crate::network::Ipv4ReassemblyOutcome::Pending => {
                fragments_seen += 1;
            }
            crate::network::Ipv4ReassemblyOutcome::Dropped(_) => {
                fail_message(b"valid_udp_fragment_dropped");
            }
            crate::network::Ipv4ReassemblyOutcome::Complete(index) => {
                fragments_seen += 1;
                let reassembled =
                    unsafe { &mut *core::ptr::addr_of_mut!(NETWORK_FRAGMENTED_UDP_REASSEMBLED) };
                let frame_length = unsafe {
                    (&mut *core::ptr::addr_of_mut!(NETWORK_FRAGMENTED_UDP_REASSEMBLER))
                        .finish_into(index, reassembled)
                }
                .unwrap_or_else(|error| network_test_error(NetworkTestError::Protocol(error)));
                let completed_frame = &reassembled[..frame_length];
                let outcome = stack
                    .process_frame(completed_frame, transmit)
                    .unwrap_or_else(|error| network_test_error(NetworkTestError::Protocol(error)));
                if outcome.kind != crate::network::FrameKind::UdpDatagram {
                    fail_message(b"reassembled_datagram_not_udp");
                }
                validate_fragmented_udp_datagram(
                    completed_frame,
                    local_mac,
                    peer_mac,
                    local_ip,
                    peer_ip,
                    42_000 + local_mac[5] as u16,
                    41_000 + peer_mac[5] as u16,
                );
                if unsafe {
                    (&*core::ptr::addr_of!(NETWORK_FRAGMENTED_UDP_REASSEMBLER)).active_contexts()
                } != 0
                {
                    fail_message(b"reassembly_context_not_released");
                }
                received = true;
                break;
            }
        }
    }
    if !received {
        crate::serial_write(b"NORTHSTAR_NET_FRAGMENTED_UDP_TIMEOUT fragments=");
        crate::serial_write_u32(fragments_seen);
        crate::serial_write(b" contexts=");
        crate::serial_write_u32(unsafe {
            (&*core::ptr::addr_of!(NETWORK_FRAGMENTED_UDP_REASSEMBLER)).active_contexts() as u32
        });
        crate::serial_write(b"\r\n");
        crate::exit_qemu(0x11);
    }
    if fragments_seen != 3 {
        crate::serial_write(b"NORTHSTAR_NET_FRAGMENTED_UDP_FRAGMENT_COUNT_FAIL actual=");
        crate::serial_write_u32(fragments_seen);
        crate::serial_write(b" expected=3\r\n");
        crate::exit_qemu(0x11);
    }
    crate::serial_write(b"NORTHSTAR_NET_IPV4_FRAGMENT_UDP_OK fragments=");
    crate::serial_write_u32(fragments_seen);
    crate::serial_write(b" payload_bytes=");
    crate::serial_write_u32(NETWORK_FRAGMENTED_UDP_PAYLOAD_BYTES as u32);
    crate::serial_write(
        b" checksum=valid exact=1 tx_path=shared_ipv4_fragmenter reassembled_before_udp=1\r\n",
    );
}

fn validate_fragmented_udp_datagram(
    frame: &[u8],
    local_mac: [u8; 6],
    peer_mac: [u8; 6],
    local_ip: [u8; 4],
    peer_ip: [u8; 4],
    expected_destination_port: u16,
    expected_source_port: u16,
) {
    let ethernet = crate::network::parse_ethernet_header_reassembled(frame)
        .unwrap_or_else(|_| fail_message(b"fragmented_udp_ethernet_invalid"));
    if ethernet.destination != local_mac
        || ethernet.source != peer_mac
        || ethernet.ether_type != crate::network::ETHERNET_TYPE_IPV4
    {
        fail_message(b"fragmented_udp_ethernet_mismatch");
    }
    let ipv4 = crate::network::parse_ipv4_packet(&frame[crate::network::ETHERNET_HEADER_BYTES..])
        .unwrap_or_else(|error| network_test_error(NetworkTestError::Protocol(error)));
    if ipv4.source != peer_ip || ipv4.destination != local_ip || ipv4.protocol != 17 {
        fail_message(b"fragmented_udp_ipv4_mismatch");
    }
    let udp = crate::network::parse_udp_packet(ipv4.source, ipv4.destination, ipv4.payload)
        .unwrap_or_else(|error| network_test_error(NetworkTestError::Protocol(error)));
    if udp.source_port != expected_source_port
        || udp.destination_port != expected_destination_port
        || udp.payload.len() != NETWORK_FRAGMENTED_UDP_PAYLOAD_BYTES
    {
        fail_message(b"fragmented_udp_transport_mismatch");
    }
    for (index, actual) in udp.payload.iter().enumerate() {
        if *actual != fragmented_udp_payload_byte(index, peer_ip) {
            fail_message(b"fragmented_udp_payload_mismatch");
        }
    }
}

fn fragmented_udp_payload_byte(index: usize, source_ip: [u8; 4]) -> u8 {
    const MAGIC: &[u8; 16] = b"NSTAR-UDP-FRAG!!";
    match index {
        0..=15 => MAGIC[index],
        16..=19 => source_ip[index - 16],
        _ => (index as u8).wrapping_mul(37).wrapping_add(source_ip[3]),
    }
}

fn network_test_payload(source_ip: [u8; 4]) -> [u8; 32] {
    let mut payload = [0u8; 32];
    payload[..NETWORK_TEST_PAYLOAD_MAGIC.len()].copy_from_slice(NETWORK_TEST_PAYLOAD_MAGIC);
    payload[16..20].copy_from_slice(&source_ip);
    payload[20..22].copy_from_slice(&NETWORK_ICMP_SEQUENCE.to_be_bytes());
    for (index, byte) in payload[22..].iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(17).wrapping_add(source_ip[3]);
    }
    payload
}

fn validate_echo_frame(
    frame: &[u8],
    local_mac: [u8; 6],
    peer_mac: [u8; 6],
    source_ip: [u8; 4],
    destination_ip: [u8; 4],
    kind: u8,
    identifier: u16,
    sequence: u16,
    expected_payload: &[u8],
) -> bool {
    let Ok(ethernet) = crate::network::parse_ethernet_header(frame) else {
        return false;
    };
    if ethernet.destination != local_mac
        || ethernet.source != peer_mac
        || ethernet.ether_type != crate::network::ETHERNET_TYPE_IPV4
    {
        return false;
    }
    let Ok(ip) = crate::network::parse_ipv4_packet(&frame[crate::network::ETHERNET_HEADER_BYTES..])
    else {
        return false;
    };
    if ip.source != source_ip
        || ip.destination != destination_ip
        || ip.protocol != 1
        || crate::network::internet_checksum(&frame[14..34]) != 0
    {
        return false;
    }
    let Ok(icmp) = crate::network::parse_icmp_packet(ip.payload) else {
        return false;
    };
    icmp.kind == kind
        && icmp.code == 0
        && icmp.identifier == identifier
        && icmp.sequence == sequence
        && icmp.payload == expected_payload
        && crate::network::internet_checksum(ip.payload) == 0
}

fn send_malformed_network_frames(
    stack: &crate::network::NetworkStack,
    peer_ip: [u8; 4],
    transmit: &mut [u8; MAX_ETHERNET_FRAME_BYTES],
) {
    let identifier = 0x7f00 | stack.local_mac()[5] as u16;
    let length = stack
        .build_echo_request(peer_ip, identifier, 31, b"bad-ipv4-checksum", transmit)
        .unwrap_or_else(|error| network_test_error(NetworkTestError::Protocol(error)));
    transmit[24] ^= 1;
    e1000::send_frame(&transmit[..length])
        .unwrap_or_else(|error| network_test_error(NetworkTestError::Device(error)));

    let length = stack
        .build_echo_request(peer_ip, identifier, 32, b"bad-icmp-checksum", transmit)
        .unwrap_or_else(|error| network_test_error(NetworkTestError::Protocol(error)));
    transmit[14 + crate::network::IPV4_HEADER_BYTES + 2] ^= 1;
    e1000::send_frame(&transmit[..length])
        .unwrap_or_else(|error| network_test_error(NetworkTestError::Device(error)));

    let length = stack
        .build_echo_request(peer_ip, identifier, 33, b"unsupported-fragment", transmit)
        .unwrap_or_else(|error| network_test_error(NetworkTestError::Protocol(error)));
    let ip = &mut transmit[14..14 + crate::network::IPV4_HEADER_BYTES];
    ip[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    ip[10..12].fill(0);
    let checksum = crate::network::internet_checksum(ip);
    ip[10..12].copy_from_slice(&checksum.to_be_bytes());
    e1000::send_frame(&transmit[..length])
        .unwrap_or_else(|error| network_test_error(NetworkTestError::Device(error)));
}
