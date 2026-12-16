//! Boot-time integration tests for the polling e1000 driver.

use crate::e1000::{self, DeviceInfo, Error};
use crate::network::{parse_ethernet_header, FrameError, MAX_ETHERNET_FRAME_BYTES};

const TEST_ETHERTYPE: u16 = 0x88b5;
const TEST_FRAME_COUNT: usize = 12;
const TEST_ROUNDS: usize = 2;
const TEST_RETRIES: usize = 8;
const TEST_POLL_SPINS: usize = 250_000;
const TEST_STARTUP_SPINS: usize = 20_000_000;
const NO_LINK_POLL_LIMIT: usize = 250_000;
const PAYLOAD_MAGIC: &[u8; 8] = b"NSTARL2!";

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
    crate::serial_write(b" ring=8 max_frame=1514\r\n");
    // Both QEMU VMs are resumed by separate QMP connections. Give the slower
    // peer time to finish reset, PCI bus-master enable, and RX ring setup before
    // the first test frame can be sent and dropped during initialization.
    for _ in 0..TEST_STARTUP_SPINS {
        core::hint::spin_loop();
    }

    let mut seen = 0u16;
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
                            seen |= 1u16 << received_sequence;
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
    crate::serial_write(b"NORTHSTAR_E1000_RX_MATCH frames=");
    crate::serial_write_u32(rx_packets as u32);
    crate::serial_write(b" matched_bytes=");
    crate::serial_write_u32(matched_bytes.min(u32::MAX as u64) as u32);
    crate::serial_write(b" payload=byte_exact rx_ring_wraps=");
    crate::serial_write_u32(rx_wraps);
    crate::serial_write(b" rx_errors=");
    crate::serial_write_u32(rx_errors as u32);
    crate::serial_write(b"\r\n");
    crate::serial_write(b"NORTHSTAR_E1000_TWO_NODE_OK protocol=raw_ethernet ethertype=0x88b5 nodes=2 tx_rx=bidirectional payload_match=exact ip=0 tcp=0\r\n");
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

const fn complete_mask() -> u16 {
    (1u16 << TEST_FRAME_COUNT) - 1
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
