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
