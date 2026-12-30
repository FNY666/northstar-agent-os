#[path = "../src/usb_msc.rs"]
mod usb_msc;

use usb_msc::{
    find_bot_endpoints, inquiry_cdb, parse_csw, parse_read_capacity10, read10_cdb,
    read_capacity10_cdb, request_sense_cdb, test_unit_ready_cdb, BotError, BulkEndpoints, Cbw,
    CswStatus, DescriptorError, CBW_BYTES, CSW_BYTES,
};

fn interface(
    number: u8,
    alternate: u8,
    endpoint_count: u8,
    class: u8,
    subclass: u8,
    protocol: u8,
) -> Vec<u8> {
    vec![
        9,
        4,
        number,
        alternate,
        endpoint_count,
        class,
        subclass,
        protocol,
        0,
    ]
}

fn endpoint(address: u8, attributes: u8, packet_size: u16) -> Vec<u8> {
    let [lo, hi] = packet_size.to_le_bytes();
    vec![7, 5, address, attributes, lo, hi, 0]
}

fn configuration(descriptors: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = vec![9, 2, 0, 0, 0, 7, 0, 0x80, 50];
    for descriptor in descriptors {
        bytes.extend_from_slice(descriptor);
    }
    let total = bytes.len() as u16;
    bytes[2..4].copy_from_slice(&total.to_le_bytes());
    bytes
}

fn bot_descriptors(in_packet: u16, out_packet: u16) -> Vec<Vec<u8>> {
    vec![
        interface(3, 0, 2, 0x08, 0x06, 0x50),
        endpoint(0x81, 2, in_packet),
        endpoint(0x02, 2, out_packet),
    ]
}

fn assert_unsupported(descriptors: &[Vec<u8>], speed: u8) {
    assert_eq!(
        find_bot_endpoints(&configuration(descriptors), speed),
        Err(DescriptorError::Unsupported)
    );
}

#[test]
fn finds_bot_interface_separated_by_other_interfaces_and_ignores_alt_settings() {
    let descriptors = vec![
        interface(0, 0, 1, 0xff, 0, 0),
        endpoint(0x83, 2, 64),
        // A class-matching nonzero alternate setting is not the BOT interface.
        interface(3, 1, 1, 0x08, 0x06, 0x50),
        endpoint(0x00, 3, 7),
        interface(1, 0, 0, 0x03, 0x01, 0x01),
        interface(3, 0, 2, 0x08, 0x06, 0x50),
        endpoint(0x81, 2, 64),
        endpoint(0x02, 2, 64),
    ];
    assert_eq!(
        find_bot_endpoints(&configuration(&descriptors), 2),
        Ok(BulkEndpoints {
            configuration_value: 7,
            interface_number: 3,
            bulk_in_address: 0x81,
            bulk_in_max_packet_size: 64,
            bulk_out_address: 0x02,
            bulk_out_max_packet_size: 64,
        })
    );
}

#[test]
fn accepts_all_full_speed_bulk_packet_sizes_and_high_speed_512() {
    for packet_size in [8, 16, 32, 64] {
        let result = find_bot_endpoints(
            &configuration(&bot_descriptors(packet_size, packet_size)),
            2,
        );
        assert_eq!(result.unwrap().bulk_in_max_packet_size, packet_size);
    }
    let result = find_bot_endpoints(&configuration(&bot_descriptors(512, 512)), 3).unwrap();
    assert_eq!(result.bulk_in_max_packet_size, 512);
    assert_eq!(result.bulk_out_max_packet_size, 512);
}

#[test]
fn descriptor_header_and_total_lengths_are_checked() {
    let valid = configuration(&bot_descriptors(64, 64));
    let mut truncated = valid.clone();
    truncated.pop();
    assert_eq!(
        find_bot_endpoints(&truncated, 2),
        Err(DescriptorError::Malformed)
    );

    let mut wrong_total = valid.clone();
    wrong_total[2] = wrong_total[2].wrapping_add(1);
    assert_eq!(
        find_bot_endpoints(&wrong_total, 2),
        Err(DescriptorError::Malformed)
    );

    let mut short_config = valid.clone();
    short_config[0] = 8;
    assert_eq!(
        find_bot_endpoints(&short_config, 2),
        Err(DescriptorError::Malformed)
    );

    let mut wrong_type = valid.clone();
    wrong_type[1] = 4;
    assert_eq!(
        find_bot_endpoints(&wrong_type, 2),
        Err(DescriptorError::Malformed)
    );

    let mut config_overrun = valid.clone();
    config_overrun[0] = 10;
    assert_eq!(
        find_bot_endpoints(&config_overrun, 2),
        Err(DescriptorError::Malformed)
    );

    let mut extended_config_header = valid.clone();
    extended_config_header.insert(9, 0);
    extended_config_header[0] = 10;
    let total = extended_config_header.len() as u16;
    extended_config_header[2..4].copy_from_slice(&total.to_le_bytes());
    assert_eq!(
        find_bot_endpoints(&extended_config_header, 2),
        Err(DescriptorError::Malformed)
    );

    let mut incomplete_tail = configuration(&bot_descriptors(64, 64));
    incomplete_tail.push(1);
    let new_total = incomplete_tail.len() as u16;
    incomplete_tail[2..4].copy_from_slice(&new_total.to_le_bytes());
    assert_eq!(
        find_bot_endpoints(&incomplete_tail, 2),
        Err(DescriptorError::Malformed)
    );
}

#[test]
fn rejects_missing_or_duplicate_bulk_endpoints() {
    assert_unsupported(
        &[interface(0, 0, 1, 0x08, 0x06, 0x50), endpoint(0x81, 2, 64)],
        2,
    );
    assert_unsupported(
        &[
            interface(0, 0, 3, 0x08, 0x06, 0x50),
            endpoint(0x81, 2, 64),
            endpoint(0x82, 2, 64),
            endpoint(0x01, 2, 64),
        ],
        2,
    );
    assert_unsupported(
        &[
            interface(0, 0, 3, 0x08, 0x06, 0x50),
            endpoint(0x81, 2, 64),
            endpoint(0x81, 2, 64),
            endpoint(0x01, 2, 64),
        ],
        2,
    );
}

#[test]
fn rejects_nonbulk_zero_or_reserved_endpoint_addresses_and_invalid_packet_sizes() {
    assert_unsupported(
        &[
            interface(0, 0, 2, 0x08, 0x06, 0x50),
            endpoint(0x81, 3, 64),
            endpoint(0x01, 2, 64),
        ],
        2,
    );
    assert_unsupported(
        &[
            interface(0, 0, 2, 0x08, 0x06, 0x50),
            endpoint(0x00, 2, 64),
            endpoint(0x01, 2, 64),
        ],
        2,
    );
    assert_unsupported(
        &[
            interface(0, 0, 2, 0x08, 0x06, 0x50),
            endpoint(0x91, 2, 64),
            endpoint(0x01, 2, 64),
        ],
        2,
    );
    assert_unsupported(&bot_descriptors(512, 64), 2);
    assert_unsupported(&bot_descriptors(64, 64 | 0x0800), 2);
    assert_unsupported(&bot_descriptors(0, 64), 2);
    assert_unsupported(&bot_descriptors(64, 64), 4);
}

#[test]
fn rejects_multiple_matching_interfaces_and_reports_no_match() {
    let mut descriptors = bot_descriptors(64, 64);
    descriptors.extend(bot_descriptors(64, 64));
    assert_unsupported(&descriptors, 2);

    let no_bot = configuration(&[interface(0, 0, 0, 0xff, 0, 0)]);
    assert_eq!(
        find_bot_endpoints(&no_bot, 2),
        Err(DescriptorError::NoBotInterface)
    );
}

#[test]
fn malformed_descriptor_lengths_are_rejected() {
    let mut descriptors = bot_descriptors(64, 64);
    descriptors[1][0] = 6;
    assert_eq!(
        find_bot_endpoints(&configuration(&descriptors), 2),
        Err(DescriptorError::Malformed)
    );

    let mut short_interface = bot_descriptors(64, 64);
    short_interface[0][0] = 8;
    assert_eq!(
        find_bot_endpoints(&configuration(&short_interface), 2),
        Err(DescriptorError::Malformed)
    );

    let mut long_interface = bot_descriptors(64, 64);
    long_interface[0][0] = 10;
    long_interface[0].push(0);
    assert_eq!(
        find_bot_endpoints(&configuration(&long_interface), 2),
        Err(DescriptorError::Malformed)
    );

    let mut zero_length = configuration(&bot_descriptors(64, 64));
    zero_length[9] = 0;
    assert_eq!(
        find_bot_endpoints(&zero_length, 2),
        Err(DescriptorError::Malformed)
    );
}

#[test]
fn cbw_serializes_fields_little_endian_and_zero_fills() {
    let cdb = [0x12, 0x34, 0x56];
    let cbw = Cbw::new(0x1234_5678, 0x90ab_cdef, true, 7, &cdb).unwrap();
    let bytes = cbw.as_bytes();
    assert_eq!(bytes.len(), CBW_BYTES);
    assert_eq!(&bytes[0..4], &[0x55, 0x53, 0x42, 0x43]);
    assert_eq!(&bytes[4..8], &[0x78, 0x56, 0x34, 0x12]);
    assert_eq!(&bytes[8..12], &[0xef, 0xcd, 0xab, 0x90]);
    assert_eq!(&bytes[12..15], &[0x80, 7, 3]);
    assert_eq!(&bytes[15..18], &cdb);
    assert!(bytes[18..].iter().all(|byte| *byte == 0));

    let cdb16 = [0xa5; 16];
    let cbw_out = Cbw::new(0, 0, false, 15, &cdb16).unwrap();
    assert_eq!(&cbw_out.as_bytes()[12..15], &[0, 15, 16]);
    assert_eq!(&cbw_out.as_bytes()[15..31], &cdb16);
}

#[test]
fn cbw_rejects_all_out_of_range_arguments() {
    assert_eq!(
        Cbw::new(0, 0, false, 16, &[0]),
        Err(BotError::InvalidArgument)
    );
    assert_eq!(
        Cbw::new(0, 0, false, 0, &[]),
        Err(BotError::InvalidArgument)
    );
    assert_eq!(
        Cbw::new(0, 0, false, 0, &[0; 17]),
        Err(BotError::InvalidArgument)
    );
}

fn csw(tag: u32, residue: u32, status: u8) -> [u8; CSW_BYTES] {
    let mut bytes = [0u8; CSW_BYTES];
    bytes[0..4].copy_from_slice(&0x5342_5355u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&tag.to_le_bytes());
    bytes[8..12].copy_from_slice(&residue.to_le_bytes());
    bytes[12] = status;
    bytes
}

#[test]
fn parses_csw_pass_fail_and_rejects_invalid_signature_tag_residue_or_status() {
    assert_eq!(
        parse_csw(&csw(0x1234_5678, 2, 0), 0x1234_5678, 8),
        Ok(usb_msc::CswResult {
            residue: 2,
            status: CswStatus::Passed
        })
    );
    assert_eq!(
        parse_csw(&csw(4, 0, 1), 4, 0),
        Ok(usb_msc::CswResult {
            residue: 0,
            status: CswStatus::Failed
        })
    );

    let mut bad_signature = csw(4, 0, 0);
    bad_signature[0] ^= 1;
    assert_eq!(
        parse_csw(&bad_signature, 4, 0),
        Err(BotError::BadCswSignature)
    );
    assert_eq!(
        parse_csw(&csw(5, 0, 0), 4, 0),
        Err(BotError::CswTagMismatch)
    );
    assert_eq!(parse_csw(&csw(4, 9, 0), 4, 8), Err(BotError::CswResidue));
    assert_eq!(parse_csw(&csw(4, 0, 2), 4, 0), Err(BotError::PhaseError));
    assert_eq!(
        parse_csw(&csw(4, 0, 3), 4, 0),
        Err(BotError::InvalidArgument)
    );
}

#[test]
fn cdb_helpers_and_read_capacity_are_exact_and_bounded() {
    assert_eq!(inquiry_cdb(), [0x12, 0, 0, 0, 36, 0]);
    assert_eq!(test_unit_ready_cdb(), [0; 6]);
    assert_eq!(request_sense_cdb(), [0x03, 0, 0, 0, 18, 0]);
    assert_eq!(read_capacity10_cdb(), [0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

    assert_eq!(parse_read_capacity10(&[0, 0, 0, 0, 0, 0, 2, 0]), Ok(1));
    assert_eq!(parse_read_capacity10(&[0, 0, 0, 9, 0, 0, 2, 0]), Ok(10));
    assert_eq!(
        parse_read_capacity10(&[0, 0, 0, 9, 0, 0, 1, 0]),
        Err(BotError::UnsupportedCapacity)
    );
    assert_eq!(
        parse_read_capacity10(&[0xff, 0xff, 0xff, 0xff, 0, 0, 2, 0]),
        Err(BotError::UnsupportedCapacity)
    );
}

#[test]
fn read10_checks_lba_range_and_uses_big_endian_fields() {
    let cdb = read10_cdb(0x1234_5678, 0x0203, 0x1234_587b).unwrap();
    assert_eq!(cdb[0], 0x28);
    assert_eq!(&cdb[2..6], &[0x12, 0x34, 0x56, 0x78]);
    assert_eq!(&cdb[7..9], &[0x02, 0x03]);

    assert!(read10_cdb(0, 1, 1).is_ok());
    assert_eq!(read10_cdb(1, 1, 1), Err(BotError::OutOfRange));
    assert_eq!(read10_cdb(0, 0, 1), Err(BotError::InvalidArgument));
    assert_eq!(read10_cdb(u32::MAX, 1, u32::MAX), Err(BotError::OutOfRange));
    assert_eq!(read10_cdb(0, 1, 0), Err(BotError::InvalidCapacity));
}

mod readonly_policy_tests {
    use super::usb_msc::{ReadOnlyDevice, ReadOnlyError, SectorReader, SECTOR_SIZE};
    use std::cell::Cell;
    use std::rc::Rc;

    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    struct Calls {
        sector_count: usize,
        read_sector: usize,
        read_sectors: usize,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum FakeError {
        InvalidLength,
    }

    struct FakeReader {
        calls: Rc<Cell<Calls>>,
        sectors: u32,
    }

    impl FakeReader {
        fn bump(&self, update: impl FnOnce(&mut Calls)) {
            let mut calls = self.calls.get();
            update(&mut calls);
            self.calls.set(calls);
        }
    }

    impl SectorReader for FakeReader {
        type Error = FakeError;

        fn sector_count(&self) -> u32 {
            self.bump(|calls| calls.sector_count += 1);
            self.sectors
        }

        fn read_sector(
            &mut self,
            lba: u32,
            sector: &mut [u8; SECTOR_SIZE],
        ) -> Result<(), Self::Error> {
            self.bump(|calls| calls.read_sector += 1);
            sector.fill(lba as u8);
            Ok(())
        }

        fn read_sectors(&mut self, lba: u32, buffer: &mut [u8]) -> Result<(), Self::Error> {
            self.bump(|calls| calls.read_sectors += 1);
            if buffer.len() % SECTOR_SIZE != 0 {
                return Err(FakeError::InvalidLength);
            }
            for (index, sector) in buffer.chunks_exact_mut(SECTOR_SIZE).enumerate() {
                sector.fill(lba.wrapping_add(index as u32) as u8);
            }
            Ok(())
        }
    }

    #[test]
    fn reads_are_delegated_but_every_write_and_flush_is_denied_without_calls() {
        let calls = Rc::new(Cell::new(Calls::default()));
        let reader = FakeReader {
            calls: Rc::clone(&calls),
            sectors: 64,
        };
        let mut device = ReadOnlyDevice::new(reader);

        assert_eq!(device.sector_count(), 64);
        let mut sector = [0u8; SECTOR_SIZE];
        device.read_sector(5, &mut sector).unwrap();
        assert_eq!(sector, [5; SECTOR_SIZE]);

        let mut batch = [0u8; SECTOR_SIZE * 2];
        device.read_sectors(7, &mut batch).unwrap();
        assert!(batch[..SECTOR_SIZE].iter().all(|byte| *byte == 7));
        assert!(batch[SECTOR_SIZE..].iter().all(|byte| *byte == 8));
        assert_eq!(
            calls.get(),
            Calls {
                sector_count: 1,
                read_sector: 1,
                read_sectors: 1,
            }
        );

        let calls_before_rejected_mutations = calls.get();
        assert_eq!(
            device.write_sector(5, &[0xaa; SECTOR_SIZE]),
            Err(ReadOnlyError::ReadOnly)
        );
        assert_eq!(
            device.write_sectors(5, &[0xbb; SECTOR_SIZE]),
            Err(ReadOnlyError::ReadOnly)
        );
        assert_eq!(device.write_sectors(0, &[]), Err(ReadOnlyError::ReadOnly));
        assert_eq!(
            device.write_sectors(0, &[0xcc]),
            Err(ReadOnlyError::ReadOnly)
        );
        assert_eq!(
            device.write_sectors(0, &[0xdd; SECTOR_SIZE - 1]),
            Err(ReadOnlyError::ReadOnly)
        );
        assert_eq!(
            device.write_sectors(0, &[0xee; SECTOR_SIZE + 1]),
            Err(ReadOnlyError::ReadOnly)
        );
        assert_eq!(device.flush(), Err(ReadOnlyError::ReadOnly));
        assert_eq!(calls.get(), calls_before_rejected_mutations);
    }

    #[test]
    fn read_transport_errors_are_preserved() {
        let calls = Rc::new(Cell::new(Calls::default()));
        let reader = FakeReader { calls, sectors: 1 };
        let mut device = ReadOnlyDevice::new(reader);
        let mut invalid = [0u8; SECTOR_SIZE - 1];
        assert_eq!(
            device.read_sectors(0, &mut invalid),
            Err(ReadOnlyError::Transport(FakeError::InvalidLength))
        );
    }
}
