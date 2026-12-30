#[path = "../src/acpi.rs"]
mod acpi;

use acpi::{parse_madt, parse_root_table, parse_rsdp, Error};

fn set_checksum(bytes: &mut [u8], offset: usize) {
    bytes[offset] = 0;
    let sum = bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    bytes[offset] = 0u8.wrapping_sub(sum);
}

fn acpi_header(signature: &[u8; 4], length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    bytes[0..4].copy_from_slice(signature);
    bytes[4..8].copy_from_slice(&(length as u32).to_le_bytes());
    bytes[8] = 1;
    bytes[10..16].copy_from_slice(b"NSTAR ");
    bytes
}

fn legacy_rsdp(rsdt: u32) -> Vec<u8> {
    let mut bytes = vec![0u8; 20];
    bytes[0..8].copy_from_slice(b"RSD PTR ");
    bytes[9..15].copy_from_slice(b"NSTAR ");
    bytes[15] = 0;
    bytes[16..20].copy_from_slice(&rsdt.to_le_bytes());
    set_checksum(&mut bytes, 8);
    bytes
}

fn extended_rsdp(rsdt: u32, xsdt: u64) -> Vec<u8> {
    let mut bytes = vec![0u8; 36];
    bytes[0..8].copy_from_slice(b"RSD PTR ");
    bytes[9..15].copy_from_slice(b"NSTAR ");
    bytes[15] = 2;
    bytes[16..20].copy_from_slice(&rsdt.to_le_bytes());
    bytes[20..24].copy_from_slice(&36u32.to_le_bytes());
    bytes[24..32].copy_from_slice(&xsdt.to_le_bytes());
    bytes[8] = 0;
    let base_sum = bytes[..20]
        .iter()
        .fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    bytes[8] = 0u8.wrapping_sub(base_sum);
    set_checksum(&mut bytes, 32);
    bytes
}

fn local_processor(flags: u32) -> Vec<u8> {
    let mut entry = vec![0u8; 8];
    entry[0] = 0;
    entry[1] = 8;
    entry[2] = 0;
    entry[3] = 0;
    entry[4..8].copy_from_slice(&flags.to_le_bytes());
    entry
}

fn io_apic() -> Vec<u8> {
    let mut entry = vec![0u8; 12];
    entry[0] = 1;
    entry[1] = 12;
    entry[2] = 2;
    entry[4..8].copy_from_slice(&0xfec0_0000u32.to_le_bytes());
    entry[8..12].copy_from_slice(&24u32.to_le_bytes());
    entry
}

fn isa_override(source: u8, gsi: u32, flags: u16) -> Vec<u8> {
    let mut entry = vec![0u8; 10];
    entry[0] = 2;
    entry[1] = 10;
    entry[2] = 0;
    entry[3] = source;
    entry[4..8].copy_from_slice(&gsi.to_le_bytes());
    entry[8..10].copy_from_slice(&flags.to_le_bytes());
    entry
}

fn address_override(address: u64) -> Vec<u8> {
    let mut entry = vec![0u8; 12];
    entry[0] = 5;
    entry[1] = 12;
    entry[4..12].copy_from_slice(&address.to_le_bytes());
    entry
}

fn madt(entries: &[Vec<u8>], base: u32) -> Vec<u8> {
    let entries_len: usize = entries.iter().map(Vec::len).sum();
    let mut bytes = acpi_header(b"APIC", 44 + entries_len);
    bytes[36..40].copy_from_slice(&base.to_le_bytes());
    bytes[40..44].copy_from_slice(&1u32.to_le_bytes());
    let mut cursor = 44;
    for entry in entries {
        bytes[cursor..cursor + entry.len()].copy_from_slice(entry);
        cursor += entry.len();
    }
    set_checksum(&mut bytes, 9);
    bytes
}

#[test]
fn parses_checksum_valid_legacy_rsdp() {
    let parsed = parse_rsdp(&legacy_rsdp(0x1234_5000)).unwrap();
    assert_eq!(parsed.address, 0x1234_5000);
    assert_eq!(parsed.entry_bytes, 4);
}

#[test]
fn prefers_checksum_valid_xsdt_from_extended_rsdp() {
    let parsed = parse_rsdp(&extended_rsdp(0x1234_5000, 0x1_2345_6000)).unwrap();
    assert_eq!(parsed.address, 0x1_2345_6000);
    assert_eq!(parsed.entry_bytes, 8);
}

#[test]
fn extended_rsdp_falls_back_to_rsdt_when_xsdt_is_absent() {
    let parsed = parse_rsdp(&extended_rsdp(0x1234_5000, 0)).unwrap();
    assert_eq!(parsed.address, 0x1234_5000);
    assert_eq!(parsed.entry_bytes, 4);
}

#[test]
fn rejects_bad_rsdp_signature_checksum_length_and_empty_roots() {
    let mut bad_signature = legacy_rsdp(0x1000);
    bad_signature[0] = b'X';
    assert_eq!(parse_rsdp(&bad_signature), Err(Error::InvalidRsdp));

    let mut bad_checksum = legacy_rsdp(0x1000);
    bad_checksum[19] ^= 1;
    assert_eq!(parse_rsdp(&bad_checksum), Err(Error::InvalidRsdp));

    let mut bad_extended = extended_rsdp(0x1000, 0x2000);
    bad_extended[20..24].copy_from_slice(&4097u32.to_le_bytes());
    assert_eq!(parse_rsdp(&bad_extended), Err(Error::InvalidRsdp));

    assert_eq!(parse_rsdp(&legacy_rsdp(0)), Err(Error::InvalidRsdp));
    assert_eq!(parse_rsdp(&extended_rsdp(0, 0)), Err(Error::InvalidRsdp));
}

#[test]
fn rejects_extended_rsdp_checksum_corruption() {
    let mut bytes = extended_rsdp(0x1000, 0x2000);
    bytes[35] ^= 1;
    assert_eq!(parse_rsdp(&bytes), Err(Error::InvalidRsdp));
}

#[test]
fn parses_checksum_valid_xsdt_entries_with_bounds() {
    let mut bytes = acpi_header(b"XSDT", 36 + 16);
    bytes[36..44].copy_from_slice(&0x1234_5000u64.to_le_bytes());
    bytes[44..52].copy_from_slice(&0x2345_6000u64.to_le_bytes());
    set_checksum(&mut bytes, 9);
    let root = parse_root_table(&bytes, 8).unwrap();
    assert_eq!(root.entry_count(), 2);
    assert_eq!(root.entry_address(0), Some(0x1234_5000));
    assert_eq!(root.entry_address(1), Some(0x2345_6000));
    assert_eq!(root.entry_address(2), None);
}

#[test]
fn parses_checksum_valid_rsdt_entries() {
    let mut bytes = acpi_header(b"RSDT", 36 + 8);
    bytes[36..40].copy_from_slice(&0x1234_5000u32.to_le_bytes());
    bytes[40..44].copy_from_slice(&0x2345_6000u32.to_le_bytes());
    set_checksum(&mut bytes, 9);
    let root = parse_root_table(&bytes, 4).unwrap();
    assert_eq!(root.entry_count(), 2);
    assert_eq!(root.entry_address(1), Some(0x2345_6000));
}

#[test]
fn rejects_root_signature_checksum_and_entry_width_mismatches() {
    let mut bytes = acpi_header(b"XSDT", 44);
    bytes[36..44].copy_from_slice(&0x1000u64.to_le_bytes());
    set_checksum(&mut bytes, 9);
    assert_eq!(parse_root_table(&bytes, 4), Err(Error::InvalidRootTable));
    assert_eq!(parse_root_table(&bytes, 8).unwrap().entry_count(), 1);
    bytes[0..4].copy_from_slice(b"RSDT");
    set_checksum(&mut bytes, 9);
    assert_eq!(parse_root_table(&bytes, 8), Err(Error::InvalidRootTable));
    bytes[9] ^= 1;
    assert_eq!(parse_root_table(&bytes, 4), Err(Error::InvalidRootTable));
}

#[test]
fn rejects_root_truncation_and_non_integral_entry_count() {
    let mut bytes = acpi_header(b"RSDT", 41);
    bytes[36..40].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[40] = 1;
    set_checksum(&mut bytes, 9);
    assert_eq!(parse_root_table(&bytes, 4), Err(Error::InvalidRootTable));
    assert_eq!(
        parse_root_table(&bytes[..40], 4),
        Err(Error::InvalidRootTable)
    );
}

#[test]
fn parses_madt_processor_ioapic_and_address_override() {
    let bytes = madt(
        &[local_processor(1), io_apic(), address_override(0xfee0_0000)],
        0xfee0_0000,
    );
    let parsed = parse_madt(&bytes).unwrap();
    assert_eq!(parsed.local_apic_address, 0xfee0_0000);
    assert_eq!(parsed.enabled_processors, 1);
    assert_eq!(parsed.io_apics, 1);
    assert_eq!(parsed.io_apic_records[0].id, 2);
    assert_eq!(parsed.io_apic_records[0].address, 0xfec0_0000);
    assert_eq!(parsed.io_apic_records[0].gsi_base, 24);
    assert!(parsed.pcat_compat);
    assert_eq!(parsed.isa_route(14).unwrap().gsi, 14);
    assert_eq!(parsed.isa_route(14).unwrap().active_low, false);
    assert_eq!(parsed.isa_route(14).unwrap().level_triggered, false);
    assert_eq!(parsed.isa_route(16), None);
}

#[test]
fn parses_isa_source_overrides_and_decodes_polarity_and_trigger() {
    let bytes = madt(
        &[
            local_processor(1),
            io_apic(),
            isa_override(0, 2, 0),
            isa_override(1, 9, 0x0f),
            isa_override(14, 25, 0x07),
        ],
        0xfee0_0000,
    );
    let parsed = parse_madt(&bytes).unwrap();
    assert_eq!(
        parsed.isa_route(0),
        Some(acpi::IsaInterruptRoute {
            gsi: 2,
            active_low: false,
            level_triggered: false,
        })
    );
    assert_eq!(
        parsed.isa_route(1),
        Some(acpi::IsaInterruptRoute {
            gsi: 9,
            active_low: true,
            level_triggered: true,
        })
    );
    assert_eq!(
        parsed.isa_route(14),
        Some(acpi::IsaInterruptRoute {
            gsi: 25,
            active_low: true,
            level_triggered: false,
        })
    );
}

#[test]
fn rejects_invalid_or_duplicate_ioapic_and_isa_override_records() {
    let mut invalid_ioapic = io_apic();
    invalid_ioapic[3] = 1;
    assert_eq!(
        parse_madt(&madt(&[local_processor(1), invalid_ioapic], 0xfee0_0000)),
        Err(Error::InvalidMadtEntry)
    );
    assert_eq!(
        parse_madt(&madt(
            &[local_processor(1), io_apic(), io_apic()],
            0xfee0_0000
        )),
        Err(Error::InvalidMadtEntry)
    );

    for flags in [0x0002, 0x0008, 0x0010] {
        assert_eq!(
            parse_madt(&madt(
                &[local_processor(1), isa_override(1, 9, flags)],
                0xfee0_0000
            )),
            Err(Error::InvalidMadtEntry),
            "reserved ISO flags {flags:#x} must be rejected"
        );
    }
    let mut non_isa = isa_override(1, 9, 0);
    non_isa[2] = 1;
    assert_eq!(
        parse_madt(&madt(&[local_processor(1), non_isa], 0xfee0_0000)),
        Err(Error::InvalidMadtEntry)
    );
    assert_eq!(
        parse_madt(&madt(
            &[
                local_processor(1),
                isa_override(1, 9, 0),
                isa_override(1, 10, 0),
            ],
            0xfee0_0000
        )),
        Err(Error::InvalidMadtEntry)
    );
}

#[test]
fn accepts_online_capable_processor_record() {
    let parsed = parse_madt(&madt(&[local_processor(2)], 0xfee0_0000)).unwrap();
    assert_eq!(parsed.enabled_processors, 1);
}

#[test]
fn rejects_madt_signature_checksum_and_truncation() {
    let mut bytes = madt(&[local_processor(1)], 0xfee0_0000);
    bytes[0] = b'X';
    assert_eq!(parse_madt(&bytes), Err(Error::InvalidMadt));

    let mut bytes = madt(&[local_processor(1)], 0xfee0_0000);
    bytes[45] ^= 1;
    assert_eq!(parse_madt(&bytes), Err(Error::InvalidMadt));

    let bytes = madt(&[local_processor(1)], 0xfee0_0000);
    assert_eq!(
        parse_madt(&bytes[..bytes.len() - 1]),
        Err(Error::InvalidMadt)
    );
}

#[test]
fn rejects_malformed_entry_lengths_without_walking_outside_table() {
    let mut entry = local_processor(1);
    entry[1] = 1;
    assert_eq!(
        parse_madt(&madt(&[entry], 0xfee0_0000)),
        Err(Error::InvalidMadtEntry)
    );

    let mut entry = local_processor(1);
    entry[1] = 255;
    assert_eq!(
        parse_madt(&madt(&[entry], 0xfee0_0000)),
        Err(Error::InvalidMadtEntry)
    );

    assert_eq!(
        parse_madt(&madt(&[], 0xfee0_0000)),
        Err(Error::LocalApicNotFound)
    );
}

#[test]
fn rejects_missing_processor_bad_override_and_x2apic() {
    assert_eq!(
        parse_madt(&madt(&[io_apic()], 0xfee0_0000)),
        Err(Error::LocalApicNotFound)
    );
    assert_eq!(
        parse_madt(&madt(
            &[local_processor(1), address_override(0xfee0_0001)],
            0xfee0_0000
        )),
        Err(Error::InvalidMadt)
    );
    let mut x2 = vec![0u8; 16];
    x2[0] = 9;
    x2[1] = 16;
    assert_eq!(
        parse_madt(&madt(&[local_processor(1), x2], 0xfee0_0000)),
        Err(Error::UnsupportedX2Apic)
    );
}

#[test]
fn rejects_duplicate_local_apic_address_overrides() {
    assert_eq!(
        parse_madt(&madt(
            &[
                local_processor(1),
                address_override(0xfee0_0000),
                address_override(0xfee0_0000),
            ],
            0xfee0_0000
        )),
        Err(Error::InvalidMadtEntry)
    );
}
