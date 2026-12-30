#[path = "../src/acpi.rs"]
mod acpi;
#[path = "../src/acpi_power.rs"]
mod acpi_power;

use acpi_power::{
    parse_century_register, parse_dsdt_s5, parse_fadt, Error, FadtInfo, PowerControls, RegisterIo,
    ResetPort, S5Types,
};

fn set_checksum(bytes: &mut [u8], offset: usize) {
    bytes[offset] = 0;
    let sum = bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    bytes[offset] = 0u8.wrapping_sub(sum);
}

fn acpi_table(signature: &[u8; 4], length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    bytes[0..4].copy_from_slice(signature);
    bytes[4..8].copy_from_slice(&(length as u32).to_le_bytes());
    bytes[8] = 1;
    bytes[10..16].copy_from_slice(b"NSTAR ");
    bytes
}

fn put_gas(bytes: &mut [u8], offset: usize, space: u8, width: u8, access: u8, address: u64) {
    bytes[offset] = space;
    bytes[offset + 1] = width;
    bytes[offset + 2] = 0;
    bytes[offset + 3] = access;
    bytes[offset + 4..offset + 12].copy_from_slice(&address.to_le_bytes());
}

fn fadt_fixture() -> Vec<u8> {
    let mut bytes = acpi_table(b"FACP", 196);
    bytes[8] = 3;
    bytes[40..44].copy_from_slice(&0x0008_0000u32.to_le_bytes());
    bytes[64..68].copy_from_slice(&0x0404u32.to_le_bytes());
    bytes[68..72].copy_from_slice(&0u32.to_le_bytes());
    bytes[89] = 2;
    bytes[112..116].copy_from_slice(&((1 << 10) as u32).to_le_bytes());
    put_gas(&mut bytes, 116, 1, 8, 0, 0x0cf9);
    bytes[128] = 0x0f;
    bytes[140..148].copy_from_slice(&0x0009_0000u64.to_le_bytes());
    put_gas(&mut bytes, 172, 1, 16, 2, 0x0604);
    set_checksum(&mut bytes, 9);
    bytes
}

fn fadt_legacy_fixture() -> Vec<u8> {
    let mut bytes = acpi_table(b"FACP", 129);
    bytes[8] = 1;
    bytes[40..44].copy_from_slice(&0x0008_0000u32.to_le_bytes());
    bytes[64..68].copy_from_slice(&0x0404u32.to_le_bytes());
    bytes[68..72].copy_from_slice(&0u32.to_le_bytes());
    bytes[89] = 2;
    bytes[112..116].copy_from_slice(&((1 << 10) as u32).to_le_bytes());
    put_gas(&mut bytes, 116, 1, 8, 0, 0x0cf9);
    bytes[128] = 0x0f;
    set_checksum(&mut bytes, 9);
    bytes
}

fn aml_integer(value: u8) -> Vec<u8> {
    match value {
        0 => vec![0x00],
        1 => vec![0x01],
        value => vec![0x0a, value],
    }
}

fn name_package(name: &[u8; 4], element_count: u8, values: &[u8]) -> Vec<u8> {
    let mut package = vec![0x12, (1 + 1 + values.len()) as u8, element_count];
    package.extend_from_slice(values);
    let mut object = vec![0x08];
    object.extend_from_slice(name);
    object.extend_from_slice(&package);
    object
}

fn sleep_name(name: &[u8; 4], values: &[u8]) -> Vec<u8> {
    let mut elements = Vec::new();
    for value in values {
        elements.extend(aml_integer(*value));
    }
    name_package(name, values.len() as u8, &elements)
}

fn root_scope(body: &[u8]) -> Vec<u8> {
    let package_length = 1 + 2 + body.len();
    assert!(package_length <= 0x3f);
    let mut scope = vec![0x10, package_length as u8, 0x5c, 0x00];
    scope.extend_from_slice(body);
    scope
}

fn dsdt_fixture(aml: &[u8]) -> Vec<u8> {
    let mut bytes = acpi_table(b"DSDT", 36 + aml.len());
    bytes[36..].copy_from_slice(aml);
    set_checksum(&mut bytes, 9);
    bytes
}

fn qemu_style_dsdt() -> Vec<u8> {
    let mut root = Vec::new();
    root.extend(sleep_name(b"_S3_", &[1, 1, 0, 0]));
    root.extend(sleep_name(b"_S4_", &[2, 2, 0, 0]));
    root.extend(sleep_name(b"_S5_", &[0, 0, 0, 0]));
    let mut aml = root_scope(&root);
    // A top-level Name and Method after the Sx Scope are present in QEMU DSDT.
    aml.extend_from_slice(&[0x08, b'P', b'I', b'C', b'F', 0x00]);
    aml.extend_from_slice(&[0x14, 0x06, b'_', b'P', b'I', b'C', 0x01, 0x00]);
    dsdt_fixture(&aml)
}

#[test]
fn parses_qemu_style_fadt_and_prefers_usable_extended_registers() {
    let parsed = parse_fadt(&fadt_fixture()).unwrap();
    assert_eq!(parsed.dsdt_address, 0x0009_0000);
    assert_eq!(parsed.pm1a_port, 0x0604);
    assert_eq!(parsed.pm1b_port, None);
    assert_eq!(
        parsed.reset,
        Some(ResetPort {
            port: 0x0cf9,
            value: 0x0f
        })
    );
}

#[test]
fn falls_back_to_legacy_pm1_and_dsdt_when_extended_fields_are_absent() {
    let parsed = parse_fadt(&fadt_legacy_fixture()).unwrap();
    assert_eq!(parsed.dsdt_address, 0x0008_0000);
    assert_eq!(parsed.pm1a_port, 0x0404);
    assert_eq!(parsed.pm1b_port, None);
}

#[test]
fn century_index_accepts_revision_one_and_later_with_checksum_and_full_field() {
    let mut revision_zero = fadt_fixture();
    revision_zero[8] = 0;
    revision_zero[108] = 0x32;
    set_checksum(&mut revision_zero, 9);
    assert_eq!(parse_century_register(&revision_zero), None);

    let mut revision_one = fadt_fixture();
    revision_one[8] = 1;
    revision_one[108] = 0x32;
    set_checksum(&mut revision_one, 9);
    assert_eq!(parse_century_register(&revision_one), Some(0x32));

    let mut revision_two = fadt_fixture();
    revision_two[8] = 2;
    revision_two[108] = 0x32;
    set_checksum(&mut revision_two, 9);
    assert_eq!(parse_century_register(&revision_two), Some(0x32));

    let mut revision_three = fadt_fixture();
    revision_three[108] = 0x32;
    set_checksum(&mut revision_three, 9);
    assert_eq!(parse_century_register(&revision_three), Some(0x32));

    let mut short = acpi_table(b"FACP", 108);
    short[8] = 2;
    set_checksum(&mut short, 9);
    assert_eq!(parse_century_register(&short), None);

    let mut bad_checksum = revision_two;
    bad_checksum[9] ^= 1;
    assert_eq!(parse_century_register(&bad_checksum), None);
}

#[test]
fn century_index_rejects_standard_rtc_registers_and_out_of_range_indices() {
    for register in 0x00..=0x0d {
        let mut bytes = fadt_fixture();
        bytes[108] = register;
        set_checksum(&mut bytes, 9);
        assert_eq!(
            parse_century_register(&bytes),
            None,
            "index {register:#04x}"
        );
    }

    for register in [0x0e, 0x7f] {
        let mut bytes = fadt_fixture();
        bytes[108] = register;
        set_checksum(&mut bytes, 9);
        assert_eq!(parse_century_register(&bytes), Some(register));
    }

    for register in [0x80, 0xff] {
        let mut bytes = fadt_fixture();
        bytes[108] = register;
        set_checksum(&mut bytes, 9);
        assert_eq!(
            parse_century_register(&bytes),
            None,
            "index {register:#04x}"
        );
    }
}

#[test]
fn rejects_bad_fadt_checksum_truncation_and_unsupported_shapes() {
    let mut bad_checksum = fadt_fixture();
    bad_checksum[9] ^= 1;
    assert_eq!(parse_fadt(&bad_checksum), Err(Error::InvalidFadt));
    assert_eq!(parse_fadt(&fadt_fixture()[..100]), Err(Error::InvalidFadt));

    let mut memory_gas = fadt_fixture();
    put_gas(&mut memory_gas, 172, 0, 16, 2, 0xfed0_0000);
    set_checksum(&mut memory_gas, 9);
    assert_eq!(parse_fadt(&memory_gas), Err(Error::UnsupportedAddressSpace));

    let mut malformed_gas = fadt_fixture();
    put_gas(&mut malformed_gas, 172, 1, 8, 2, 0x0604);
    set_checksum(&mut malformed_gas, 9);
    assert_eq!(parse_fadt(&malformed_gas), Err(Error::UnsupportedGas));

    let mut reduced = fadt_fixture();
    reduced[112..116].copy_from_slice(&((1 << 20) as u32).to_le_bytes());
    set_checksum(&mut reduced, 9);
    assert_eq!(parse_fadt(&reduced), Err(Error::UnsupportedHardwareReduced));

    let mut unsupported_reset_space = fadt_fixture();
    put_gas(&mut unsupported_reset_space, 116, 0, 8, 0, 0xfed0_0000);
    set_checksum(&mut unsupported_reset_space, 9);
    assert_eq!(
        parse_fadt(&unsupported_reset_space),
        Err(Error::UnsupportedAddressSpace)
    );
}

#[test]
fn rejects_partial_extended_gas_instead_of_falling_back() {
    let mut bytes = acpi_table(b"FACP", 180);
    bytes[40..44].copy_from_slice(&0x80000u32.to_le_bytes());
    bytes[64..68].copy_from_slice(&0x404u32.to_le_bytes());
    bytes[89] = 2;
    set_checksum(&mut bytes, 9);
    assert_eq!(parse_fadt(&bytes), Err(Error::InvalidFadt));
}

#[test]
fn parses_only_static_four_element_s5_in_a_root_scope() {
    assert_eq!(
        parse_dsdt_s5(&qemu_style_dsdt()).unwrap(),
        S5Types { pm1a: 0, pm1b: 0 }
    );

    let mut root = Vec::new();
    root.extend(sleep_name(b"_S5_", &[5, 3]));
    assert_eq!(
        parse_dsdt_s5(&dsdt_fixture(&root_scope(&root))).unwrap(),
        S5Types { pm1a: 5, pm1b: 3 }
    );
}

#[test]
fn rejects_missing_duplicate_dynamic_and_malformed_s5_objects() {
    let missing = root_scope(&sleep_name(b"_S4_", &[2, 2, 0, 0]));
    assert_eq!(
        parse_dsdt_s5(&dsdt_fixture(&missing)),
        Err(Error::S5NotFound)
    );

    let mut duplicate = sleep_name(b"_S5_", &[0, 0, 0, 0]);
    duplicate.extend(sleep_name(b"_S5_", &[0, 0, 0, 0]));
    assert_eq!(
        parse_dsdt_s5(&dsdt_fixture(&root_scope(&duplicate))),
        Err(Error::DuplicateS5)
    );

    let mut out_of_range = Vec::new();
    out_of_range.extend(aml_integer(8));
    out_of_range.extend(aml_integer(0));
    out_of_range.extend(aml_integer(0));
    out_of_range.extend(aml_integer(0));
    assert_eq!(
        parse_dsdt_s5(&dsdt_fixture(&root_scope(&name_package(
            b"_S5_",
            4,
            &out_of_range
        )))),
        Err(Error::UnsupportedAml)
    );

    let reserved_nonzero = sleep_name(b"_S5_", &[0, 0, 1, 0]);
    assert_eq!(
        parse_dsdt_s5(&dsdt_fixture(&root_scope(&reserved_nonzero))),
        Err(Error::UnsupportedAml)
    );

    // A dynamic Method named _S5 is not evaluated as a constant package.
    let mut dynamic = vec![0x14, 0x07];
    dynamic.extend_from_slice(b"_S5_");
    dynamic.extend_from_slice(&[0x00, 0xa4, 0x00]);
    assert_eq!(
        parse_dsdt_s5(&dsdt_fixture(&root_scope(&dynamic))),
        Err(Error::S5NotFound)
    );

    let mut bad_checksum = qemu_style_dsdt();
    bad_checksum[35] ^= 1;
    assert_eq!(parse_dsdt_s5(&bad_checksum), Err(Error::InvalidDsdt));
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Event {
    Read16(u16),
    Write16(u16, u16),
    Write8(u16, u8),
}

struct MockIo {
    ports: [u16; 2],
    values: [u16; 2],
    events: Vec<Event>,
}

impl MockIo {
    fn new(pm1a: u16, pm1b: Option<u16>) -> Self {
        let mut ports = [0u16; 2];
        let values = [0u16; 2];
        ports[0] = pm1a;
        if let Some(pm1b) = pm1b {
            ports[1] = pm1b;
        }
        Self {
            ports,
            values,
            events: Vec::new(),
        }
    }

    fn value(&self, port: u16) -> u16 {
        self.values[self
            .ports
            .iter()
            .position(|candidate| *candidate == port)
            .unwrap()]
    }
}

impl RegisterIo for MockIo {
    fn read16(&mut self, port: u16) -> u16 {
        self.events.push(Event::Read16(port));
        self.value(port)
    }

    fn write16(&mut self, port: u16, value: u16) {
        self.events.push(Event::Write16(port, value));
        let index = self
            .ports
            .iter()
            .position(|candidate| *candidate == port)
            .unwrap();
        self.values[index] = value;
    }

    fn write8(&mut self, port: u16, value: u8) {
        self.events.push(Event::Write8(port, value));
    }
}

fn controls(pm1b_port: Option<u16>) -> PowerControls {
    PowerControls::from_fadt_and_s5(
        FadtInfo {
            dsdt_address: 1,
            reset: Some(ResetPort {
                port: 0x0cf9,
                value: 0x0f,
            }),
            pm1a_port: 0x0604,
            pm1b_port,
        },
        S5Types { pm1a: 5, pm1b: 3 },
    )
}

#[test]
fn shutdown_preserves_other_bits_and_writes_types_before_sleep_enable() {
    let original_a = 0xa5f3;
    let original_b = 0x4aab;
    let typed_a = (original_a & !(0x1c00 | 0x2000)) | (5 << 10);
    let typed_b = (original_b & !(0x1c00 | 0x2000)) | (3 << 10);
    let mut io = MockIo::new(0x0604, Some(0x0608));
    io.values = [original_a, original_b];

    controls(Some(0x0608)).shutdown(&mut io);

    assert_eq!(
        io.events,
        vec![
            Event::Read16(0x0604),
            Event::Read16(0x0608),
            Event::Write16(0x0604, typed_a),
            Event::Write16(0x0608, typed_b),
            Event::Write16(0x0604, typed_a | 0x2000),
            Event::Write16(0x0608, typed_b | 0x2000),
        ]
    );
    assert_eq!(io.value(0x0604), typed_a | 0x2000);
    assert_eq!(io.value(0x0608), typed_b | 0x2000);
}

#[test]
fn shutdown_without_pm1b_only_touches_pm1a() {
    let original = 0xf5a5;
    let typed = (original & !(0x1c00 | 0x2000)) | (5 << 10);
    let mut io = MockIo::new(0x0604, None);
    io.values[0] = original;
    controls(None).shutdown(&mut io);
    assert_eq!(
        io.events,
        vec![
            Event::Read16(0x0604),
            Event::Write16(0x0604, typed),
            Event::Write16(0x0604, typed | 0x2000),
        ]
    );
}

#[test]
fn reset_writes_exact_fadt_value_and_unsupported_reset_performs_no_io() {
    let mut io = MockIo::new(0x0604, None);
    controls(None).reboot(&mut io).unwrap();
    assert_eq!(io.events, vec![Event::Write8(0x0cf9, 0x0f)]);

    io.events.clear();
    let no_reset = PowerControls {
        reset: None,
        pm1a_port: 0x0604,
        pm1b_port: None,
        s5: S5Types { pm1a: 0, pm1b: 0 },
    };
    assert_eq!(no_reset.reboot(&mut io), Err(Error::ResetUnsupported));
    assert!(io.events.is_empty());
}
