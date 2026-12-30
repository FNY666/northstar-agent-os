#[path = "../src/ioapic.rs"]
mod ioapic;

use ioapic::{
    mask_pin, pin_for_gsi, program_route, read_id, read_version, redirection_count, Error,
    RegisterAccess, RouteConfig, MAX_REDIR_ENTRIES,
};

#[derive(Clone)]
struct FakeRegisters {
    values: [u32; 256],
    writes: Vec<(u8, u32)>,
    rejected_register: Option<u8>,
}

impl FakeRegisters {
    fn new() -> Self {
        Self {
            values: [0; 256],
            writes: Vec::new(),
            rejected_register: None,
        }
    }
}

impl RegisterAccess for FakeRegisters {
    fn read(&mut self, register: u8) -> u32 {
        self.values[usize::from(register)]
    }

    fn write(&mut self, register: u8, value: u32) {
        self.writes.push((register, value));
        if self.rejected_register != Some(register) {
            self.values[usize::from(register)] = value;
        }
    }
}

#[test]
fn version_entry_count_and_gsi_to_pin_are_bounded() {
    assert_eq!(redirection_count(23 << 16), Some(24));
    assert_eq!(redirection_count(119 << 16), Some(120));
    assert_eq!(redirection_count(120 << 16), None);
    assert_eq!(redirection_count(255 << 16), None);

    assert_eq!(pin_for_gsi(24, 24, 24), Some(0));
    assert_eq!(pin_for_gsi(47, 24, 24), Some(23));
    assert_eq!(pin_for_gsi(48, 24, 24), None);
    assert_eq!(pin_for_gsi(23, 24, 24), None);
    assert_eq!(pin_for_gsi(144, 24, 120), None);
    assert_eq!(pin_for_gsi(143, 24, 120), Some(119));
    assert_eq!(MAX_REDIR_ENTRIES, 120);
}

#[test]
fn reads_ioapic_id_and_version_registers() {
    let mut registers = FakeRegisters::new();
    registers.values[0] = 7 << 24;
    registers.values[1] = (23 << 16) | 0x11;
    assert_eq!(read_id(&mut registers), 7);
    assert_eq!(read_version(&mut registers), (23 << 16) | 0x11);
}

#[test]
fn route_is_masked_before_destination_and_unmasked_only_after_readback() {
    let mut registers = FakeRegisters::new();
    let route = RouteConfig {
        vector: 46,
        destination_apic_id: 3,
        active_low: true,
        level_triggered: true,
    };
    program_route(&mut registers, 14, route).unwrap();

    let low_reg = 0x10 + 2 * 14;
    let high_reg = low_reg + 1;
    assert_eq!(
        registers
            .writes
            .iter()
            .map(|(register, _)| *register)
            .collect::<Vec<_>>(),
        vec![low_reg, high_reg, low_reg, low_reg]
    );
    assert_eq!(registers.values[usize::from(high_reg)], 3 << 24);
    assert_eq!(
        registers.values[usize::from(low_reg)],
        46 | (1 << 13) | (1 << 15)
    );
}

#[test]
fn failed_readback_keeps_or_restores_the_entry_masked() {
    let mut registers = FakeRegisters::new();
    registers.rejected_register = Some(0x10 + 2 * 14 + 1);
    assert_eq!(
        program_route(
            &mut registers,
            14,
            RouteConfig {
                vector: 46,
                destination_apic_id: 3,
                active_low: false,
                level_triggered: false,
            }
        ),
        Err(Error::ReadbackMismatch)
    );
    let low_reg = 0x10u8 + 2 * 14;
    assert_ne!(registers.values[usize::from(low_reg)] & (1 << 16), 0);
}

#[test]
fn mask_failure_is_reported_and_invalid_vector_or_pin_is_never_programmed() {
    let mut registers = FakeRegisters::new();
    registers.rejected_register = Some(0x10 + 2 * 4);
    assert_eq!(mask_pin(&mut registers, 4), Err(Error::CouldNotMask));

    let writes_before = registers.writes.len();
    for vector in [31, 255] {
        assert_eq!(
            program_route(
                &mut registers,
                4,
                RouteConfig {
                    vector,
                    destination_apic_id: 0,
                    active_low: false,
                    level_triggered: false,
                }
            ),
            Err(Error::InvalidVector)
        );
    }
    assert_eq!(
        program_route(
            &mut registers,
            120,
            RouteConfig {
                vector: 46,
                destination_apic_id: 0,
                active_low: false,
                level_triggered: false,
            }
        ),
        Err(Error::PinOutOfRange)
    );
    assert_eq!(registers.writes.len(), writes_before);
}
