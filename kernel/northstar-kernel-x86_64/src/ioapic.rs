//! Bounded xAPIC I/O-APIC register access and redirection-entry programming.
//!
//! Callers initialize routes with interrupts disabled on the current single
//! bootstrap CPU. IOREGSEL/IOWIN is an indirect register pair and must not be
//! accessed concurrently by another CPU or re-entrant caller.

use core::ptr::{read_volatile, write_volatile};

pub(crate) const MAX_REDIR_ENTRIES: u16 = 120;
const REG_ID: u8 = 0;
const REG_VERSION: u8 = 1;
const REDIRECTION_BASE: u8 = 0x10;
const REDIR_VECTOR_MASK: u32 = 0xff;
const REDIR_POLARITY_LOW: u32 = 1 << 13;
const REDIR_TRIGGER_LEVEL: u32 = 1 << 15;
const REDIR_MASKED: u32 = 1 << 16;
const REDIR_WRITABLE_LOW_MASK: u32 =
    REDIR_VECTOR_MASK | REDIR_POLARITY_LOW | REDIR_TRIGGER_LEVEL | REDIR_MASKED;
const REDIR_DESTINATION_MASK: u32 = 0xff00_0000;

pub(crate) trait RegisterAccess {
    fn read(&mut self, register: u8) -> u32;
    fn write(&mut self, register: u8, value: u32);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RouteConfig {
    pub(crate) vector: u8,
    pub(crate) destination_apic_id: u8,
    pub(crate) active_low: bool,
    pub(crate) level_triggered: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    InvalidVector,
    PinOutOfRange,
    ReadbackMismatch,
    CouldNotMask,
}

/// The version register's high byte is the maximum RTE index, not its count.
/// This implementation bounds the indirect selector to the architectural byte.
pub(crate) fn redirection_count(version: u32) -> Option<u16> {
    let maximum = ((version >> 16) & 0xff) as u16;
    (maximum < MAX_REDIR_ENTRIES).then_some(maximum + 1)
}

pub(crate) fn pin_for_gsi(gsi: u32, gsi_base: u32, entry_count: u16) -> Option<u8> {
    let pin = gsi.checked_sub(gsi_base)?;
    (pin < u32::from(entry_count) && pin < u32::from(MAX_REDIR_ENTRIES)).then_some(pin as u8)
}

pub(crate) fn read_id<R: RegisterAccess>(registers: &mut R) -> u8 {
    (registers.read(REG_ID) >> 24) as u8
}

pub(crate) fn read_version<R: RegisterAccess>(registers: &mut R) -> u32 {
    registers.read(REG_VERSION)
}

pub(crate) fn mask_pin<R: RegisterAccess>(registers: &mut R, pin: u8) -> Result<(), Error> {
    let (low_register, _) = redirection_registers(pin)?;
    let masked = registers.read(low_register) | REDIR_MASKED;
    registers.write(low_register, masked);
    if registers.read(low_register) & REDIR_MASKED == 0 {
        return Err(Error::CouldNotMask);
    }
    Ok(())
}

/// Program one fixed-delivery, physical-destination route. The old RTE is
/// masked first; the destination high word is written before the new low word;
/// only the final checked write clears the mask bit.
pub(crate) fn program_route<R: RegisterAccess>(
    registers: &mut R,
    pin: u8,
    config: RouteConfig,
) -> Result<(), Error> {
    if config.vector < 32 || config.vector == u8::MAX {
        return Err(Error::InvalidVector);
    }
    let (low_register, high_register) = redirection_registers(pin)?;
    let old_low = registers.read(low_register);
    registers.write(low_register, old_low | REDIR_MASKED);
    if registers.read(low_register) & REDIR_MASKED == 0 {
        return Err(Error::CouldNotMask);
    }

    let destination = u32::from(config.destination_apic_id) << 24;
    registers.write(high_register, destination);
    if registers.read(high_register) & REDIR_DESTINATION_MASK != destination {
        return fail_masked(registers, pin);
    }

    let mut low = u32::from(config.vector) | REDIR_MASKED;
    if config.active_low {
        low |= REDIR_POLARITY_LOW;
    }
    if config.level_triggered {
        low |= REDIR_TRIGGER_LEVEL;
    }
    registers.write(low_register, low);
    if registers.read(low_register) & REDIR_WRITABLE_LOW_MASK != low {
        return fail_masked(registers, pin);
    }

    registers.write(low_register, low & !REDIR_MASKED);
    if registers.read(low_register) & REDIR_WRITABLE_LOW_MASK != low & !REDIR_MASKED {
        return fail_masked(registers, pin);
    }
    Ok(())
}

fn fail_masked<R: RegisterAccess>(registers: &mut R, pin: u8) -> Result<(), Error> {
    if mask_pin(registers, pin).is_ok() {
        Err(Error::ReadbackMismatch)
    } else {
        Err(Error::CouldNotMask)
    }
}

fn redirection_registers(pin: u8) -> Result<(u8, u8), Error> {
    if u16::from(pin) >= MAX_REDIR_ENTRIES {
        return Err(Error::PinOutOfRange);
    }
    let low = REDIRECTION_BASE + pin * 2;
    Ok((low, low + 1))
}

/// IOREGSEL is at offset 0; IOWIN is at offset 0x10. Mapping is established
/// by the kernel before constructing this accessor.
pub(crate) struct MmioRegisters {
    base: *mut u32,
}

impl MmioRegisters {
    pub(crate) const fn new(base: u64) -> Self {
        Self {
            base: base as *mut u32,
        }
    }
}

impl RegisterAccess for MmioRegisters {
    fn read(&mut self, register: u8) -> u32 {
        unsafe {
            write_volatile(self.base, u32::from(register));
            read_volatile(self.base.add(4))
        }
    }

    fn write(&mut self, register: u8, value: u32) {
        unsafe {
            write_volatile(self.base, u32::from(register));
            write_volatile(self.base.add(4), value);
        }
    }
}
