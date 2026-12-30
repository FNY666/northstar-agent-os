//! Fail-closed ACPI reset and S5 controls for the x86 BIOS kernel.
//!
//! This module validates FADT/DSDT checksums and supports only static _S1.._S5
//! packages in a root Scope, System-I/O PM1 control registers, and an 8-bit
//! System-I/O reset register. It does not execute AML or access PCI config,
//! EC, memory GAS, HW-reduced sleep controls, or dynamic sleep methods.

use crate::acpi;

const ACPI_HEADER_BYTES: usize = 36;
const MAX_ACPI_TABLE_BYTES: usize = 1024 * 1024;
const MAX_RSDP_BYTES: usize = 4096;
const FADT_PM1A_CNT: usize = 64;
const FADT_PM1B_CNT: usize = 68;
const FADT_PM1_CNT_LEN: usize = 89;
const FADT_FLAGS: usize = 112;
const FADT_RESET_REG: usize = 116;
const FADT_RESET_VALUE: usize = 128;
const FADT_DSDT: usize = 40;
const FADT_X_DSDT: usize = 140;
const FADT_CENTURY: usize = 108;
const FADT_X_PM1A_CNT: usize = 172;
const FADT_X_PM1B_CNT: usize = 184;
const FADT_RESET_REG_SUP: u32 = 1 << 10;
const FADT_HW_REDUCED_ACPI: u32 = 1 << 20;
const SLP_TYP_MASK: u16 = 0x1c00;
const SLP_EN: u16 = 0x2000;
const SLP_TYP_SHIFT: u16 = 10;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    AcpiTableError,
    FadtNotFound,
    DuplicateFadt,
    InvalidFadt,
    MissingPm1a,
    UnsupportedHardwareReduced,
    UnsupportedAddressSpace,
    UnsupportedGas,
    InvalidDsdt,
    S5NotFound,
    DuplicateS5,
    UnsupportedAml,
    ResetUnsupported,
}

impl Error {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::AcpiTableError => "acpi_table_error",
            Self::FadtNotFound => "fadt_not_found",
            Self::DuplicateFadt => "duplicate_fadt",
            Self::InvalidFadt => "invalid_fadt",
            Self::MissingPm1a => "pm1a_missing",
            Self::UnsupportedHardwareReduced => "hardware_reduced_unsupported",
            Self::UnsupportedAddressSpace => "gas_address_space_unsupported",
            Self::UnsupportedGas => "gas_shape_unsupported",
            Self::InvalidDsdt => "dsdt_invalid",
            Self::S5NotFound => "s5_missing",
            Self::DuplicateS5 => "s5_duplicate",
            Self::UnsupportedAml => "aml_unsupported",
            Self::ResetUnsupported => "reset_unsupported",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ResetPort {
    pub(crate) port: u16,
    pub(crate) value: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FadtInfo {
    pub(crate) dsdt_address: u64,
    pub(crate) reset: Option<ResetPort>,
    pub(crate) pm1a_port: u16,
    pub(crate) pm1b_port: Option<u16>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct S5Types {
    pub(crate) pm1a: u8,
    pub(crate) pm1b: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PowerControls {
    pub(crate) reset: Option<ResetPort>,
    pub(crate) pm1a_port: u16,
    pub(crate) pm1b_port: Option<u16>,
    pub(crate) s5: S5Types,
}

impl PowerControls {
    pub(crate) fn from_fadt_and_s5(fadt: FadtInfo, s5: S5Types) -> Self {
        Self {
            reset: fadt.reset,
            pm1a_port: fadt.pm1a_port,
            pm1b_port: fadt.pm1b_port,
            s5,
        }
    }

    pub(crate) fn reboot<I: RegisterIo>(&self, io: &mut I) -> Result<(), Error> {
        let reset = self.reset.ok_or(Error::ResetUnsupported)?;
        io.write8(reset.port, reset.value);
        Ok(())
    }

    /// Program the S5 type fields first, then set SLP_EN in PM1a and PM1b.
    /// Other PM1 control bits are preserved; the write-only SLP_EN bit is
    /// explicitly cleared in the type-only writes.
    pub(crate) fn shutdown<I: RegisterIo>(&self, io: &mut I) {
        let pm1a_original = io.read16(self.pm1a_port);
        let pm1b_original = self.pm1b_port.map(|port| io.read16(port));
        let pm1a_type = with_sleep_type(pm1a_original, self.s5.pm1a);
        let pm1b_type = pm1b_original.map(|value| with_sleep_type(value, self.s5.pm1b));

        io.write16(self.pm1a_port, pm1a_type);
        if let (Some(port), Some(value)) = (self.pm1b_port, pm1b_type) {
            io.write16(port, value);
        }
        io.write16(self.pm1a_port, pm1a_type | SLP_EN);
        if let (Some(port), Some(value)) = (self.pm1b_port, pm1b_type) {
            io.write16(port, value | SLP_EN);
        }
    }
}

fn with_sleep_type(original: u16, sleep_type: u8) -> u16 {
    (original & !(SLP_TYP_MASK | SLP_EN)) | (u16::from(sleep_type) << SLP_TYP_SHIFT)
}

pub(crate) trait RegisterIo {
    fn read16(&mut self, port: u16) -> u16;
    fn write16(&mut self, port: u16, value: u16);
    fn write8(&mut self, port: u16, value: u8);
}

pub(crate) struct X86PortIo;

impl RegisterIo for X86PortIo {
    fn read16(&mut self, port: u16) -> u16 {
        let value: u16;
        unsafe {
            core::arch::asm!(
                "in ax, dx",
                in("dx") port,
                out("ax") value,
                options(nomem, nostack, preserves_flags)
            );
        }
        value
    }

    fn write16(&mut self, port: u16, value: u16) {
        unsafe {
            core::arch::asm!(
                "out dx, ax",
                in("dx") port,
                in("ax") value,
                options(nomem, nostack, preserves_flags)
            );
        }
    }

    fn write8(&mut self, port: u16, value: u8) {
        unsafe {
            core::arch::asm!(
                "out dx, al",
                in("dx") port,
                in("al") value,
                options(nomem, nostack, preserves_flags)
            );
        }
    }
}

pub(crate) fn parse_fadt(bytes: &[u8]) -> Result<FadtInfo, Error> {
    let table = checked_table(bytes, b"FACP", 116, Error::InvalidFadt)?;
    let flags = read_u32(table, FADT_FLAGS).ok_or(Error::InvalidFadt)?;
    if flags & FADT_HW_REDUCED_ACPI != 0 {
        return Err(Error::UnsupportedHardwareReduced);
    }

    let pm1_length = *table.get(FADT_PM1_CNT_LEN).ok_or(Error::InvalidFadt)?;
    if pm1_length != 2 {
        return Err(Error::UnsupportedGas);
    }
    let pm1a_port =
        select_pm1_port(table, FADT_X_PM1A_CNT, FADT_PM1A_CNT, true)?.ok_or(Error::MissingPm1a)?;
    let pm1b_port = select_pm1_port(table, FADT_X_PM1B_CNT, FADT_PM1B_CNT, false)?;

    let dsdt_address = if table.len() > FADT_X_DSDT {
        if table.len() < FADT_X_DSDT + 8 {
            return Err(Error::InvalidFadt);
        }
        let extended = read_u64(table, FADT_X_DSDT).ok_or(Error::InvalidFadt)?;
        if extended != 0 {
            extended
        } else {
            u64::from(read_u32(table, FADT_DSDT).ok_or(Error::InvalidFadt)?)
        }
    } else {
        u64::from(read_u32(table, FADT_DSDT).ok_or(Error::InvalidFadt)?)
    };
    if dsdt_address == 0 {
        return Err(Error::InvalidFadt);
    }

    let reset = if flags & FADT_RESET_REG_SUP == 0 {
        None
    } else {
        if table.len() <= FADT_RESET_VALUE {
            return Err(Error::InvalidFadt);
        }
        let (port, value) = parse_reset_gas(
            table
                .get(FADT_RESET_REG..FADT_RESET_REG + 12)
                .ok_or(Error::InvalidFadt)?,
            *table.get(FADT_RESET_VALUE).ok_or(Error::InvalidFadt)?,
        )?;
        Some(ResetPort { port, value })
    };

    Ok(FadtInfo {
        dsdt_address,
        reset,
        pm1a_port,
        pm1b_port,
    })
}

fn select_pm1_port(
    table: &[u8],
    extended_offset: usize,
    legacy_offset: usize,
    required: bool,
) -> Result<Option<u16>, Error> {
    if table.len() > extended_offset {
        if table.len() < extended_offset + 12 {
            return Err(Error::InvalidFadt);
        }
        let gas = table
            .get(extended_offset..extended_offset + 12)
            .ok_or(Error::InvalidFadt)?;
        if !gas.iter().all(|byte| *byte == 0) {
            return parse_pm1_gas(gas).map(Some);
        }
    }
    let legacy = read_u32(table, legacy_offset).ok_or(Error::InvalidFadt)?;
    if legacy == 0 {
        return if required {
            Err(Error::MissingPm1a)
        } else {
            Ok(None)
        };
    }
    if legacy > u32::from(u16::MAX) {
        return Err(Error::UnsupportedGas);
    }
    Ok(Some(legacy as u16))
}

fn parse_pm1_gas(gas: &[u8]) -> Result<u16, Error> {
    if gas.len() != 12 {
        return Err(Error::UnsupportedGas);
    }
    let space_id = gas[0];
    let bit_width = gas[1];
    let bit_offset = gas[2];
    let access_size = gas[3];
    let address = read_u64(gas, 4).ok_or(Error::UnsupportedGas)?;
    if space_id != 1 {
        return Err(Error::UnsupportedAddressSpace);
    }
    if bit_width != 16
        || bit_offset != 0
        || !matches!(access_size, 0 | 2)
        || address == 0
        || address > u64::from(u16::MAX)
    {
        return Err(Error::UnsupportedGas);
    }
    Ok(address as u16)
}

fn parse_reset_gas(gas: &[u8], value: u8) -> Result<(u16, u8), Error> {
    if gas.len() != 12 {
        return Err(Error::UnsupportedGas);
    }
    let space_id = gas[0];
    let bit_width = gas[1];
    let bit_offset = gas[2];
    let access_size = gas[3];
    let address = read_u64(gas, 4).ok_or(Error::UnsupportedGas)?;
    if space_id != 1 {
        return Err(Error::UnsupportedAddressSpace);
    }
    if bit_width != 8
        || bit_offset != 0
        || !matches!(access_size, 0 | 1)
        || address == 0
        || address > u64::from(u16::MAX)
    {
        return Err(Error::UnsupportedGas);
    }
    Ok((address as u16, value))
}

pub(crate) fn parse_dsdt_s5(bytes: &[u8]) -> Result<S5Types, Error> {
    let table = checked_table(bytes, b"DSDT", ACPI_HEADER_BYTES + 1, Error::InvalidDsdt)?;
    parse_s5_namespace(&table[ACPI_HEADER_BYTES..])
}

fn parse_s5_namespace(aml: &[u8]) -> Result<S5Types, Error> {
    let mut cursor = 0usize;
    let mut found = None;
    while cursor < aml.len() {
        let opcode = *aml.get(cursor).ok_or(Error::UnsupportedAml)?;
        match opcode {
            0x10 => {
                let (end, name_start) = package_bounds(aml, cursor + 1, aml.len())?;
                let name_len = name_string_length(aml, name_start, end)?;
                let name = aml
                    .get(name_start..name_start + name_len)
                    .ok_or(Error::UnsupportedAml)?;
                if is_root_name(name) {
                    if let Some(s5) = parse_root_sleep_scope(aml, name_start + name_len, end)? {
                        if found.replace(s5).is_some() {
                            return Err(Error::DuplicateS5);
                        }
                    }
                }
                cursor = end;
            }
            0x08 => {
                let name_start = cursor + 1;
                let name_len = name_string_length(aml, name_start, aml.len())?;
                let value_start = name_start + name_len;
                cursor = data_object_end(aml, value_start, aml.len())?;
            }
            0x06 => {
                let first_len = name_string_length(aml, cursor + 1, aml.len())?;
                let second_start = cursor + 1 + first_len;
                let second_len = name_string_length(aml, second_start, aml.len())?;
                cursor = second_start + second_len;
            }
            0x14 | 0x11 | 0x12 | 0x13 | 0xa0..=0xa2 => {
                cursor = package_bounds(aml, cursor + 1, aml.len())?.0;
            }
            0x5b => {
                let ext = *aml.get(cursor + 1).ok_or(Error::UnsupportedAml)?;
                match ext {
                    0x80 => cursor = opregion_end(aml, cursor + 2, aml.len())?,
                    0x81 | 0x82..=0x85 | 0x86 | 0x87 => {
                        cursor = package_bounds(aml, cursor + 2, aml.len())?.0;
                    }
                    0x01 => {
                        let start = cursor + 2;
                        cursor = start + name_string_length(aml, start, aml.len())? + 1;
                    }
                    0x02 => {
                        let start = cursor + 2;
                        cursor = start + name_string_length(aml, start, aml.len())?;
                    }
                    _ => return Err(Error::UnsupportedAml),
                }
            }
            0x15 => {
                let start = cursor + 1;
                cursor = start + name_string_length(aml, start, aml.len())? + 2;
            }
            0xa3 => cursor += 1,
            0x00 | 0x01 | 0x0a | 0x0b | 0x0c | 0x0d | 0x0e | 0x5c | 0x5e | b'A'..=b'Z' | b'_' => {
                cursor = data_object_end(aml, cursor, aml.len())?;
            }
            _ => return Err(Error::UnsupportedAml),
        }
        if cursor > aml.len() {
            return Err(Error::UnsupportedAml);
        }
    }
    found.ok_or(Error::S5NotFound)
}

/// Return the _S5 values only for a root Scope consisting entirely of static
/// _Sx package Name declarations. Other root scopes are ignored as unsupported
/// candidates; they are never evaluated or searched recursively.
fn parse_root_sleep_scope(
    aml: &[u8],
    mut cursor: usize,
    end: usize,
) -> Result<Option<S5Types>, Error> {
    let mut saw_sleep_name = false;
    let mut s5 = None;
    while cursor < end {
        if aml.get(cursor) != Some(&0x08) {
            return Ok(None);
        }
        let name_start = cursor + 1;
        let name_len = match name_string_length(aml, name_start, end) {
            Ok(length) => length,
            Err(_) => return Ok(None),
        };
        let name_end = name_start + name_len;
        let Some(name) = aml.get(name_start..name_end) else {
            return Ok(None);
        };
        let Some(state) = sleep_name_state(name) else {
            return Ok(None);
        };
        let (package_end, values) = match parse_sleep_package(aml, name_end, end) {
            Ok(parsed) => parsed,
            Err(error) => return if state == 5 { Err(error) } else { Ok(None) },
        };
        saw_sleep_name = true;
        if state == 5 {
            if s5.replace(values).is_some() {
                return Err(Error::DuplicateS5);
            }
        }
        cursor = package_end;
    }
    if saw_sleep_name {
        Ok(s5)
    } else {
        Ok(None)
    }
}

fn sleep_name_state(name: &[u8]) -> Option<u8> {
    if name.len() != 4 || name[0..2] != *b"_S" || name[3] != b'_' {
        return None;
    }
    match name[2] {
        b'1'..=b'5' => Some(name[2] - b'0'),
        _ => None,
    }
}

fn parse_sleep_package(aml: &[u8], cursor: usize, bound: usize) -> Result<(usize, S5Types), Error> {
    if aml.get(cursor) != Some(&0x12) {
        return Err(Error::UnsupportedAml);
    }
    let (end, body_start) = package_bounds(aml, cursor + 1, bound)?;
    let count = *aml.get(body_start).ok_or(Error::UnsupportedAml)?;
    if !matches!(count, 2 | 4) {
        return Err(Error::UnsupportedAml);
    }
    let mut value_cursor = body_start + 1;
    let pm1a = parse_sleep_integer(aml, &mut value_cursor, end)?;
    let pm1b = parse_sleep_integer(aml, &mut value_cursor, end)?;
    if count == 4 {
        let reserved_a = parse_sleep_integer(aml, &mut value_cursor, end)?;
        let reserved_b = parse_sleep_integer(aml, &mut value_cursor, end)?;
        if reserved_a != 0 || reserved_b != 0 {
            return Err(Error::UnsupportedAml);
        }
    }
    if value_cursor != end {
        return Err(Error::UnsupportedAml);
    }
    Ok((end, S5Types { pm1a, pm1b }))
}

fn parse_sleep_integer(aml: &[u8], cursor: &mut usize, bound: usize) -> Result<u8, Error> {
    let opcode = *aml
        .get(*cursor)
        .filter(|_| *cursor < bound)
        .ok_or(Error::UnsupportedAml)?;
    let (value, length) = match opcode {
        0x00 => (0, 1),
        0x01 => (1, 1),
        0x0a => (
            u16::from(
                *aml.get(*cursor + 1)
                    .filter(|_| *cursor + 1 < bound)
                    .ok_or(Error::UnsupportedAml)?,
            ),
            2,
        ),
        _ => return Err(Error::UnsupportedAml),
    };
    if value > 7 {
        return Err(Error::UnsupportedAml);
    }
    *cursor = cursor.checked_add(length).ok_or(Error::UnsupportedAml)?;
    Ok(value as u8)
}

fn package_bounds(aml: &[u8], length_start: usize, bound: usize) -> Result<(usize, usize), Error> {
    let lead = *aml
        .get(length_start)
        .filter(|_| length_start < bound)
        .ok_or(Error::UnsupportedAml)?;
    let follow = usize::from(lead >> 6);
    if follow > 3
        || length_start
            .checked_add(1 + follow)
            .is_none_or(|end| end > bound)
    {
        return Err(Error::UnsupportedAml);
    }
    let package_length = if follow == 0 {
        usize::from(lead & 0x3f)
    } else {
        let mut length = usize::from(lead & 0x0f);
        for index in 0..follow {
            let byte = usize::from(
                *aml.get(length_start + 1 + index)
                    .ok_or(Error::UnsupportedAml)?,
            );
            length |= byte << (4 + 8 * index);
        }
        length
    };
    let encoded_length = 1 + follow;
    if package_length < encoded_length {
        return Err(Error::UnsupportedAml);
    }
    let end = length_start
        .checked_add(package_length)
        .ok_or(Error::UnsupportedAml)?;
    if end > bound {
        return Err(Error::UnsupportedAml);
    }
    Ok((end, length_start + encoded_length))
}

fn name_string_length(aml: &[u8], start: usize, bound: usize) -> Result<usize, Error> {
    if start >= bound {
        return Err(Error::UnsupportedAml);
    }
    let mut cursor = start;
    while aml.get(cursor) == Some(&0x5e) {
        cursor += 1;
    }
    if aml.get(cursor) == Some(&0x5c) {
        cursor += 1;
    }
    let prefix_bytes = cursor - start;
    match aml.get(cursor).copied().ok_or(Error::UnsupportedAml)? {
        0x00 => Ok(prefix_bytes + 1),
        0x2e => {
            let end = cursor.checked_add(1 + 2 * 4).ok_or(Error::UnsupportedAml)?;
            if end > bound {
                Err(Error::UnsupportedAml)
            } else {
                Ok(prefix_bytes + 1 + 2 * 4)
            }
        }
        0x2f => {
            let count = usize::from(
                *aml.get(cursor + 1)
                    .filter(|_| cursor + 1 < bound)
                    .ok_or(Error::UnsupportedAml)?,
            );
            let end = cursor
                .checked_add(2 + count * 4)
                .ok_or(Error::UnsupportedAml)?;
            if count == 0 || end > bound {
                Err(Error::UnsupportedAml)
            } else {
                Ok(prefix_bytes + 2 + count * 4)
            }
        }
        _ => {
            let end = cursor.checked_add(4).ok_or(Error::UnsupportedAml)?;
            if end > bound {
                Err(Error::UnsupportedAml)
            } else {
                Ok(prefix_bytes + 4)
            }
        }
    }
}

fn is_root_name(name: &[u8]) -> bool {
    name == [0x5c] || name == [0x5c, 0x00]
}

fn data_object_end(aml: &[u8], cursor: usize, bound: usize) -> Result<usize, Error> {
    let opcode = *aml
        .get(cursor)
        .filter(|_| cursor < bound)
        .ok_or(Error::UnsupportedAml)?;
    match opcode {
        0x00 | 0x01 | 0xff => Ok(cursor + 1),
        0x0a => bounded_end(cursor, 2, bound),
        0x0b => bounded_end(cursor, 3, bound),
        0x0c => bounded_end(cursor, 5, bound),
        0x0e => bounded_end(cursor, 9, bound),
        0x0d => {
            let tail = aml.get(cursor + 1..bound).ok_or(Error::UnsupportedAml)?;
            let end = tail
                .iter()
                .position(|byte| *byte == 0)
                .ok_or(Error::UnsupportedAml)?;
            Ok(cursor + 1 + end + 1)
        }
        0x11 | 0x12 | 0x13 | 0x14 | 0x10 | 0xa0..=0xa2 => {
            Ok(package_bounds(aml, cursor + 1, bound)?.0)
        }
        0x5b => {
            let ext = *aml
                .get(cursor + 1)
                .filter(|_| cursor + 1 < bound)
                .ok_or(Error::UnsupportedAml)?;
            if matches!(ext, 0x82..=0x87) {
                Ok(package_bounds(aml, cursor + 2, bound)?.0)
            } else {
                Err(Error::UnsupportedAml)
            }
        }
        0x5c | 0x5e | 0x2e | 0x2f | b'A'..=b'Z' | b'_' => {
            Ok(cursor + name_string_length(aml, cursor, bound)?)
        }
        _ => Err(Error::UnsupportedAml),
    }
}

fn opregion_end(aml: &[u8], cursor: usize, bound: usize) -> Result<usize, Error> {
    let name_length = name_string_length(aml, cursor, bound)?;
    let space_offset = cursor + name_length;
    if space_offset >= bound {
        return Err(Error::UnsupportedAml);
    }
    let region_start = data_object_end(aml, space_offset + 1, bound)?;
    data_object_end(aml, region_start, bound)
}

fn bounded_end(start: usize, length: usize, bound: usize) -> Result<usize, Error> {
    let end = start.checked_add(length).ok_or(Error::UnsupportedAml)?;
    if end > bound {
        Err(Error::UnsupportedAml)
    } else {
        Ok(end)
    }
}

fn checked_table<'a>(
    bytes: &'a [u8],
    signature: &[u8; 4],
    minimum_length: usize,
    error: Error,
) -> Result<&'a [u8], Error> {
    if bytes.len() < ACPI_HEADER_BYTES || bytes.get(0..4) != Some(signature.as_slice()) {
        return Err(error);
    }
    let length = read_u32(bytes, 4).ok_or(error)? as usize;
    if length < minimum_length
        || length > MAX_ACPI_TABLE_BYTES
        || length > bytes.len()
        || checksum(&bytes[..length]) != 0
    {
        return Err(error);
    }
    Ok(&bytes[..length])
}

fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// Discover checksum-valid FADT/DSDT tables from the BIOS ACPI root.
///
/// SAFETY: the boot page tables identity-map physical memory below 1 GiB.
pub(crate) unsafe fn discover() -> Result<PowerControls, Error> {
    let rsdp_address = unsafe { acpi::find_rsdp_address() }.map_err(|_| Error::AcpiTableError)?;
    let prefix =
        unsafe { acpi::physical_bytes(rsdp_address, 36) }.map_err(|_| Error::AcpiTableError)?;
    let revision = *prefix.get(15).ok_or(Error::AcpiTableError)?;
    let rsdp_length = if revision < 2 {
        20
    } else {
        let length = read_u32(prefix, 20).ok_or(Error::AcpiTableError)? as usize;
        if !(36..=MAX_RSDP_BYTES).contains(&length) {
            return Err(Error::AcpiTableError);
        }
        length
    };
    let rsdp = unsafe { acpi::physical_bytes(rsdp_address, rsdp_length) }
        .map_err(|_| Error::AcpiTableError)?;
    let root_pointer = acpi::parse_rsdp(rsdp).map_err(|_| Error::AcpiTableError)?;
    let root_header = unsafe { acpi::physical_bytes(root_pointer.address, ACPI_HEADER_BYTES) }
        .map_err(|_| Error::AcpiTableError)?;
    let root_length = read_u32(root_header, 4).ok_or(Error::AcpiTableError)? as usize;
    if !(ACPI_HEADER_BYTES..=MAX_ACPI_TABLE_BYTES).contains(&root_length) {
        return Err(Error::AcpiTableError);
    }
    let root_bytes = unsafe { acpi::physical_bytes(root_pointer.address, root_length) }
        .map_err(|_| Error::AcpiTableError)?;
    let root = acpi::parse_root_table(root_bytes, root_pointer.entry_bytes)
        .map_err(|_| Error::AcpiTableError)?;

    let mut fadt = None;
    for index in 0..root.entry_count() {
        let address = root.entry_address(index).ok_or(Error::AcpiTableError)?;
        let header = unsafe { acpi::physical_bytes(address, ACPI_HEADER_BYTES) }
            .map_err(|_| Error::AcpiTableError)?;
        if header.get(0..4) != Some(b"FACP".as_slice()) {
            continue;
        }
        if fadt.is_some() {
            return Err(Error::DuplicateFadt);
        }
        let length = read_u32(header, 4).ok_or(Error::InvalidFadt)? as usize;
        if !(ACPI_HEADER_BYTES..=MAX_ACPI_TABLE_BYTES).contains(&length) {
            return Err(Error::InvalidFadt);
        }
        let bytes =
            unsafe { acpi::physical_bytes(address, length) }.map_err(|_| Error::AcpiTableError)?;
        fadt = Some(parse_fadt(bytes)?);
    }
    let fadt = fadt.ok_or(Error::FadtNotFound)?;

    let dsdt_header = unsafe { acpi::physical_bytes(fadt.dsdt_address, ACPI_HEADER_BYTES) }
        .map_err(|_| Error::AcpiTableError)?;
    let dsdt_length = read_u32(dsdt_header, 4).ok_or(Error::InvalidDsdt)? as usize;
    if !(ACPI_HEADER_BYTES..=MAX_ACPI_TABLE_BYTES).contains(&dsdt_length) {
        return Err(Error::InvalidDsdt);
    }
    let dsdt_bytes = unsafe { acpi::physical_bytes(fadt.dsdt_address, dsdt_length) }
        .map_err(|_| Error::AcpiTableError)?;
    let s5 = parse_dsdt_s5(dsdt_bytes)?;
    Ok(PowerControls::from_fadt_and_s5(fadt, s5))
}

/// Read the optional CMOS century-register index from a unique, validated FADT.
///
/// A usable hint requires FADT revision 1 or newer (ACPI 1.0 defines this
/// field), a declared length reaching byte 108, a valid checksum, and the
/// supported baseline FADT fields. Indices
/// 0x00..=0x0d overlap standard RTC registers; indices at or above 0x80 are not
/// valid CMOS indices. Any missing, malformed, or duplicate FADT is treated as
/// no hint so RTC decoding can use its documented fallback.
///
/// SAFETY: the boot page tables identity-map physical memory below 1 GiB.
pub(crate) unsafe fn discover_century_register() -> Option<u8> {
    let rsdp_address = unsafe { acpi::find_rsdp_address() }.ok()?;
    let prefix = unsafe { acpi::physical_bytes(rsdp_address, 36) }.ok()?;
    let revision = *prefix.get(15)?;
    let rsdp_length = if revision < 2 {
        20
    } else {
        let length = read_u32(prefix, 20)? as usize;
        if !(36..=MAX_RSDP_BYTES).contains(&length) {
            return None;
        }
        length
    };
    let rsdp = unsafe { acpi::physical_bytes(rsdp_address, rsdp_length) }.ok()?;
    let root_pointer = acpi::parse_rsdp(rsdp).ok()?;
    let root_header =
        unsafe { acpi::physical_bytes(root_pointer.address, ACPI_HEADER_BYTES) }.ok()?;
    let root_length = read_u32(root_header, 4)? as usize;
    if !(ACPI_HEADER_BYTES..=MAX_ACPI_TABLE_BYTES).contains(&root_length) {
        return None;
    }
    let root_bytes = unsafe { acpi::physical_bytes(root_pointer.address, root_length) }.ok()?;
    let root = acpi::parse_root_table(root_bytes, root_pointer.entry_bytes).ok()?;

    let mut fadt_bytes = None;
    for index in 0..root.entry_count() {
        let address = root.entry_address(index)?;
        let header = unsafe { acpi::physical_bytes(address, ACPI_HEADER_BYTES) }.ok()?;
        if header.get(0..4) != Some(b"FACP".as_slice()) {
            continue;
        }
        if fadt_bytes.is_some() {
            return None;
        }
        let length = read_u32(header, 4)? as usize;
        if !(ACPI_HEADER_BYTES..=MAX_ACPI_TABLE_BYTES).contains(&length) {
            return None;
        }
        fadt_bytes = Some(unsafe { acpi::physical_bytes(address, length) }.ok()?);
    }

    parse_century_register(fadt_bytes?)
}

/// Parse a century index only from a checksum-valid, supported revision-1+ FADT.
/// Root-table uniqueness is enforced by `discover_century_register` before this
/// function is called.
pub(crate) fn parse_century_register(bytes: &[u8]) -> Option<u8> {
    let table = checked_table(bytes, b"FACP", FADT_CENTURY + 1, Error::InvalidFadt).ok()?;
    // The Century byte is part of the ACPI 1.0 FADT layout (revision 1).
    // Revision 3 is the later ACPI 2.0 FADT version; requiring that here
    // incorrectly ignores valid revision-1 firmware such as QEMU's PC machine.
    if *table.get(8)? == 0 {
        return None;
    }
    // Validate the supported baseline fields too, not just the optional byte.
    parse_fadt(table).ok()?;
    let register = *table.get(FADT_CENTURY)?;
    (0x0e..0x80).contains(&register).then_some(register)
}
