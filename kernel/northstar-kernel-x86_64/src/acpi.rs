//! Bounded ACPI discovery for the x86 BIOS kernel.
//!
//! The parser accepts only checksum-valid RSDP, RSDT/XSDT and MADT data. It
//! supports legacy xAPIC processor records and the MADT local-APIC address
//! override. x2APIC records are rejected explicitly because this kernel uses
//! xAPIC MMIO, not the x2APIC MSR interface.

const ACPI_HEADER_BYTES: usize = 36;
const MADT_HEADER_BYTES: usize = 44;
const MAX_ACPI_TABLE_BYTES: usize = 1024 * 1024;
const MAX_RSDP_BYTES: usize = 4096;
const MAX_IO_APICS: usize = 8;
const ISA_IRQ_COUNT: usize = 16;
const PHYSICAL_IDENTITY_LIMIT: u64 = 1 << 30;
const RSDP_SIGNATURE: &[u8; 8] = b"RSD PTR ";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    RsdpNotFound,
    InvalidRsdp,
    InvalidRootTable,
    MadtNotFound,
    InvalidMadt,
    InvalidMadtEntry,
    LocalApicNotFound,
    UnsupportedX2Apic,
    PhysicalAddressOutOfRange,
}
impl Error {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::RsdpNotFound => "rsdp_not_found",
            Self::InvalidRsdp => "invalid_rsdp",
            Self::InvalidRootTable => "invalid_root_table",
            Self::MadtNotFound => "madt_not_found",
            Self::InvalidMadt => "invalid_madt",
            Self::InvalidMadtEntry => "invalid_madt_entry",
            Self::LocalApicNotFound => "local_apic_not_found",
            Self::UnsupportedX2Apic => "x2apic_unsupported",
            Self::PhysicalAddressOutOfRange => "physical_address_out_of_range",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RootPointer {
    pub(crate) address: u64,
    pub(crate) entry_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RootTable<'a> {
    entry_bytes: usize,
    entries: &'a [u8],
}
impl RootTable<'_> {
    pub(crate) fn entry_count(self) -> usize {
        self.entries.len() / self.entry_bytes
    }

    pub(crate) fn entry_address(self, index: usize) -> Option<u64> {
        if index >= self.entry_count() {
            return None;
        }
        let offset = index.checked_mul(self.entry_bytes)?;
        let entry = self.entries.get(offset..offset + self.entry_bytes)?;
        let address = if self.entry_bytes == 8 {
            read_u64(entry, 0)?
        } else {
            read_u32(entry, 0)? as u64
        };
        (address != 0).then_some(address)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct MadtInfo {
    pub(crate) local_apic_address: u64,
    pub(crate) enabled_processors: u8,
    pub(crate) io_apics: u8,
    pub(crate) io_apic_records: [IoApicInfo; MAX_IO_APICS],
    pub(crate) isa_overrides: [Option<IsaInterruptOverride>; ISA_IRQ_COUNT],
    pub(crate) pcat_compat: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct IoApicInfo {
    pub(crate) id: u8,
    pub(crate) address: u64,
    pub(crate) gsi_base: u32,
}

impl IoApicInfo {
    const EMPTY: Self = Self {
        id: 0,
        address: 0,
        gsi_base: 0,
    };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct IsaInterruptOverride {
    pub(crate) gsi: u32,
    pub(crate) flags: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct IsaInterruptRoute {
    pub(crate) gsi: u32,
    pub(crate) active_low: bool,
    pub(crate) level_triggered: bool,
}

impl MadtInfo {
    /// Resolve an ISA IRQ through its MADT ISO, or use the ISA conforming
    /// default (identity GSI, active-high, edge-triggered).
    pub(crate) fn isa_route(self, source: u8) -> Option<IsaInterruptRoute> {
        let source_index = usize::from(source);
        if source_index >= ISA_IRQ_COUNT {
            return None;
        }
        let Some(override_entry) = self.isa_overrides[source_index] else {
            return Some(IsaInterruptRoute {
                gsi: u32::from(source),
                active_low: false,
                level_triggered: false,
            });
        };
        let polarity = override_entry.flags & 0x3;
        let trigger = (override_entry.flags >> 2) & 0x3;
        Some(IsaInterruptRoute {
            gsi: override_entry.gsi,
            active_low: polarity == 0x3,
            level_triggered: trigger == 0x3,
        })
    }
}

pub(crate) fn parse_rsdp(bytes: &[u8]) -> Result<RootPointer, Error> {
    if bytes.len() < 20 || bytes.get(0..8) != Some(RSDP_SIGNATURE.as_slice()) {
        return Err(Error::InvalidRsdp);
    }
    if checksum(&bytes[..20]) != 0 {
        return Err(Error::InvalidRsdp);
    }
    let revision = *bytes.get(15).ok_or(Error::InvalidRsdp)?;
    if revision < 2 {
        let address = read_u32(bytes, 16).ok_or(Error::InvalidRsdp)? as u64;
        return (address != 0)
            .then_some(RootPointer {
                address,
                entry_bytes: 4,
            })
            .ok_or(Error::InvalidRsdp);
    }

    if bytes.len() < 36 {
        return Err(Error::InvalidRsdp);
    }
    let length = read_u32(bytes, 20).ok_or(Error::InvalidRsdp)? as usize;
    if !(36..=MAX_RSDP_BYTES).contains(&length) || length > bytes.len() {
        return Err(Error::InvalidRsdp);
    }
    if checksum(&bytes[..length]) != 0 {
        return Err(Error::InvalidRsdp);
    }
    let xsdt = read_u64(bytes, 24).ok_or(Error::InvalidRsdp)?;
    if xsdt != 0 {
        return Ok(RootPointer {
            address: xsdt,
            entry_bytes: 8,
        });
    }
    let rsdt = read_u32(bytes, 16).ok_or(Error::InvalidRsdp)? as u64;
    (rsdt != 0)
        .then_some(RootPointer {
            address: rsdt,
            entry_bytes: 4,
        })
        .ok_or(Error::InvalidRsdp)
}

pub(crate) fn parse_root_table(bytes: &[u8], entry_bytes: usize) -> Result<RootTable<'_>, Error> {
    if !matches!(entry_bytes, 4 | 8) || bytes.len() < ACPI_HEADER_BYTES {
        return Err(Error::InvalidRootTable);
    }
    let signature = bytes.get(0..4).ok_or(Error::InvalidRootTable)?;
    if (entry_bytes == 4 && signature != b"RSDT") || (entry_bytes == 8 && signature != b"XSDT") {
        return Err(Error::InvalidRootTable);
    }
    let length = read_u32(bytes, 4).ok_or(Error::InvalidRootTable)? as usize;
    if !(ACPI_HEADER_BYTES..=MAX_ACPI_TABLE_BYTES).contains(&length) || length > bytes.len() {
        return Err(Error::InvalidRootTable);
    }
    if checksum(&bytes[..length]) != 0 || (length - ACPI_HEADER_BYTES) % entry_bytes != 0 {
        return Err(Error::InvalidRootTable);
    }
    Ok(RootTable {
        entry_bytes,
        entries: &bytes[ACPI_HEADER_BYTES..length],
    })
}

pub(crate) fn parse_madt(bytes: &[u8]) -> Result<MadtInfo, Error> {
    if bytes.len() < MADT_HEADER_BYTES || bytes.get(0..4) != Some(b"APIC".as_slice()) {
        return Err(Error::InvalidMadt);
    }
    let length = read_u32(bytes, 4).ok_or(Error::InvalidMadt)? as usize;
    if !(MADT_HEADER_BYTES..=MAX_ACPI_TABLE_BYTES).contains(&length) || length > bytes.len() {
        return Err(Error::InvalidMadt);
    }
    let table = &bytes[..length];
    if checksum(table) != 0 {
        return Err(Error::InvalidMadt);
    }
    let mut local_apic_address = read_u32(table, 36).ok_or(Error::InvalidMadt)? as u64;
    let mut enabled_processors = 0u8;
    let mut io_apics = 0u8;
    let mut io_apic_records = [IoApicInfo::EMPTY; MAX_IO_APICS];
    let mut isa_overrides = [None; ISA_IRQ_COUNT];
    let mut address_override_seen = false;
    let mut cursor = MADT_HEADER_BYTES;
    while cursor < length {
        let kind = *table.get(cursor).ok_or(Error::InvalidMadtEntry)?;
        let entry_length = *table.get(cursor + 1).ok_or(Error::InvalidMadtEntry)? as usize;
        if entry_length < 2
            || cursor
                .checked_add(entry_length)
                .is_none_or(|end| end > length)
        {
            return Err(Error::InvalidMadtEntry);
        }
        let entry = &table[cursor..cursor + entry_length];
        match kind {
            0 => {
                if entry_length != 8 {
                    return Err(Error::InvalidMadtEntry);
                }
                let flags = read_u32(entry, 4).ok_or(Error::InvalidMadtEntry)?;
                if flags & 0x3 != 0 {
                    enabled_processors = enabled_processors.saturating_add(1);
                }
            }
            1 => {
                if entry_length != 12 {
                    return Err(Error::InvalidMadtEntry);
                }
                let id = *entry.get(2).ok_or(Error::InvalidMadtEntry)?;
                let reserved = *entry.get(3).ok_or(Error::InvalidMadtEntry)?;
                let address = read_u32(entry, 4).ok_or(Error::InvalidMadtEntry)? as u64;
                let gsi_base = read_u32(entry, 8).ok_or(Error::InvalidMadtEntry)?;
                if reserved != 0
                    || address == 0
                    || address & 0xfff != 0
                    || io_apics as usize >= MAX_IO_APICS
                    || io_apic_records[..io_apics as usize].iter().any(|record| {
                        record.id == id || record.address == address || record.gsi_base == gsi_base
                    })
                {
                    return Err(Error::InvalidMadtEntry);
                }
                io_apic_records[io_apics as usize] = IoApicInfo {
                    id,
                    address,
                    gsi_base,
                };
                io_apics = io_apics.saturating_add(1);
            }
            2 => {
                if entry_length != 10 {
                    return Err(Error::InvalidMadtEntry);
                }
                let bus = *entry.get(2).ok_or(Error::InvalidMadtEntry)?;
                let source = *entry.get(3).ok_or(Error::InvalidMadtEntry)?;
                let gsi = read_u32(entry, 4).ok_or(Error::InvalidMadtEntry)?;
                let flags = read_u16(entry, 8).ok_or(Error::InvalidMadtEntry)?;
                let source_index = usize::from(source);
                let polarity = flags & 0x3;
                let trigger = (flags >> 2) & 0x3;
                if bus != 0
                    || source_index >= ISA_IRQ_COUNT
                    || flags & !0x0f != 0
                    || polarity == 0x2
                    || trigger == 0x2
                    || isa_overrides[source_index].is_some()
                {
                    return Err(Error::InvalidMadtEntry);
                }
                isa_overrides[source_index] = Some(IsaInterruptOverride { gsi, flags });
            }
            5 => {
                if entry_length != 12 || address_override_seen {
                    return Err(Error::InvalidMadtEntry);
                }
                local_apic_address = read_u64(entry, 4).ok_or(Error::InvalidMadtEntry)?;
                address_override_seen = true;
            }
            9 => return Err(Error::UnsupportedX2Apic),
            _ => {}
        }
        cursor += entry_length;
    }
    if enabled_processors == 0 {
        return Err(Error::LocalApicNotFound);
    }
    if local_apic_address == 0
        || local_apic_address & 0xfff != 0
        || local_apic_address >= (1u64 << 32)
    {
        return Err(Error::InvalidMadt);
    }
    Ok(MadtInfo {
        local_apic_address,
        enabled_processors,
        io_apics,
        io_apic_records,
        isa_overrides,
        pcat_compat: read_u32(table, 40).ok_or(Error::InvalidMadt)? & 1 != 0,
    })
}

/// Read the BIOS-provided ACPI root and locate a checksum-valid MADT.
///
/// SAFETY: this kernel's boot page tables identity-map physical RAM below 1 GiB;
/// callers must invoke this before replacing that shared mapping.
pub(crate) unsafe fn discover_madt() -> Result<MadtInfo, Error> {
    let rsdp_address = unsafe { find_rsdp_address()? };
    let prefix = unsafe { physical_bytes(rsdp_address, 36)? };
    let revision = *prefix.get(15).ok_or(Error::InvalidRsdp)?;
    let rsdp_length = if revision < 2 {
        20
    } else {
        let length = read_u32(prefix, 20).ok_or(Error::InvalidRsdp)? as usize;
        if !(36..=MAX_RSDP_BYTES).contains(&length) {
            return Err(Error::InvalidRsdp);
        }
        length
    };
    let rsdp = unsafe { physical_bytes(rsdp_address, rsdp_length)? };
    let root_pointer = parse_rsdp(rsdp)?;
    let root_header = unsafe { physical_bytes(root_pointer.address, ACPI_HEADER_BYTES)? };
    let root_length = read_u32(root_header, 4).ok_or(Error::InvalidRootTable)? as usize;
    if !(ACPI_HEADER_BYTES..=MAX_ACPI_TABLE_BYTES).contains(&root_length) {
        return Err(Error::InvalidRootTable);
    }
    let root_bytes = unsafe { physical_bytes(root_pointer.address, root_length)? };
    let root = parse_root_table(root_bytes, root_pointer.entry_bytes)?;
    for index in 0..root.entry_count() {
        let address = root.entry_address(index).ok_or(Error::InvalidRootTable)?;
        let header = unsafe { physical_bytes(address, ACPI_HEADER_BYTES)? };
        if header.get(0..4) != Some(b"APIC".as_slice()) {
            continue;
        }
        let length = read_u32(header, 4).ok_or(Error::InvalidMadt)? as usize;
        if !(MADT_HEADER_BYTES..=MAX_ACPI_TABLE_BYTES).contains(&length) {
            return Err(Error::InvalidMadt);
        }
        let table = unsafe { physical_bytes(address, length)? };
        return parse_madt(table);
    }
    Err(Error::MadtNotFound)
}

pub(crate) unsafe fn find_rsdp_address() -> Result<u64, Error> {
    let ebda_segment = unsafe { (0x40e as *const u16).read_unaligned() } as u64;
    let ebda = ebda_segment << 4;
    if (0x80000..0xa0000).contains(&ebda) {
        if let Some(address) = unsafe { scan_rsdp(ebda, ebda.saturating_add(1024).min(0xa0000)) } {
            return Ok(address);
        }
    }
    unsafe { scan_rsdp(0xe0000, 0x100000) }.ok_or(Error::RsdpNotFound)
}

unsafe fn scan_rsdp(start: u64, end: u64) -> Option<u64> {
    let mut address = (start + 15) & !15;
    while address.checked_add(36).is_some_and(|last| last <= end) {
        let bytes = unsafe { physical_bytes(address, 36).ok()? };
        if bytes.get(0..8) == Some(RSDP_SIGNATURE.as_slice()) {
            let revision = *bytes.get(15)?;
            let length = if revision < 2 {
                20
            } else {
                let length = read_u32(bytes, 20)? as usize;
                if !(36..=MAX_RSDP_BYTES).contains(&length)
                    || address
                        .checked_add(length as u64)
                        .is_none_or(|last| last > end)
                {
                    address += 16;
                    continue;
                }
                length
            };
            let full = unsafe { physical_bytes(address, length).ok()? };
            if parse_rsdp(full).is_ok() {
                return Some(address);
            }
        }
        address += 16;
    }
    None
}

pub(crate) unsafe fn physical_bytes(address: u64, length: usize) -> Result<&'static [u8], Error> {
    let end = address
        .checked_add(length as u64)
        .ok_or(Error::PhysicalAddressOutOfRange)?;
    if address == 0 || end > PHYSICAL_IDENTITY_LIMIT {
        return Err(Error::PhysicalAddressOutOfRange);
    }
    Ok(unsafe { core::slice::from_raw_parts(address as *const u8, length) })
}

fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let bytes = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let bytes = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let bytes = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}
