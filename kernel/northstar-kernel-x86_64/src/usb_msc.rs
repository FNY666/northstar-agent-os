pub const CBW_BYTES: usize = 31;
pub const CSW_BYTES: usize = 13;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BulkEndpoints {
    pub configuration_value: u8,
    pub interface_number: u8,
    pub bulk_in_address: u8,
    pub bulk_in_max_packet_size: u16,
    pub bulk_out_address: u8,
    pub bulk_out_max_packet_size: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DescriptorError {
    Malformed,
    Unsupported,
    NoBotInterface,
}

/// Finds the sole USB Mass Storage Bulk-Only Transport alternate-setting-zero interface.
///
/// USB 2.x full-speed (2) and high-speed (3) bulk endpoint packet sizes are checked
/// against the values permitted by the USB specification. All descriptor traversal is
/// bounded by the configuration descriptor's declared, exact slice length.
pub fn find_bot_endpoints(
    configuration: &[u8],
    speed: u8,
) -> Result<BulkEndpoints, DescriptorError> {
    if configuration.len() < 9 || configuration[1] != 2 || configuration[0] != 9 {
        return Err(DescriptorError::Malformed);
    }

    let config_len = usize::from(configuration[0]);
    if config_len > configuration.len() {
        return Err(DescriptorError::Malformed);
    }
    let total_len = usize::from(u16::from_le_bytes([configuration[2], configuration[3]]));
    if total_len != configuration.len() || total_len < config_len {
        return Err(DescriptorError::Malformed);
    }
    if speed != 2 && speed != 3 {
        return Err(DescriptorError::Unsupported);
    }

    let configuration_value = configuration[5];
    let mut offset = config_len;
    let mut current_is_bot = false;
    let mut matched_interfaces = 0u8;
    let mut interface_number = 0u8;
    let mut bulk_in_address = 0u8;
    let mut bulk_in_max_packet_size = 0u16;
    let mut bulk_out_address = 0u8;
    let mut bulk_out_max_packet_size = 0u16;
    let mut have_in = false;
    let mut have_out = false;

    while offset < total_len {
        if total_len - offset < 2 {
            return Err(DescriptorError::Malformed);
        }
        let descriptor_len = usize::from(configuration[offset]);
        let descriptor_type = configuration[offset + 1];
        if descriptor_len < 2 || descriptor_len > total_len - offset {
            return Err(DescriptorError::Malformed);
        }

        match descriptor_type {
            4 => {
                if descriptor_len != 9 {
                    return Err(DescriptorError::Malformed);
                }
                current_is_bot = configuration[offset + 3] == 0
                    && configuration[offset + 5] == 0x08
                    && configuration[offset + 6] == 0x06
                    && configuration[offset + 7] == 0x50;
                if current_is_bot {
                    if matched_interfaces != 0 {
                        return Err(DescriptorError::Unsupported);
                    }
                    matched_interfaces = 1;
                    interface_number = configuration[offset + 2];
                    have_in = false;
                    have_out = false;
                    bulk_in_address = 0;
                    bulk_in_max_packet_size = 0;
                    bulk_out_address = 0;
                    bulk_out_max_packet_size = 0;
                }
            }
            5 => {
                if descriptor_len < 7 {
                    return Err(DescriptorError::Malformed);
                }
                if current_is_bot {
                    if descriptor_len != 7 {
                        return Err(DescriptorError::Malformed);
                    }
                    let address = configuration[offset + 2];
                    let attributes = configuration[offset + 3];
                    let raw_packet_size =
                        u16::from_le_bytes([configuration[offset + 4], configuration[offset + 5]]);
                    if address & 0x70 != 0 || address & 0x0f == 0 {
                        return Err(DescriptorError::Unsupported);
                    }
                    if attributes != 0x02 || raw_packet_size & 0xf800 != 0 {
                        return Err(DescriptorError::Unsupported);
                    }
                    let packet_size = raw_packet_size & 0x07ff;
                    let packet_size_valid = if speed == 2 {
                        packet_size == 8
                            || packet_size == 16
                            || packet_size == 32
                            || packet_size == 64
                    } else {
                        packet_size == 512
                    };
                    if !packet_size_valid {
                        return Err(DescriptorError::Unsupported);
                    }

                    if (have_in && address == bulk_in_address)
                        || (have_out && address == bulk_out_address)
                    {
                        return Err(DescriptorError::Unsupported);
                    }
                    if address & 0x80 != 0 {
                        if have_in {
                            return Err(DescriptorError::Unsupported);
                        }
                        have_in = true;
                        bulk_in_address = address;
                        bulk_in_max_packet_size = packet_size;
                    } else {
                        if have_out {
                            return Err(DescriptorError::Unsupported);
                        }
                        have_out = true;
                        bulk_out_address = address;
                        bulk_out_max_packet_size = packet_size;
                    }
                }
            }
            _ => {}
        }
        offset += descriptor_len;
    }

    if matched_interfaces == 0 {
        return Err(DescriptorError::NoBotInterface);
    }
    if !have_in || !have_out {
        return Err(DescriptorError::Unsupported);
    }

    Ok(BulkEndpoints {
        configuration_value,
        interface_number,
        bulk_in_address,
        bulk_in_max_packet_size,
        bulk_out_address,
        bulk_out_max_packet_size,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BotError {
    InvalidArgument,
    BadCswSignature,
    CswTagMismatch,
    CswResidue,
    CommandFailed,
    PhaseError,
    InvalidCapacity,
    UnsupportedCapacity,
    OutOfRange,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cbw([u8; CBW_BYTES]);

impl Cbw {
    pub fn new(
        tag: u32,
        transfer_length: u32,
        data_in: bool,
        lun: u8,
        cdb: &[u8],
    ) -> Result<Cbw, BotError> {
        if lun > 15 || cdb.is_empty() || cdb.len() > 16 {
            return Err(BotError::InvalidArgument);
        }

        let mut bytes = [0u8; CBW_BYTES];
        bytes[0..4].copy_from_slice(&0x4342_5355u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&tag.to_le_bytes());
        bytes[8..12].copy_from_slice(&transfer_length.to_le_bytes());
        bytes[12] = if data_in { 0x80 } else { 0 };
        bytes[13] = lun;
        bytes[14] = cdb.len() as u8;
        bytes[15..15 + cdb.len()].copy_from_slice(cdb);
        Ok(Cbw(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; CBW_BYTES] {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CswResult {
    pub residue: u32,
    pub status: CswStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CswStatus {
    Passed,
    Failed,
}

pub fn parse_csw(
    bytes: &[u8; CSW_BYTES],
    expected_tag: u32,
    requested: u32,
) -> Result<CswResult, BotError> {
    let signature = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if signature != 0x5342_5355 {
        return Err(BotError::BadCswSignature);
    }
    let tag = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if tag != expected_tag {
        return Err(BotError::CswTagMismatch);
    }
    let residue = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if residue > requested {
        return Err(BotError::CswResidue);
    }
    let status = match bytes[12] {
        0 => CswStatus::Passed,
        1 => CswStatus::Failed,
        2 => return Err(BotError::PhaseError),
        _ => return Err(BotError::InvalidArgument),
    };
    Ok(CswResult { residue, status })
}

pub fn inquiry_cdb() -> [u8; 6] {
    [0x12, 0, 0, 0, 36, 0]
}

pub fn test_unit_ready_cdb() -> [u8; 6] {
    [0x00; 6]
}

pub fn request_sense_cdb() -> [u8; 6] {
    [0x03, 0, 0, 0, 18, 0]
}

pub fn read_capacity10_cdb() -> [u8; 10] {
    [0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

pub fn read10_cdb(lba: u32, blocks: u16, capacity: u32) -> Result<[u8; 10], BotError> {
    if blocks == 0 {
        return Err(BotError::InvalidArgument);
    }
    if capacity == 0 {
        return Err(BotError::InvalidCapacity);
    }
    let end_lba = lba
        .checked_add(u32::from(blocks))
        .ok_or(BotError::OutOfRange)?;
    if end_lba > capacity {
        return Err(BotError::OutOfRange);
    }

    let mut cdb = [0u8; 10];
    cdb[0] = 0x28;
    cdb[2..6].copy_from_slice(&lba.to_be_bytes());
    cdb[7..9].copy_from_slice(&blocks.to_be_bytes());
    Ok(cdb)
}

pub fn parse_read_capacity10(data: &[u8; 8]) -> Result<u32, BotError> {
    let last_lba = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let block_size = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if block_size != 512 || last_lba == u32::MAX {
        return Err(BotError::UnsupportedCapacity);
    }
    last_lba.checked_add(1).ok_or(BotError::InvalidCapacity)
}

pub const SECTOR_SIZE: usize = 512;

/// Read-only transport surface consumed by `ReadOnlyDevice`.
pub trait SectorReader {
    type Error;

    fn sector_count(&self) -> u32;
    fn read_sector(&mut self, lba: u32, sector: &mut [u8; SECTOR_SIZE]) -> Result<(), Self::Error>;
    fn read_sectors(&mut self, lba: u32, buffer: &mut [u8]) -> Result<(), Self::Error>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadOnlyError<E> {
    Transport(E),
    ReadOnly,
}

/// A sector transport that exposes reads while unconditionally denying every write path.
pub struct ReadOnlyDevice<R> {
    reader: R,
}

impl<R: SectorReader> ReadOnlyDevice<R> {
    pub const fn new(reader: R) -> Self {
        Self { reader }
    }

    pub fn sector_count(&self) -> u32 {
        self.reader.sector_count()
    }

    pub fn read_sector(
        &mut self,
        lba: u32,
        sector: &mut [u8; SECTOR_SIZE],
    ) -> Result<(), ReadOnlyError<R::Error>> {
        self.reader
            .read_sector(lba, sector)
            .map_err(ReadOnlyError::Transport)
    }

    pub fn read_sectors(
        &mut self,
        lba: u32,
        buffer: &mut [u8],
    ) -> Result<(), ReadOnlyError<R::Error>> {
        self.reader
            .read_sectors(lba, buffer)
            .map_err(ReadOnlyError::Transport)
    }

    pub fn write_sector(
        &mut self,
        _lba: u32,
        _sector: &[u8; SECTOR_SIZE],
    ) -> Result<(), ReadOnlyError<R::Error>> {
        Err(ReadOnlyError::ReadOnly)
    }

    pub fn write_sectors(
        &mut self,
        _lba: u32,
        _buffer: &[u8],
    ) -> Result<(), ReadOnlyError<R::Error>> {
        Err(ReadOnlyError::ReadOnly)
    }

    pub fn flush(&mut self) -> Result<(), ReadOnlyError<R::Error>> {
        Err(ReadOnlyError::ReadOnly)
    }
}
