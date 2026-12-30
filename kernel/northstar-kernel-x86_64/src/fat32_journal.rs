//! Opt-in, one-entry redo journal for mirrored FAT32 FAT-entry updates.
//!
//! The journal uses three BPB-reserved sectors: matching checksummed format
//! markers at relative sectors 2 and 3, and a checksummed redo record at
//! relative sector 4. The record stores a FAT-sector index, entry offset, and
//! the new low 28-bit value; replay preserves each FAT copy's independent
//! reserved high nibble.
use super::*;

const JOURNAL_MARKER_RELATIVE_LBA: u32 = 2;
const JOURNAL_RECORD_RELATIVE_LBA: u32 = 4;
const JOURNAL_MARKER_MAGIC: &[u8; 8] = b"NSFATJNL";
const JOURNAL_RECORD_MAGIC: &[u8; 8] = b"NSJREC01";
const JOURNAL_VERSION: u16 = 1;
const JOURNAL_RECORD_PREPARED: u16 = 1;
const JOURNAL_CHECKSUM_OFFSET: usize = SECTOR_SIZE - 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct JournalLayout {
    record_lba: u32,
}

#[derive(Clone, Copy)]
struct FatEntryRedo {
    fat_sector_index: u32,
    entry_offset: usize,
    value: u32,
}

impl Volume {
    pub(super) fn initialize_fat32_journal<D: SectorDevice>(
        &mut self,
        device: &mut D,
    ) -> Result<(), Error<D::Error>> {
        if self.fat_start < JOURNAL_RECORD_RELATIVE_LBA + 1 {
            return Ok(());
        }
        let first_marker_lba = self.absolute_lba(JOURNAL_MARKER_RELATIVE_LBA)?;
        let second_marker_lba = self.absolute_lba(JOURNAL_MARKER_RELATIVE_LBA + 1)?;
        let mut first_marker = [0u8; SECTOR_SIZE];
        let mut second_marker = [0u8; SECTOR_SIZE];
        self.read_absolute(device, first_marker_lba, &mut first_marker)?;
        self.read_absolute(device, second_marker_lba, &mut second_marker)?;
        let first_valid = valid_marker(&first_marker);
        let second_valid = valid_marker(&second_marker);
        let first_has_magic = &first_marker[..JOURNAL_MARKER_MAGIC.len()] == JOURNAL_MARKER_MAGIC;
        let second_has_magic = &second_marker[..JOURNAL_MARKER_MAGIC.len()] == JOURNAL_MARKER_MAGIC;
        if first_valid != second_valid
            || (first_valid && first_marker != second_marker)
            || (!first_valid && (first_has_magic || second_has_magic))
        {
            return Err(Error::Fat32JournalCorrupt);
        }
        if !first_valid {
            let record_lba = self.absolute_lba(JOURNAL_RECORD_RELATIVE_LBA)?;
            let mut record = [0u8; SECTOR_SIZE];
            self.read_absolute(device, record_lba, &mut record)?;
            if &record[..JOURNAL_RECORD_MAGIC.len()] == JOURNAL_RECORD_MAGIC {
                return Err(Error::Fat32JournalCorrupt);
            }
            return Ok(());
        }
        let record_lba = self.absolute_lba(JOURNAL_RECORD_RELATIVE_LBA)?;
        self.journal = Some(JournalLayout { record_lba });
        self.replay_fat32_journal(device)?;
        self.reconcile_fsinfo_after_recovery(device)
    }

    pub(super) fn journaled_fat_entry<D: SectorDevice>(
        &self,
        device: &mut D,
        fat_sector_index: u32,
        entry_offset: usize,
        value: u32,
    ) -> Result<(), Error<D::Error>> {
        let layout = self.journal.ok_or(Error::Fat32JournalCorrupt)?;
        self.replay_fat32_journal(device)?;
        let record = encode_redo_record(fat_sector_index, entry_offset, value);
        self.write_absolute(device, layout.record_lba, &record)?;
        self.replay_fat32_journal(device)
    }

    pub(super) fn replay_fat32_journal<D: SectorDevice>(
        &self,
        device: &mut D,
    ) -> Result<(), Error<D::Error>> {
        let Some(layout) = self.journal else {
            return Ok(());
        };
        let mut sector = [0u8; SECTOR_SIZE];
        self.read_absolute(device, layout.record_lba, &mut sector)?;
        if sector == [0; SECTOR_SIZE] {
            return Ok(());
        }
        let redo = decode_redo_record(&sector, self.sectors_per_fat, self.max_cluster())?;
        for copy in 0..self.fat_count {
            let relative = self
                .fat_start
                .checked_add(
                    copy.checked_mul(self.sectors_per_fat)
                        .ok_or(Error::InvalidGeometry)?,
                )
                .and_then(|base| base.checked_add(redo.fat_sector_index))
                .ok_or(Error::InvalidGeometry)?;
            let lba = self.absolute_lba(relative)?;
            let mut fat_sector = [0u8; SECTOR_SIZE];
            self.read_absolute(device, lba, &mut fat_sector)?;
            let current = read_u32(&fat_sector, redo.entry_offset);
            if current & FAT32_ENTRY_MASK != redo.value {
                fat_sector[redo.entry_offset..redo.entry_offset + 4]
                    .copy_from_slice(&((current & !FAT32_ENTRY_MASK) | redo.value).to_le_bytes());
                self.write_absolute(device, lba, &fat_sector)?;
            }
        }
        self.write_absolute(device, layout.record_lba, &[0; SECTOR_SIZE])
    }
}

fn valid_marker(marker: &[u8; SECTOR_SIZE]) -> bool {
    &marker[..JOURNAL_MARKER_MAGIC.len()] == JOURNAL_MARKER_MAGIC
        && read_u16(marker, 8) == JOURNAL_VERSION
        && read_u16(marker, 10) == JOURNAL_RECORD_RELATIVE_LBA as u16
        && read_u32(marker, JOURNAL_CHECKSUM_OFFSET) == crc32(&marker[..JOURNAL_CHECKSUM_OFFSET])
}

fn encode_redo_record(fat_sector_index: u32, entry_offset: usize, value: u32) -> [u8; SECTOR_SIZE] {
    let mut sector = [0u8; SECTOR_SIZE];
    sector[..8].copy_from_slice(JOURNAL_RECORD_MAGIC);
    sector[8..10].copy_from_slice(&JOURNAL_VERSION.to_le_bytes());
    sector[10..12].copy_from_slice(&JOURNAL_RECORD_PREPARED.to_le_bytes());
    sector[12..16].copy_from_slice(&fat_sector_index.to_le_bytes());
    sector[16..18].copy_from_slice(&(entry_offset as u16).to_le_bytes());
    sector[20..24].copy_from_slice(&value.to_le_bytes());
    let checksum = crc32(&sector[..JOURNAL_CHECKSUM_OFFSET]);
    sector[JOURNAL_CHECKSUM_OFFSET..].copy_from_slice(&checksum.to_le_bytes());
    sector
}

fn decode_redo_record<E>(
    sector: &[u8; SECTOR_SIZE],
    sectors_per_fat: u32,
    max_cluster: u32,
) -> Result<FatEntryRedo, Error<E>> {
    if &sector[..8] != JOURNAL_RECORD_MAGIC
        || read_u16(sector, 8) != JOURNAL_VERSION
        || read_u16(sector, 10) != JOURNAL_RECORD_PREPARED
        || read_u32(sector, JOURNAL_CHECKSUM_OFFSET) != crc32(&sector[..JOURNAL_CHECKSUM_OFFSET])
        || sector[18..20] != [0, 0]
        || sector[24..JOURNAL_CHECKSUM_OFFSET]
            .iter()
            .any(|byte| *byte != 0)
    {
        return Err(Error::Fat32JournalCorrupt);
    }
    let fat_sector_index = read_u32(sector, 12);
    let entry_offset = usize::from(read_u16(sector, 16));
    let value = read_u32(sector, 20);
    let cluster = fat_sector_index
        .checked_mul((SECTOR_SIZE / 4) as u32)
        .and_then(|base| base.checked_add((entry_offset / 4) as u32))
        .ok_or(Error::Fat32JournalCorrupt)?;
    if fat_sector_index >= sectors_per_fat
        || entry_offset >= SECTOR_SIZE
        || entry_offset % 4 != 0
        || cluster < 2
        || cluster > max_cluster
        || value & !FAT32_ENTRY_MASK != 0
    {
        return Err(Error::Fat32JournalCorrupt);
    }
    Ok(FatEntryRedo {
        fat_sector_index,
        entry_offset,
        value,
    })
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 0 {
                crc >> 1
            } else {
                (crc >> 1) ^ 0xedb8_8320
            };
        }
    }
    !crc
}
