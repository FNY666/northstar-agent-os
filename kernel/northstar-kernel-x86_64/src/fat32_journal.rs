//! Opt-in FAT32 redo journals.
//!
//! V1 remains byte-compatible: markers at relative sectors 2 and 3, and a
//! one-entry mirrored-FAT redo record at sector 4. V2 is provisioned by a
//! formatter (this code never provisions it): the same marker pair advertises
//! descriptor sector 4 and eight redo-image sectors at 8..=15 (sector 5 and
//! the conventional backup boot/FSInfo sectors 6/7 stay untouched). V2 uses the
//! descriptor for idempotent full-sector rename redo; no unmarked volume is
//! modified. Replay assumes ordered, persistent sector writes as observed by
//! this SectorDevice; readback is verification, not a hardware flush barrier.
use super::*;

const MARKER_RELATIVE_LBA: u32 = 2;
const DESCRIPTOR_RELATIVE_LBA: u32 = 4;
const V2_IMAGE_RELATIVE_LBA: u32 = 8;
const V2_IMAGE_COUNT: usize = 8;
const MARKER_MAGIC: &[u8; 8] = b"NSFATJNL";
const FAT_RECORD_MAGIC: &[u8; 8] = b"NSJREC01";
const DIR_RECORD_MAGIC: &[u8; 8] = b"NSJDIR02";
const V1_VERSION: u16 = 1;
const V2_VERSION: u16 = 2;
const PREPARED: u16 = 1;
const CHECKSUM_OFFSET: usize = SECTOR_SIZE - 4;
const DIR_HEADER_BYTES: usize = 32;
const DIR_ENTRY_BYTES: usize = 12;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct JournalLayout {
    record_lba: u32,
    version: u16,
}

#[derive(Clone, Copy)]
struct FatEntryRedo {
    fat_sector_index: u32,
    entry_offset: usize,
    value: u32,
}

#[derive(Clone, Copy)]
struct DirectoryRedo {
    relative_lba: u32,
    image_index: usize,
    image_crc: u32,
}

impl Volume {
    pub(super) fn initialize_fat32_journal<D: SectorDevice>(
        &mut self,
        device: &mut D,
    ) -> Result<(), Error<D::Error>> {
        if self.fat_start <= DESCRIPTOR_RELATIVE_LBA {
            return Ok(());
        }
        let first_lba = self.absolute_lba(MARKER_RELATIVE_LBA)?;
        let second_lba = self.absolute_lba(MARKER_RELATIVE_LBA + 1)?;
        let mut first = [0u8; SECTOR_SIZE];
        let mut second = [0u8; SECTOR_SIZE];
        self.read_absolute(device, first_lba, &mut first)?;
        self.read_absolute(device, second_lba, &mut second)?;
        let first_version = decode_marker(&first);
        let second_version = decode_marker(&second);
        let first_has_magic = &first[..8] == MARKER_MAGIC;
        let second_has_magic = &second[..8] == MARKER_MAGIC;
        if first_version != second_version
            || (first_version.is_some() && first != second)
            || (first_version.is_none() && (first_has_magic || second_has_magic))
        {
            return Err(Error::Fat32JournalCorrupt);
        }
        let record_lba = self.absolute_lba(DESCRIPTOR_RELATIVE_LBA)?;
        let Some(version) = first_version else {
            let mut record = [0u8; SECTOR_SIZE];
            self.read_absolute(device, record_lba, &mut record)?;
            if &record[..8] == FAT_RECORD_MAGIC || &record[..8] == DIR_RECORD_MAGIC {
                return Err(Error::Fat32JournalCorrupt);
            }
            return Ok(());
        };
        if self.journal_reserved_collision(version) {
            return Err(Error::Fat32JournalCorrupt);
        }
        self.journal = Some(JournalLayout {
            record_lba,
            version,
        });
        self.replay_fat32_journal(device)?;
        self.reconcile_fsinfo_after_recovery(device)
    }

    fn journal_reserved_collision(&self, version: u16) -> bool {
        if version == V2_VERSION && self.fat_start < V2_IMAGE_RELATIVE_LBA + V2_IMAGE_COUNT as u32 {
            return true;
        }
        let in_journal = |sector: u32| {
            (MARKER_RELATIVE_LBA..=DESCRIPTOR_RELATIVE_LBA).contains(&sector)
                || (version == V2_VERSION
                    && (V2_IMAGE_RELATIVE_LBA..V2_IMAGE_RELATIVE_LBA + V2_IMAGE_COUNT as u32)
                        .contains(&sector))
        };
        self.fs_info_sector.is_some_and(in_journal)
            || self.backup_boot_sector.is_some_and(in_journal)
            || self.backup_fs_info_sector.is_some_and(in_journal)
    }

    pub(super) fn supports_atomic_rename(&self) -> bool {
        self.journal
            .is_some_and(|layout| layout.version == V2_VERSION)
    }

    /// Called before public reads and mutations. A pending descriptor is
    /// replayed or the operation fails before observing or changing home sectors.
    pub(super) fn prepare_mutation<D: SectorDevice>(
        &self,
        device: &mut D,
    ) -> Result<(), Error<D::Error>> {
        self.replay_fat32_journal(device)
    }

    pub(super) fn journaled_directory_transaction<D: SectorDevice>(
        &self,
        device: &mut D,
        patches: &[DirectoryPatch],
    ) -> Result<(), Error<D::Error>> {
        let layout = self.journal.ok_or(Error::Fat32JournalCorrupt)?;
        if layout.version != V2_VERSION || patches.is_empty() || patches.len() > V2_IMAGE_COUNT {
            return Err(Error::Fat32JournalCorrupt);
        }
        self.replay_fat32_journal(device)?;
        let mut descriptor = [0u8; SECTOR_SIZE];
        descriptor[..8].copy_from_slice(DIR_RECORD_MAGIC);
        descriptor[8..10].copy_from_slice(&V2_VERSION.to_le_bytes());
        descriptor[10..12].copy_from_slice(&PREPARED.to_le_bytes());
        descriptor[12..14].copy_from_slice(&(patches.len() as u16).to_le_bytes());
        descriptor[16..20].copy_from_slice(&self.volume_start.to_le_bytes());
        descriptor[20..24].copy_from_slice(&self.total_sectors.to_le_bytes());
        descriptor[24..28].copy_from_slice(&self.data_start.to_le_bytes());
        for (index, patch) in patches.iter().enumerate() {
            if patch.lba < self.volume_start {
                return Err(Error::Fat32JournalCorrupt);
            }
            let relative = patch.lba - self.volume_start;
            self.validate_journal_target(relative)?;
            if patches[..index].iter().any(|prior| prior.lba == patch.lba) {
                return Err(Error::Fat32JournalCorrupt);
            }
            let image_lba = self.absolute_lba(V2_IMAGE_RELATIVE_LBA + index as u32)?;
            self.write_absolute(device, image_lba, &patch.updated)?;
            let mut observed = [0u8; SECTOR_SIZE];
            self.read_absolute(device, image_lba, &mut observed)?;
            if observed != patch.updated {
                return Err(Error::PartialCopy);
            }
            let at = DIR_HEADER_BYTES + index * DIR_ENTRY_BYTES;
            descriptor[at..at + 4].copy_from_slice(&relative.to_le_bytes());
            descriptor[at + 4..at + 6].copy_from_slice(&(index as u16).to_le_bytes());
            descriptor[at + 8..at + 12].copy_from_slice(&crc32(&patch.updated).to_le_bytes());
        }
        device.flush().map_err(Error::DeviceFlush)?;
        let checksum = crc32(&descriptor[..CHECKSUM_OFFSET]);
        descriptor[CHECKSUM_OFFSET..].copy_from_slice(&checksum.to_le_bytes());
        // The descriptor is the commit point. Its flush must complete before any
        // target sectors can be changed; all images were flushed before this write.
        self.write_absolute(device, layout.record_lba, &descriptor)?;
        let mut observed = [0u8; SECTOR_SIZE];
        self.read_absolute(device, layout.record_lba, &mut observed)?;
        if observed != descriptor {
            return Err(Error::PartialCopy);
        }
        device.flush().map_err(Error::DeviceFlush)?;
        self.replay_fat32_journal(device)
    }

    fn validate_journal_target<E>(&self, relative: u32) -> Result<(), Error<E>> {
        if relative < self.data_start || relative >= self.total_sectors {
            return Err(Error::Fat32JournalCorrupt);
        }
        self.absolute_lba(relative).map(|_| ())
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
        let record = encode_fat_record(fat_sector_index, entry_offset, value);
        self.write_absolute(device, layout.record_lba, &record)?;
        device.flush().map_err(Error::DeviceFlush)?;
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
        if &sector[..8] == FAT_RECORD_MAGIC {
            let redo = decode_fat_record(&sector, self.sectors_per_fat, self.max_cluster())?;
            self.replay_fat_entry(device, layout, redo)?;
        } else if &sector[..8] == DIR_RECORD_MAGIC && layout.version == V2_VERSION {
            self.replay_directory_transaction(device, layout, &sector)?;
        } else {
            return Err(Error::Fat32JournalCorrupt);
        }
        // Keep the descriptor until every idempotent home write is durable. This
        // also makes replay safe if a later clear write or flush is interrupted.
        device.flush().map_err(Error::DeviceFlush)?;
        self.write_absolute(device, layout.record_lba, &[0; SECTOR_SIZE])?;
        let mut observed = [0u8; SECTOR_SIZE];
        self.read_absolute(device, layout.record_lba, &mut observed)?;
        if observed != [0; SECTOR_SIZE] {
            return Err(Error::PartialCopy);
        }
        device.flush().map_err(Error::DeviceFlush)?;
        Ok(())
    }

    fn replay_fat_entry<D: SectorDevice>(
        &self,
        device: &mut D,
        _layout: JournalLayout,
        redo: FatEntryRedo,
    ) -> Result<(), Error<D::Error>> {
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
                let mut observed = [0u8; SECTOR_SIZE];
                self.read_absolute(device, lba, &mut observed)?;
                if observed != fat_sector {
                    return Err(Error::PartialCopy);
                }
            }
        }
        Ok(())
    }

    fn replay_directory_transaction<D: SectorDevice>(
        &self,
        device: &mut D,
        _layout: JournalLayout,
        descriptor: &[u8; SECTOR_SIZE],
    ) -> Result<(), Error<D::Error>> {
        let count = usize::from(read_u16(descriptor, 12));
        let redo = decode_directory_record(
            descriptor,
            self.volume_start,
            self.total_sectors,
            self.data_start,
        )?;
        // Validate and read every referenced image before applying any target. A
        // late corrupt/missing payload must never produce a partially replayed rename.
        let mut images = [[0u8; SECTOR_SIZE]; V2_IMAGE_COUNT];
        for item in &redo[..count] {
            self.validate_journal_target(item.relative_lba)?;
            let image_lba = self.absolute_lba(V2_IMAGE_RELATIVE_LBA + item.image_index as u32)?;
            self.read_absolute(device, image_lba, &mut images[item.image_index])?;
            if crc32(&images[item.image_index]) != item.image_crc {
                return Err(Error::Fat32JournalCorrupt);
            }
        }
        self.validate_directory_targets(device, &redo[..count], &images)?;
        for item in &redo[..count] {
            let target_lba = self.absolute_lba(item.relative_lba)?;
            let mut current = [0u8; SECTOR_SIZE];
            self.read_absolute(device, target_lba, &mut current)?;
            let image = &images[item.image_index];
            if current != *image {
                self.write_absolute(device, target_lba, image)?;
                self.read_absolute(device, target_lba, &mut current)?;
                if current != *image {
                    return Err(Error::PartialCopy);
                }
            }
        }
        Ok(())
    }

    fn validate_directory_targets<D: SectorDevice>(
        &self,
        device: &mut D,
        redo: &[DirectoryRedo],
        images: &[[u8; SECTOR_SIZE]; V2_IMAGE_COUNT],
    ) -> Result<(), Error<D::Error>> {
        let mut target_clusters = [0u32; V2_IMAGE_COUNT];
        let mut found_targets = [false; V2_IMAGE_COUNT];
        for (index, item) in redo.iter().enumerate() {
            if item.relative_lba < self.data_start || item.relative_lba >= self.total_sectors {
                return Err(Error::Fat32JournalCorrupt);
            }
            target_clusters[index] =
                (item.relative_lba - self.data_start) / self.sectors_per_cluster + 2;
        }

        // Read the post-rename directory tree by overlaying all logged after-images.
        // This still finds a moved directory if power failed after removing its old
        // parent entry but before publishing the new parent entry to the home sector.
        let mut pending_directories = [0u32; super::MAX_DIRECTORY_ENTRIES];
        let mut pending_count = 1usize;
        pending_directories[0] = self.root_cluster;
        let mut pending_index = 0usize;
        while pending_index < pending_count {
            let start_cluster = pending_directories[pending_index];
            pending_index += 1;
            let mut chain = [0u32; super::MAX_DIRECTORY_CLUSTERS];
            let mut chain_count = 0usize;
            let mut current_cluster = start_cluster;
            let mut scanned = 0usize;
            'chain: loop {
                if current_cluster < 2
                    || current_cluster > self.max_cluster()
                    || chain[..chain_count].contains(&current_cluster)
                    || chain_count == chain.len()
                {
                    return Err(Error::Fat32JournalCorrupt);
                }
                chain[chain_count] = current_cluster;
                chain_count += 1;
                for target_index in 0..redo.len() {
                    if target_clusters[target_index] == current_cluster {
                        found_targets[target_index] = true;
                    }
                }
                for sector_index in 0..self.sectors_per_cluster {
                    let absolute_lba = self.cluster_sector_lba(current_cluster, sector_index)?;
                    let relative_lba = absolute_lba - self.volume_start;
                    let mut sector = [0u8; SECTOR_SIZE];
                    if let Some(item) = redo.iter().find(|item| item.relative_lba == relative_lba) {
                        sector = images[item.image_index];
                    } else {
                        self.read_absolute(device, absolute_lba, &mut sector)?;
                    }
                    for entry in sector.chunks_exact(32) {
                        if scanned == super::MAX_DIRECTORY_ENTRIES {
                            return Err(Error::Fat32JournalCorrupt);
                        }
                        scanned += 1;
                        if entry[0] == 0 {
                            break 'chain;
                        }
                        if entry[0] == 0xe5
                            || entry[11] == 0x0f
                            || entry[11] & 0x08 != 0
                            || entry[11] & 0x10 == 0
                            || (entry[..11] == *b".          ")
                            || (entry[..11] == *b"..         ")
                        {
                            continue;
                        }
                        let high = read_u16(entry, 20);
                        if high & 0xf000 != 0 {
                            return Err(Error::Fat32JournalCorrupt);
                        }
                        let child_cluster =
                            (u32::from(high) << 16) | u32::from(read_u16(entry, 26));
                        if child_cluster < 2 || child_cluster > self.max_cluster() {
                            return Err(Error::Fat32JournalCorrupt);
                        }
                        if !pending_directories[..pending_count].contains(&child_cluster) {
                            if pending_count == pending_directories.len() {
                                return Err(Error::Fat32JournalCorrupt);
                            }
                            pending_directories[pending_count] = child_cluster;
                            pending_count += 1;
                        }
                    }
                }
                let next = self.fat_entry(device, current_cluster)?;
                if next >= FAT32_EOC_MIN {
                    break;
                }
                self.validate_next_cluster(next, &chain[..chain_count])?;
                current_cluster = next;
            }
        }
        if found_targets[..redo.len()].iter().any(|found| !found) {
            return Err(Error::Fat32JournalCorrupt);
        }
        Ok(())
    }
}

fn decode_marker(marker: &[u8; SECTOR_SIZE]) -> Option<u16> {
    if &marker[..8] != MARKER_MAGIC
        || read_u32(marker, CHECKSUM_OFFSET) != crc32(&marker[..CHECKSUM_OFFSET])
        || read_u16(marker, 10) != DESCRIPTOR_RELATIVE_LBA as u16
    {
        return None;
    }
    let version = read_u16(marker, 8);
    match version {
        V1_VERSION => Some(version),
        V2_VERSION
            if read_u16(marker, 12) == V2_IMAGE_RELATIVE_LBA as u16
                && read_u16(marker, 14) == V2_IMAGE_COUNT as u16
                && read_u16(marker, 16) == V2_IMAGE_COUNT as u16
                && marker[18..CHECKSUM_OFFSET].iter().all(|byte| *byte == 0) =>
        {
            Some(version)
        }
        _ => None,
    }
}

fn encode_fat_record(fat_sector_index: u32, entry_offset: usize, value: u32) -> [u8; SECTOR_SIZE] {
    let mut sector = [0u8; SECTOR_SIZE];
    sector[..8].copy_from_slice(FAT_RECORD_MAGIC);
    sector[8..10].copy_from_slice(&V1_VERSION.to_le_bytes());
    sector[10..12].copy_from_slice(&PREPARED.to_le_bytes());
    sector[12..16].copy_from_slice(&fat_sector_index.to_le_bytes());
    sector[16..18].copy_from_slice(&(entry_offset as u16).to_le_bytes());
    sector[20..24].copy_from_slice(&value.to_le_bytes());
    let checksum = crc32(&sector[..CHECKSUM_OFFSET]);
    sector[CHECKSUM_OFFSET..].copy_from_slice(&checksum.to_le_bytes());
    sector
}

fn decode_fat_record<E>(
    sector: &[u8; SECTOR_SIZE],
    sectors_per_fat: u32,
    max_cluster: u32,
) -> Result<FatEntryRedo, Error<E>> {
    if &sector[..8] != FAT_RECORD_MAGIC
        || read_u16(sector, 8) != V1_VERSION
        || read_u16(sector, 10) != PREPARED
        || read_u32(sector, CHECKSUM_OFFSET) != crc32(&sector[..CHECKSUM_OFFSET])
        || sector[18..20] != [0, 0]
        || sector[24..CHECKSUM_OFFSET].iter().any(|byte| *byte != 0)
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

fn decode_directory_record<E>(
    sector: &[u8; SECTOR_SIZE],
    volume_start: u32,
    total_sectors: u32,
    data_start: u32,
) -> Result<[DirectoryRedo; V2_IMAGE_COUNT], Error<E>> {
    let count = usize::from(read_u16(sector, 12));
    if &sector[..8] != DIR_RECORD_MAGIC
        || read_u16(sector, 8) != V2_VERSION
        || read_u16(sector, 10) != PREPARED
        || !(1..=V2_IMAGE_COUNT).contains(&count)
        || read_u16(sector, 14) != 0
        || read_u32(sector, 16) != volume_start
        || read_u32(sector, 20) != total_sectors
        || read_u32(sector, 24) != data_start
        || sector[28..DIR_HEADER_BYTES].iter().any(|byte| *byte != 0)
        || read_u32(sector, CHECKSUM_OFFSET) != crc32(&sector[..CHECKSUM_OFFSET])
    {
        return Err(Error::Fat32JournalCorrupt);
    }
    let used_end = DIR_HEADER_BYTES + count * DIR_ENTRY_BYTES;
    if sector[used_end..CHECKSUM_OFFSET]
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(Error::Fat32JournalCorrupt);
    }
    let mut result = [DirectoryRedo {
        relative_lba: 0,
        image_index: 0,
        image_crc: 0,
    }; V2_IMAGE_COUNT];
    let mut image_seen = [false; V2_IMAGE_COUNT];
    for index in 0..count {
        let at = DIR_HEADER_BYTES + index * DIR_ENTRY_BYTES;
        let relative_lba = read_u32(sector, at);
        let image_index = usize::from(read_u16(sector, at + 4));
        if read_u16(sector, at + 6) != 0
            || image_index >= count
            || image_seen[image_index]
            || relative_lba < data_start
            || relative_lba >= total_sectors
            || result[..index]
                .iter()
                .any(|prior| prior.relative_lba == relative_lba)
        {
            return Err(Error::Fat32JournalCorrupt);
        }
        image_seen[image_index] = true;
        result[index] = DirectoryRedo {
            relative_lba,
            image_index,
            image_crc: read_u32(sector, at + 8),
        };
    }
    let _ = volume_start;
    Ok(result)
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
