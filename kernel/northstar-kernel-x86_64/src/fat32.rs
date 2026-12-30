//! Bounded FAT32 reader and root-authorized file writer with VFAT UTF-16 paths.
//!
//! This backend is intentionally separate from the FAT16 writer. It accepts only
//! 512-byte sectors, one superfloppy or one unambiguous FAT32 primary partition,
//! mirrored FATs (or a single FAT), and bounded UTF-8 paths/directories/files.

use super::{
    append_long_entry, append_unicode_long_entry, directory_entry, long_path, read_u16, read_u32,
    short_name, unicode_case_eq, visible_directory_entry, DirectoryEntry, DirectoryPage, Error,
    LfnState, LongDirectoryEntry, LongPathComponent, SectorDevice, UnicodeLongDirectoryEntry,
    MAX_DIRECTORY_ENTRIES, MAX_FILE_BYTES, MAX_FILE_CLUSTERS, MAX_LFN_CODE_UNITS, MAX_WRITE_BYTES,
    SECTOR_SIZE,
};

#[path = "fat32_journal.rs"]
mod journal;
#[path = "fat32_mutation.rs"]
mod mutation;

const FAT32_MIN_CLUSTERS: u32 = 65_525;
const FAT32_EOC_MIN: u32 = 0x0fff_fff8;
const FAT32_BAD_CLUSTER: u32 = 0x0fff_fff7;
const FAT32_RESERVED_MIN: u32 = 0x0fff_fff0;
const FAT32_ENTRY_MASK: u32 = 0x0fff_ffff;
const LBA28_SECTOR_LIMIT: u32 = 1 << 28;
const MBR_PARTITION_TABLE_OFFSET: usize = 446;
const MBR_PARTITION_ENTRY_SIZE: usize = 16;
const MAX_DIRECTORY_CLUSTERS: usize = MAX_DIRECTORY_ENTRIES / (SECTOR_SIZE / 32);
const MAX_DIRECTORY_PATCHES: usize = 4;
const FAT32_FSINFO_LEAD: u32 = 0x4161_5252;
const FAT32_FSINFO_STRUCT: u32 = 0x6141_7272;
const FAT32_FSINFO_TRAIL: u32 = 0xaa55_0000;
const FAT32_FSINFO_UNKNOWN: u32 = u32::MAX;
const MBR_FAT16_TYPES: [u8; 3] = [0x04, 0x06, 0x0e];
const MBR_FAT32_TYPES: [u8; 2] = [0x0b, 0x0c];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Partition {
    start_lba: u32,
    sector_count: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Entry {
    start_cluster: u32,
    size: u32,
    attributes: u8,
    short_name: [u8; 11],
    parent_cluster: u32,
    directory_lba: u32,
    directory_offset: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DirectorySlot {
    lba: u32,
    offset: u16,
}

impl DirectorySlot {
    const EMPTY: Self = Self { lba: 0, offset: 0 };
}

#[derive(Clone, Copy)]
struct DirectoryPatch {
    lba: u32,
    original: [u8; SECTOR_SIZE],
    updated: [u8; SECTOR_SIZE],
}

impl DirectoryPatch {
    const EMPTY: Self = Self {
        lba: 0,
        original: [0; SECTOR_SIZE],
        updated: [0; SECTOR_SIZE],
    };
}

/// A validated FAT32 volume with bounded read and mutation operations.
#[derive(Debug, Eq, PartialEq)]
pub struct Volume {
    device_sectors: u32,
    volume_start: u32,
    partition_sectors: u32,
    total_sectors: u32,
    sectors_per_cluster: u32,
    sectors_per_fat: u32,
    fat_count: u32,
    root_cluster: u32,
    fat_start: u32,
    data_start: u32,
    cluster_count: u32,
    fs_info_sector: Option<u32>,
    backup_boot_sector: Option<u32>,
    backup_fs_info_sector: Option<u32>,
    journal: Option<journal::JournalLayout>,
}

impl Volume {
    /// Mount a FAT32 superfloppy or a single, non-overlapping MBR primary partition.
    pub fn mount<D: SectorDevice>(device: &mut D) -> Result<Self, Error<D::Error>> {
        let device_sectors = device.sector_count();
        if device_sectors == 0 {
            return Err(Error::DeviceTooSmall);
        }
        let mut sector_zero = [0u8; SECTOR_SIZE];
        device
            .read_sector(0, &mut sector_zero)
            .map_err(Error::Device)?;
        let direct_error =
            match Self::mount_from_boot(device_sectors, 0, device_sectors, &sector_zero) {
                Ok(mut volume) => {
                    volume.initialize_fat32_journal(device)?;
                    return Ok(volume);
                }
                Err(error) => error,
            };
        if sector_zero[510] != 0x55 || sector_zero[511] != 0xaa {
            return Err(direct_error);
        }
        let Some(partition) = select_fat32_partition(&sector_zero, device_sectors)? else {
            return Err(direct_error);
        };
        let mut boot = [0u8; SECTOR_SIZE];
        device
            .read_sector(partition.start_lba, &mut boot)
            .map_err(Error::Device)?;
        let mut volume = Self::mount_from_boot(
            device_sectors,
            partition.start_lba,
            partition.sector_count,
            &boot,
        )?;
        volume.initialize_fat32_journal(device)?;
        Ok(volume)
    }

    fn mount_from_boot<E>(
        device_sectors: u32,
        volume_start: u32,
        partition_sectors: u32,
        boot: &[u8; SECTOR_SIZE],
    ) -> Result<Self, Error<E>> {
        if boot[510] != 0x55 || boot[511] != 0xaa {
            return Err(Error::BadBootSector);
        }
        if usize::from(read_u16(boot, 11)) != SECTOR_SIZE {
            return Err(Error::UnsupportedSectorSize);
        }
        let sectors_per_cluster = u32::from(boot[13]);
        if sectors_per_cluster == 0
            || !sectors_per_cluster.is_power_of_two()
            || sectors_per_cluster > 128
        {
            return Err(Error::InvalidGeometry);
        }
        let reserved_sectors = u32::from(read_u16(boot, 14));
        let fat_count = u32::from(boot[16]);
        let root_entries = read_u16(boot, 17);
        let total16 = u32::from(read_u16(boot, 19));
        let fat16_size = u32::from(read_u16(boot, 22));
        let hidden_sectors = read_u32(boot, 28);
        let total32 = read_u32(boot, 32);
        let sectors_per_fat = read_u32(boot, 36);
        let extended_flags = read_u16(boot, 40);
        let fs_version = read_u16(boot, 42);
        let root_cluster = read_u32(boot, 44);
        let fs_info_sector = read_u16(boot, 48);
        let backup_boot_sector = read_u16(boot, 50);

        if root_entries != 0 || total16 != 0 || fat16_size != 0 {
            return Err(Error::NotFat32);
        }
        if reserved_sectors == 0
            || !(1..=2).contains(&fat_count)
            || sectors_per_fat == 0
            || total32 == 0
            || fs_version != 0
            || extended_flags & 0x008f != 0
        {
            return Err(Error::InvalidGeometry);
        }
        if fs_info_sector != u16::MAX
            && (fs_info_sector == 0 || u32::from(fs_info_sector) >= reserved_sectors)
        {
            return Err(Error::InvalidGeometry);
        }
        if backup_boot_sector != 0
            && backup_boot_sector != u16::MAX
            && (backup_boot_sector == 0 || u32::from(backup_boot_sector) >= reserved_sectors)
        {
            return Err(Error::InvalidGeometry);
        }
        if hidden_sectors != volume_start {
            return Err(Error::UnsupportedPartitionedVolume);
        }
        let total_sectors = total32;
        if total_sectors > LBA28_SECTOR_LIMIT {
            return Err(Error::InvalidGeometry);
        }
        let partition_end = volume_start
            .checked_add(partition_sectors)
            .ok_or(Error::VolumeOutOfRange)?;
        let volume_end = volume_start
            .checked_add(total_sectors)
            .ok_or(Error::VolumeOutOfRange)?;
        if partition_sectors == 0
            || partition_end > device_sectors
            || total_sectors > partition_sectors
            || volume_end > partition_end
            || volume_end > LBA28_SECTOR_LIMIT
        {
            return Err(Error::VolumeOutOfRange);
        }
        let fat_area_sectors = fat_count
            .checked_mul(sectors_per_fat)
            .ok_or(Error::InvalidGeometry)?;
        let data_start = reserved_sectors
            .checked_add(fat_area_sectors)
            .ok_or(Error::InvalidGeometry)?;
        if data_start >= total_sectors {
            return Err(Error::InvalidGeometry);
        }
        let cluster_count = (total_sectors - data_start) / sectors_per_cluster;
        if cluster_count < FAT32_MIN_CLUSTERS {
            return Err(Error::NotFat32);
        }
        let max_cluster = cluster_count.checked_add(1).ok_or(Error::InvalidGeometry)?;
        if root_cluster & !FAT32_ENTRY_MASK != 0 || root_cluster < 2 || root_cluster > max_cluster {
            return Err(Error::InvalidStartCluster);
        }
        let fat_entries = sectors_per_fat
            .checked_mul((SECTOR_SIZE / 4) as u32)
            .ok_or(Error::InvalidGeometry)?;
        if fat_entries < cluster_count.checked_add(2).ok_or(Error::InvalidGeometry)? {
            return Err(Error::InvalidFatTable);
        }
        let backup_fs_info_sector = if fs_info_sector != u16::MAX
            && backup_boot_sector != 0
            && backup_boot_sector != u16::MAX
        {
            let relative = u32::from(backup_boot_sector) + u32::from(fs_info_sector);
            (relative < reserved_sectors).then_some(relative)
        } else {
            None
        };
        Ok(Self {
            device_sectors,
            volume_start,
            partition_sectors,
            total_sectors,
            sectors_per_cluster,
            sectors_per_fat,
            fat_count,
            root_cluster,
            fat_start: reserved_sectors,
            data_start,
            cluster_count,
            fs_info_sector: (fs_info_sector != u16::MAX).then_some(u32::from(fs_info_sector)),
            backup_boot_sector: (backup_boot_sector != 0 && backup_boot_sector != u16::MAX)
                .then_some(u32::from(backup_boot_sector)),
            backup_fs_info_sector,
            journal: None,
        })
    }

    pub fn cluster_count(&self) -> u32 {
        self.cluster_count
    }

    pub fn root_cluster(&self) -> u32 {
        self.root_cluster
    }

    pub fn volume_start(&self) -> u32 {
        self.volume_start
    }

    /// Look up a file or directory by a bounded UTF-8 path and return stable directory metadata.
    /// An empty path describes the volume root.
    pub fn stat_path<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<DirectoryEntry, Error<D::Error>> {
        self.prepare_mutation(device)?;
        if path.is_empty() {
            return Ok(DirectoryEntry {
                name: [b' '; 11],
                attributes: 0x10,
                size: 0,
            });
        }
        let entry = self.resolve_path(device, path)?;
        Ok(DirectoryEntry {
            name: entry.short_name,
            attributes: entry.attributes,
            size: entry.size,
        })
    }

    /// Read a complete file into caller storage after validating its required FAT chain.
    pub fn read_file<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
        output: &mut [u8],
    ) -> Result<usize, Error<D::Error>> {
        self.prepare_mutation(device)?;
        let entry = self.resolve_path(device, path)?;
        if entry.attributes & 0x10 != 0 {
            return Err(Error::IsDirectory);
        }
        let size = usize::try_from(entry.size).map_err(|_| Error::FileTooLarge)?;
        if size > output.len() || size > MAX_FILE_BYTES {
            return Err(Error::FileTooLarge);
        }
        if size == 0 {
            return Ok(0);
        }
        self.read_file_at_entry(device, entry, 0, &mut output[..size])
    }

    /// Read a bounded range from a UTF-8 path. The FAT chain is checked before data is copied.
    pub fn read_file_at<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
        offset: usize,
        output: &mut [u8],
    ) -> Result<usize, Error<D::Error>> {
        self.prepare_mutation(device)?;
        let entry = self.resolve_path(device, path)?;
        if entry.attributes & 0x10 != 0 {
            return Err(Error::IsDirectory);
        }
        self.read_file_at_entry(device, entry, offset, output)
    }

    fn read_file_at_entry<D: SectorDevice>(
        &self,
        device: &mut D,
        entry: Entry,
        offset: usize,
        output: &mut [u8],
    ) -> Result<usize, Error<D::Error>> {
        let file_size = usize::try_from(entry.size).map_err(|_| Error::FileTooLarge)?;
        if file_size > MAX_FILE_BYTES {
            return Err(Error::FileTooLarge);
        }
        if offset >= file_size || output.is_empty() {
            return Ok(0);
        }
        if entry.start_cluster < 2 || entry.start_cluster > self.max_cluster() {
            return Err(Error::InvalidStartCluster);
        }
        let cluster_bytes = self
            .sectors_per_cluster
            .checked_mul(SECTOR_SIZE as u32)
            .ok_or(Error::InvalidGeometry)? as usize;
        let needed_clusters_u32 = entry
            .size
            .checked_add(cluster_bytes as u32 - 1)
            .ok_or(Error::FileTooLarge)?
            / cluster_bytes as u32;
        let needed_clusters =
            usize::try_from(needed_clusters_u32).map_err(|_| Error::FileTooLarge)?;
        if needed_clusters == 0 || needed_clusters > MAX_FILE_CLUSTERS {
            return Err(Error::FileTooLarge);
        }
        let mut chain = [0u32; MAX_FILE_CLUSTERS];
        let mut current = entry.start_cluster;
        for index in 0..needed_clusters {
            if current < 2 || current > self.max_cluster() {
                return Err(Error::ClusterOutOfRange);
            }
            if chain[..index].contains(&current) {
                return Err(Error::ClusterLoop);
            }
            chain[index] = current;
            let next = self.fat_entry(device, current)?;
            if index + 1 < needed_clusters {
                self.validate_next_cluster(next, &chain[..=index])?;
                current = next;
            } else {
                self.validate_final_cluster(next, &chain[..=index])?;
            }
        }

        let mut copied = 0usize;
        let requested = output.len().min(file_size - offset);
        while copied < requested {
            let absolute_offset = offset.checked_add(copied).ok_or(Error::InvalidOffset)?;
            let cluster_index = absolute_offset / cluster_bytes;
            if cluster_index >= needed_clusters {
                return Err(Error::ChainTooShort);
            }
            let within_cluster = absolute_offset % cluster_bytes;
            let sector_index = (within_cluster / SECTOR_SIZE) as u32;
            let sector_offset = within_cluster % SECTOR_SIZE;
            let amount = (SECTOR_SIZE - sector_offset).min(requested - copied);
            let lba = self.cluster_sector_lba(chain[cluster_index], sector_index)?;
            let mut sector = [0u8; SECTOR_SIZE];
            self.read_absolute(device, lba, &mut sector)?;
            output[copied..copied + amount]
                .copy_from_slice(&sector[sector_offset..sector_offset + amount]);
            copied += amount;
        }
        Ok(copied)
    }

    /// Read a bounded page of legacy short-name records from a directory path.
    pub fn list_directory_page<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
        cursor: usize,
        output: &mut [DirectoryEntry],
    ) -> Result<DirectoryPage, Error<D::Error>> {
        self.prepare_mutation(device)?;
        if cursor > MAX_DIRECTORY_ENTRIES {
            return Err(Error::DirectoryTooLarge);
        }
        if output.is_empty() {
            return Err(Error::DirectoryOutputTooSmall);
        }
        let directory = self.resolve_directory(device, path)?;
        let mut count = 0usize;
        let mut visible_seen = 0usize;
        let mut stopped = false;
        self.scan_directory(device, directory, |entry, _lfn, _lba, _offset| {
            if !visible_directory_entry(entry) {
                return Ok(false);
            }
            if visible_seen < cursor {
                visible_seen += 1;
                return Ok(false);
            }
            output[count] = directory_entry(entry);
            count += 1;
            visible_seen += 1;
            stopped = count == output.len();
            Ok(stopped)
        })?;
        Ok(DirectoryPage {
            count,
            next_cursor: if stopped {
                cursor + count
            } else {
                visible_seen
            },
        })
    }

    /// Read a bounded page in the stable syscall-79 long-name record layout.
    pub fn list_directory_long_page<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
        cursor: usize,
        output: &mut [LongDirectoryEntry],
    ) -> Result<DirectoryPage, Error<D::Error>> {
        self.prepare_mutation(device)?;
        if cursor > MAX_DIRECTORY_ENTRIES {
            return Err(Error::DirectoryTooLarge);
        }
        if output.is_empty() {
            return Err(Error::DirectoryOutputTooSmall);
        }
        let directory = self.resolve_directory(device, path)?;
        let mut count = 0usize;
        let mut visible_seen = 0usize;
        let mut stopped = false;
        self.scan_directory(device, directory, |entry, state, _lba, _offset| {
            let full =
                append_long_entry(entry, state, cursor, output, &mut count, &mut visible_seen);
            stopped = full;
            Ok(full)
        })?;
        Ok(DirectoryPage {
            count,
            next_cursor: if stopped {
                cursor + count
            } else {
                visible_seen
            },
        })
    }

    /// Read full UTF-8 VFAT names in the additive syscall-80 record layout.
    pub fn list_directory_unicode_page<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
        cursor: usize,
        output: &mut [UnicodeLongDirectoryEntry],
    ) -> Result<DirectoryPage, Error<D::Error>> {
        self.prepare_mutation(device)?;
        if cursor > MAX_DIRECTORY_ENTRIES {
            return Err(Error::DirectoryTooLarge);
        }
        if output.is_empty() {
            return Err(Error::DirectoryOutputTooSmall);
        }
        let directory = self.resolve_directory(device, path)?;
        let mut count = 0usize;
        let mut visible_seen = 0usize;
        let mut stopped = false;
        self.scan_directory(device, directory, |entry, state, _lba, _offset| {
            let full = append_unicode_long_entry(
                entry,
                state,
                cursor,
                output,
                &mut count,
                &mut visible_seen,
            );
            stopped = full;
            Ok(full)
        })?;
        Ok(DirectoryPage {
            count,
            next_cursor: if stopped {
                cursor + count
            } else {
                visible_seen
            },
        })
    }

    fn resolve_path<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<Entry, Error<D::Error>> {
        let (components, count) = long_path(path)?;
        let mut directory = self.root_cluster;
        for (index, component) in components[..count].iter().enumerate() {
            let entry = self.find_entry(device, directory, component)?;
            if index + 1 == count {
                return Ok(entry);
            }
            if entry.attributes & 0x10 == 0 {
                return Err(Error::NotDirectory);
            }
            if entry.start_cluster < 2 || entry.start_cluster > self.max_cluster() {
                return Err(Error::InvalidStartCluster);
            }
            directory = entry.start_cluster;
        }
        Err(Error::InvalidPath)
    }

    fn resolve_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<u32, Error<D::Error>> {
        if path.is_empty() {
            return Ok(self.root_cluster);
        }
        let (components, count) = long_path(path)?;
        let mut directory = self.root_cluster;
        for component in &components[..count] {
            let entry = self.find_entry(device, directory, component)?;
            if entry.attributes & 0x10 == 0 {
                return Err(Error::NotDirectory);
            }
            if entry.start_cluster < 2 || entry.start_cluster > self.max_cluster() {
                return Err(Error::InvalidStartCluster);
            }
            directory = entry.start_cluster;
        }
        Ok(directory)
    }

    fn find_entry<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: u32,
        component: &LongPathComponent,
    ) -> Result<Entry, Error<D::Error>> {
        let wanted_short = short_name::<D::Error>(
            core::str::from_utf8(component.as_slice()).map_err(|_| Error::InvalidPath)?,
        )
        .ok();
        let mut found = None;
        self.scan_directory(device, directory, |entry, lfn, lba, offset| {
            if entry[11] == 0x0f {
                lfn.push(entry);
                return Ok(false);
            }
            let alias: [u8; 11] = entry[..11].try_into().map_err(|_| Error::InvalidGeometry)?;
            let decoded = lfn.decode(&alias);
            lfn.reset();
            if entry[0] == 0xe5 || entry[11] & 0x08 != 0 {
                return Ok(false);
            }
            let short_matches = wanted_short.is_some_and(|short| short == alias);
            let long_matches = decoded.is_some_and(|(name, length)| {
                unicode_case_eq(&name[..length], component.as_slice())
            });
            if short_matches || long_matches {
                let high = read_u16(entry, 20);
                if high & 0xf000 != 0 {
                    return Err(Error::InvalidStartCluster);
                }
                let start_cluster = (u32::from(high) << 16) | u32::from(read_u16(entry, 26));
                found = Some(Entry {
                    start_cluster,
                    size: read_u32(entry, 28),
                    attributes: entry[11],
                    short_name: alias,
                    parent_cluster: directory,
                    directory_lba: lba,
                    directory_offset: offset,
                });
                return Ok(true);
            }
            Ok(false)
        })?;
        found.ok_or(Error::FileNotFound)
    }

    fn scan_directory<D, F>(
        &self,
        device: &mut D,
        start_cluster: u32,
        mut visit: F,
    ) -> Result<(), Error<D::Error>>
    where
        D: SectorDevice,
        F: FnMut(&[u8], &mut LfnState, u32, u16) -> Result<bool, Error<D::Error>>,
    {
        if start_cluster < 2 || start_cluster > self.max_cluster() {
            return Err(Error::InvalidStartCluster);
        }
        let mut visited = [0u32; MAX_DIRECTORY_CLUSTERS];
        let mut visited_count = 0usize;
        let mut scanned = 0usize;
        let mut lfn = LfnState::EMPTY;
        let mut current = start_cluster;
        loop {
            if current < 2 || current > self.max_cluster() {
                return Err(Error::ClusterOutOfRange);
            }
            if visited[..visited_count].contains(&current) {
                return Err(Error::ClusterLoop);
            }
            if visited_count == visited.len() {
                return Err(Error::DirectoryTooLarge);
            }
            visited[visited_count] = current;
            visited_count += 1;
            for sector_index in 0..self.sectors_per_cluster {
                let lba = self.cluster_sector_lba(current, sector_index)?;
                let mut sector = [0u8; SECTOR_SIZE];
                self.read_absolute(device, lba, &mut sector)?;
                for (slot, entry) in sector.chunks_exact(32).enumerate() {
                    if scanned == MAX_DIRECTORY_ENTRIES {
                        return Err(Error::DirectoryTooLarge);
                    }
                    scanned += 1;
                    if entry[0] == 0 {
                        return Ok(());
                    }
                    let offset = u16::try_from(slot * 32).map_err(|_| Error::InvalidGeometry)?;
                    if visit(entry, &mut lfn, lba, offset)? {
                        return Ok(());
                    }
                }
            }
            let next = self.fat_entry(device, current)?;
            if next >= FAT32_EOC_MIN {
                return Ok(());
            }
            self.validate_next_cluster(next, &visited[..visited_count])?;
            current = next;
        }
    }

    fn fat_entry<D: SectorDevice>(
        &self,
        device: &mut D,
        cluster: u32,
    ) -> Result<u32, Error<D::Error>> {
        if cluster > self.max_cluster() {
            return Err(Error::ClusterOutOfRange);
        }
        let first = self.fat_entry_copy(device, cluster, 0)? & FAT32_ENTRY_MASK;
        for copy in 1..self.fat_count {
            if self.fat_entry_copy(device, cluster, copy)? & FAT32_ENTRY_MASK != first {
                return Err(Error::InvalidFatTable);
            }
        }
        Ok(first)
    }

    fn fat_entry_copy<D: SectorDevice>(
        &self,
        device: &mut D,
        cluster: u32,
        copy: u32,
    ) -> Result<u32, Error<D::Error>> {
        if copy >= self.fat_count {
            return Err(Error::InvalidFatTable);
        }
        let byte_offset = cluster.checked_mul(4).ok_or(Error::InvalidFatTable)?;
        let sector_index = byte_offset / SECTOR_SIZE as u32;
        if sector_index >= self.sectors_per_fat {
            return Err(Error::InvalidFatTable);
        }
        let relative_lba = self
            .fat_start
            .checked_add(
                copy.checked_mul(self.sectors_per_fat)
                    .ok_or(Error::InvalidGeometry)?,
            )
            .and_then(|start| start.checked_add(sector_index))
            .ok_or(Error::InvalidGeometry)?;
        let lba = self.absolute_lba(relative_lba)?;
        let mut sector = [0u8; SECTOR_SIZE];
        self.read_absolute(device, lba, &mut sector)?;
        let offset = (byte_offset % SECTOR_SIZE as u32) as usize;
        Ok(read_u32(&sector, offset))
    }

    fn validate_next_cluster<E>(&self, next: u32, previous: &[u32]) -> Result<(), Error<E>> {
        match next {
            0 | 1 => Err(Error::FreeCluster),
            FAT32_BAD_CLUSTER => Err(Error::BadCluster),
            FAT32_RESERVED_MIN..=0x0fff_fff6 => Err(Error::ReservedCluster),
            FAT32_EOC_MIN..=FAT32_ENTRY_MASK => Err(Error::ChainTooShort),
            _ if next < 2 || next > self.max_cluster() => Err(Error::ClusterOutOfRange),
            _ if previous.contains(&next) => Err(Error::ClusterLoop),
            _ => Ok(()),
        }
    }

    fn validate_final_cluster<E>(&self, next: u32, previous: &[u32]) -> Result<(), Error<E>> {
        match next {
            0 | 1 => Err(Error::FreeCluster),
            FAT32_BAD_CLUSTER => Err(Error::BadCluster),
            FAT32_RESERVED_MIN..=0x0fff_fff6 => Err(Error::ReservedCluster),
            FAT32_EOC_MIN..=FAT32_ENTRY_MASK => Ok(()),
            _ if next < 2 || next > self.max_cluster() => Err(Error::ClusterOutOfRange),
            _ if previous.contains(&next) => Err(Error::ClusterLoop),
            // FAT permits extra clusters beyond the file size; they do not contain
            // file bytes and are deliberately not traversed by this read-only API.
            _ => Ok(()),
        }
    }

    fn cluster_sector_lba<E>(&self, cluster: u32, sector_index: u32) -> Result<u32, Error<E>> {
        if cluster < 2 || cluster > self.max_cluster() || sector_index >= self.sectors_per_cluster {
            return Err(Error::ClusterOutOfRange);
        }
        let relative = self
            .data_start
            .checked_add(
                (cluster - 2)
                    .checked_mul(self.sectors_per_cluster)
                    .ok_or(Error::InvalidGeometry)?,
            )
            .and_then(|start| start.checked_add(sector_index))
            .ok_or(Error::InvalidGeometry)?;
        self.absolute_lba(relative)
    }

    fn absolute_lba<E>(&self, relative: u32) -> Result<u32, Error<E>> {
        if relative >= self.total_sectors {
            return Err(Error::VolumeOutOfRange);
        }
        let absolute = self
            .volume_start
            .checked_add(relative)
            .ok_or(Error::VolumeOutOfRange)?;
        let volume_end = self
            .volume_start
            .checked_add(self.total_sectors)
            .ok_or(Error::VolumeOutOfRange)?;
        let partition_end = self
            .volume_start
            .checked_add(self.partition_sectors)
            .ok_or(Error::VolumeOutOfRange)?;
        if absolute >= volume_end
            || absolute >= partition_end
            || absolute >= self.device_sectors
            || absolute >= LBA28_SECTOR_LIMIT
        {
            return Err(Error::VolumeOutOfRange);
        }
        Ok(absolute)
    }

    fn read_absolute<D: SectorDevice>(
        &self,
        device: &mut D,
        absolute_lba: u32,
        sector: &mut [u8; SECTOR_SIZE],
    ) -> Result<(), Error<D::Error>> {
        let volume_end = self
            .volume_start
            .checked_add(self.total_sectors)
            .ok_or(Error::VolumeOutOfRange)?;
        let partition_end = self
            .volume_start
            .checked_add(self.partition_sectors)
            .ok_or(Error::VolumeOutOfRange)?;
        if absolute_lba < self.volume_start
            || absolute_lba >= volume_end
            || absolute_lba >= partition_end
            || absolute_lba >= self.device_sectors
            || absolute_lba >= LBA28_SECTOR_LIMIT
            || device.sector_count() < self.device_sectors
        {
            return Err(Error::VolumeOutOfRange);
        }
        device
            .read_sector(absolute_lba, sector)
            .map_err(Error::Device)
    }

    fn max_cluster(&self) -> u32 {
        self.cluster_count + 1
    }
}

fn select_fat32_partition<E>(
    mbr: &[u8; SECTOR_SIZE],
    device_sectors: u32,
) -> Result<Option<Partition>, Error<E>> {
    let mut candidates: [Option<Partition>; 4] = [None; 4];
    let mut types = [0u8; 4];
    let mut active_count = 0usize;
    let mut fat32_count = 0usize;
    let mut fat16_count = 0usize;
    for index in 0..4 {
        let offset = MBR_PARTITION_TABLE_OFFSET + index * MBR_PARTITION_ENTRY_SIZE;
        let status = mbr[offset];
        let partition_type = mbr[offset + 4];
        let start_lba = read_u32(mbr, offset + 8);
        let sector_count = read_u32(mbr, offset + 12);
        if !matches!(status, 0 | 0x80) {
            return Err(Error::InvalidGeometry);
        }
        if status == 0x80 {
            active_count += 1;
        }
        if partition_type == 0 {
            if status != 0 || start_lba != 0 || sector_count != 0 {
                return Err(Error::InvalidGeometry);
            }
            continue;
        }
        if sector_count == 0 || start_lba == 0 {
            return Err(Error::InvalidGeometry);
        }
        let end = start_lba
            .checked_add(sector_count)
            .ok_or(Error::VolumeOutOfRange)?;
        if end > device_sectors || end > LBA28_SECTOR_LIMIT {
            return Err(Error::VolumeOutOfRange);
        }
        if matches!(partition_type, 0x05 | 0x0f | 0x85 | 0xee | 0x1b | 0x1c) {
            return Err(Error::UnsupportedFat32Layout);
        }
        for previous in candidates.iter().flatten() {
            let previous_end = previous
                .start_lba
                .checked_add(previous.sector_count)
                .ok_or(Error::VolumeOutOfRange)?;
            if start_lba < previous_end && previous.start_lba < end {
                return Err(Error::UnsupportedFat32Layout);
            }
        }
        candidates[index] = Some(Partition {
            start_lba,
            sector_count,
        });
        types[index] = partition_type;
        if MBR_FAT32_TYPES.contains(&partition_type) {
            fat32_count += 1;
        } else if MBR_FAT16_TYPES.contains(&partition_type) {
            fat16_count += 1;
        }
    }
    if active_count > 1 {
        return Err(Error::UnsupportedFat32Layout);
    }
    if fat32_count > 1 || (fat32_count != 0 && fat16_count != 0) {
        return Err(Error::UnsupportedFat32Layout);
    }
    if fat32_count == 0 {
        return Ok(None);
    }
    let index = types
        .iter()
        .position(|partition_type| MBR_FAT32_TYPES.contains(partition_type))
        .ok_or(Error::UnsupportedFat32Layout)?;
    Ok(candidates[index])
}

#[cfg(test)]
mod tests {
    use super::super::{MAX_LFN_NAME_BYTES, MAX_LFN_UTF8_BYTES};
    use super::*;
    use std::collections::BTreeMap;
    use std::vec::Vec;

    const RESERVED: u32 = 32;
    const FAT_SECTORS: u32 = 513;
    const FAT_COUNT: u32 = 2;
    const DATA_START: u32 = RESERVED + FAT_SECTORS * FAT_COUNT;
    const CLUSTERS: u32 = FAT32_MIN_CLUSTERS;
    const TOTAL_SECTORS: u32 = DATA_START + CLUSTERS;
    const FILE_CONTENT_LEN: usize = 700;
    const ROOT_CLUSTER: u32 = 2;
    const NESTED_CLUSTER: u32 = 3;
    const FILE_FIRST_CLUSTER: u32 = 4;
    const FILE_SECOND_CLUSTER: u32 = 5;
    const NESTED_FILE_CLUSTER: u32 = 6;

    #[derive(Clone, Default)]
    struct SparseDisk {
        sector_count: u32,
        sectors: BTreeMap<u32, [u8; SECTOR_SIZE]>,
    }

    impl SectorDevice for SparseDisk {
        type Error = &'static str;

        fn sector_count(&self) -> u32 {
            self.sector_count
        }

        fn read_sector(
            &mut self,
            lba: u32,
            sector: &mut [u8; SECTOR_SIZE],
        ) -> Result<(), Self::Error> {
            if lba >= self.sector_count {
                return Err("out of range");
            }
            *sector = self.sectors.get(&lba).copied().unwrap_or([0; SECTOR_SIZE]);
            Ok(())
        }

        fn write_sector(
            &mut self,
            lba: u32,
            sector: &[u8; SECTOR_SIZE],
        ) -> Result<(), Self::Error> {
            if lba >= self.sector_count {
                return Err("out of range");
            }
            self.sectors.insert(lba, *sector);
            Ok(())
        }

        fn flush(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    struct FaultDisk {
        inner: SparseDisk,
        writes: usize,
        fail_before: [usize; 64],
        fail_after: [usize; 64],
    }

    impl FaultDisk {
        fn new(inner: SparseDisk) -> Self {
            Self {
                inner,
                writes: 0,
                fail_before: [usize::MAX; 64],
                fail_after: [usize::MAX; 64],
            }
        }

        fn fail_before(&mut self, attempts: &[usize]) {
            self.fail_before = [usize::MAX; 64];
            for (target, attempt) in self.fail_before.iter_mut().zip(attempts.iter().copied()) {
                *target = attempt;
            }
        }

        fn fail_after(&mut self, attempts: &[usize]) {
            self.fail_after = [usize::MAX; 64];
            for (target, attempt) in self.fail_after.iter_mut().zip(attempts.iter().copied()) {
                *target = attempt;
            }
        }
    }

    impl SectorDevice for FaultDisk {
        type Error = &'static str;

        fn sector_count(&self) -> u32 {
            self.inner.sector_count()
        }

        fn read_sector(
            &mut self,
            lba: u32,
            sector: &mut [u8; SECTOR_SIZE],
        ) -> Result<(), Self::Error> {
            self.inner.read_sector(lba, sector)
        }

        fn write_sector(
            &mut self,
            lba: u32,
            sector: &[u8; SECTOR_SIZE],
        ) -> Result<(), Self::Error> {
            self.writes += 1;
            if self.fail_before.contains(&self.writes) {
                return Err("injected write failure");
            }
            self.inner.write_sector(lba, sector)?;
            if self.fail_after.contains(&self.writes) {
                return Err("injected ambiguous write failure");
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), Self::Error> {
            self.inner.flush()
        }
    }

    fn format_disk(volume_start: u32, partition_sectors: u32) -> SparseDisk {
        let mut disk = SparseDisk {
            sector_count: volume_start + partition_sectors + 8,
            sectors: BTreeMap::new(),
        };
        let mut boot = [0u8; SECTOR_SIZE];
        boot[0..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
        boot[3..11].copy_from_slice(b"NORTHSTR");
        boot[11..13].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
        boot[13] = 1;
        boot[14..16].copy_from_slice(&(RESERVED as u16).to_le_bytes());
        boot[16] = FAT_COUNT as u8;
        boot[17..19].copy_from_slice(&0u16.to_le_bytes());
        boot[19..21].copy_from_slice(&0u16.to_le_bytes());
        boot[21] = 0xf8;
        boot[22..24].copy_from_slice(&0u16.to_le_bytes());
        boot[28..32].copy_from_slice(&volume_start.to_le_bytes());
        boot[32..36].copy_from_slice(&TOTAL_SECTORS.to_le_bytes());
        boot[36..40].copy_from_slice(&FAT_SECTORS.to_le_bytes());
        boot[40..42].copy_from_slice(&0u16.to_le_bytes());
        boot[42..44].copy_from_slice(&0u16.to_le_bytes());
        boot[44..48].copy_from_slice(&ROOT_CLUSTER.to_le_bytes());
        boot[48..50].copy_from_slice(&1u16.to_le_bytes());
        boot[50..52].copy_from_slice(&6u16.to_le_bytes());
        boot[510..512].copy_from_slice(&[0x55, 0xaa]);
        disk.sectors.insert(volume_start, boot);
        for (cluster, value) in [
            (0, 0x0fff_fff8),
            (1, 0x0fff_ffff),
            (ROOT_CLUSTER, 0x0fff_ffff),
            (NESTED_CLUSTER, 0x0fff_ffff),
            (FILE_FIRST_CLUSTER, FILE_SECOND_CLUSTER),
            (FILE_SECOND_CLUSTER, 0x0fff_ffff),
            (NESTED_FILE_CLUSTER, 0x0fff_ffff),
        ] {
            set_fat_entry(&mut disk, volume_start, cluster, value);
        }
        let data_start = volume_start + DATA_START;
        let mut root = [0u8; SECTOR_SIZE];
        let alias = *b"FILE~1  TXT";
        let lfn = lfn_entry("文档😀.TXT", &alias);
        root[..32].copy_from_slice(&lfn);
        root[32..64].copy_from_slice(&dir_entry(
            &alias,
            0x20,
            FILE_FIRST_CLUSTER,
            FILE_CONTENT_LEN as u32,
        ));
        let nested_alias = *b"NESTED~1   ";
        root[64..96].copy_from_slice(&dir_entry(&nested_alias, 0x10, NESTED_CLUSTER, 0));
        disk.sectors.insert(data_start + (ROOT_CLUSTER - 2), root);
        let mut nested = [0u8; SECTOR_SIZE];
        nested[..32].copy_from_slice(&dir_entry(b".          ", 0x10, NESTED_CLUSTER, 0));
        nested[32..64].copy_from_slice(&dir_entry(b"..         ", 0x10, 0, 0));
        nested[64..96].copy_from_slice(&dir_entry(b"CHILD   TXT", 0x20, NESTED_FILE_CLUSTER, 4));
        disk.sectors
            .insert(data_start + (NESTED_CLUSTER - 2), nested);
        let mut first = [0u8; SECTOR_SIZE];
        for (index, byte) in first.iter_mut().enumerate() {
            *byte = ((index * 17 + 3) & 0xff) as u8;
        }
        disk.sectors
            .insert(data_start + (FILE_FIRST_CLUSTER - 2), first);
        let mut second = [0u8; SECTOR_SIZE];
        for (index, byte) in second.iter_mut().enumerate() {
            *byte = (((index + SECTOR_SIZE) * 17 + 3) & 0xff) as u8;
        }
        disk.sectors
            .insert(data_start + (FILE_SECOND_CLUSTER - 2), second);
        let mut nested_file = [0u8; SECTOR_SIZE];
        nested_file[..4].copy_from_slice(b"nest");
        disk.sectors
            .insert(data_start + (NESTED_FILE_CLUSTER - 2), nested_file);
        if volume_start == 0 {
            disk.sector_count = TOTAL_SECTORS;
        } else {
            let mut mbr = [0u8; SECTOR_SIZE];
            mbr[446] = 0;
            mbr[450] = 0x0c;
            mbr[454..458].copy_from_slice(&volume_start.to_le_bytes());
            mbr[458..462].copy_from_slice(&partition_sectors.to_le_bytes());
            mbr[510..512].copy_from_slice(&[0x55, 0xaa]);
            disk.sectors.insert(0, mbr);
        }
        disk
    }

    fn set_fat_entry(disk: &mut SparseDisk, start: u32, cluster: u32, value: u32) {
        for copy in 0..FAT_COUNT {
            let byte_offset = cluster as usize * 4;
            let relative = RESERVED + copy * FAT_SECTORS + (byte_offset / SECTOR_SIZE) as u32;
            let lba = start + relative;
            let mut sector = disk.sectors.get(&lba).copied().unwrap_or([0; SECTOR_SIZE]);
            let offset = byte_offset % SECTOR_SIZE;
            sector[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            disk.sectors.insert(lba, sector);
        }
    }

    fn set_fat_entry_copy(disk: &mut SparseDisk, start: u32, copy: u32, cluster: u32, value: u32) {
        let byte_offset = cluster as usize * 4;
        let relative = RESERVED + copy * FAT_SECTORS + (byte_offset / SECTOR_SIZE) as u32;
        let lba = start + relative;
        let mut sector = disk.sectors.get(&lba).copied().unwrap_or([0; SECTOR_SIZE]);
        let offset = byte_offset % SECTOR_SIZE;
        sector[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        disk.sectors.insert(lba, sector);
    }

    fn set_fsinfo_at(disk: &mut SparseDisk, lba: u32, free_count: u32, next_free: u32) {
        let mut sector = [0u8; SECTOR_SIZE];
        sector[0..4].copy_from_slice(&FAT32_FSINFO_LEAD.to_le_bytes());
        sector[484..488].copy_from_slice(&FAT32_FSINFO_STRUCT.to_le_bytes());
        sector[488..492].copy_from_slice(&free_count.to_le_bytes());
        sector[492..496].copy_from_slice(&next_free.to_le_bytes());
        sector[508..512].copy_from_slice(&FAT32_FSINFO_TRAIL.to_le_bytes());
        disk.sectors.insert(lba, sector);
    }

    fn set_fsinfo(disk: &mut SparseDisk, start: u32, free_count: u32, next_free: u32) {
        set_fsinfo_at(disk, start + 1, free_count, next_free);
    }

    fn remove_tree_fixture() -> SparseDisk {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fsinfo(&mut disk, 0, CLUSTERS - 5, FAT32_FSINFO_UNKNOWN);
        set_fsinfo_at(&mut disk, 7, CLUSTERS - 5, FAT32_FSINFO_UNKNOWN);
        let volume = Volume::mount(&mut disk).unwrap();
        volume
            .create_directories(&mut disk, "Tree😀/子目录")
            .unwrap();
        volume.create_file(&mut disk, "Tree😀/文档😀.TXT").unwrap();
        let top_payload = (0..700)
            .map(|index| (index * 31 + 9) as u8)
            .collect::<Vec<_>>();
        assert_eq!(
            volume.write_file_at(&mut disk, "Tree😀/文档😀.TXT", 0, &top_payload),
            Ok(top_payload.len())
        );
        volume
            .create_file(&mut disk, "Tree😀/子目录/NOTE.TXT")
            .unwrap();
        assert_eq!(
            volume.write_file_at(&mut disk, "Tree😀/子目录/NOTE.TXT", 0, b"nested data"),
            Ok(11)
        );
        volume
            .create_file(&mut disk, "Tree😀/子目录/A.TXT")
            .unwrap();
        assert_eq!(
            volume.write_file_at(&mut disk, "Tree😀/子目录/A.TXT", 0, b"short"),
            Ok(5)
        );
        disk
    }

    fn fat_entry_from_disk(disk: &SparseDisk, start: u32, copy: u32, cluster: u32) -> u32 {
        let byte_offset = cluster as usize * 4;
        let lba = start + RESERVED + copy * FAT_SECTORS + (byte_offset / SECTOR_SIZE) as u32;
        let sector = disk.sectors.get(&lba).copied().unwrap_or([0; SECTOR_SIZE]);
        u32::from_le_bytes(
            sector[byte_offset % SECTOR_SIZE..byte_offset % SECTOR_SIZE + 4]
                .try_into()
                .unwrap(),
        )
    }

    fn allocation_chain_from_disk(disk: &SparseDisk, start_cluster: u32) -> Vec<u32> {
        let mut chain = Vec::new();
        if start_cluster == 0 {
            return chain;
        }
        let mut current = start_cluster;
        while current >= 2 && current <= CLUSTERS + 1 && chain.len() < MAX_DIRECTORY_CLUSTERS {
            assert!(!chain.contains(&current), "fixture chain contains a loop");
            chain.push(current);
            let next = fat_entry_from_disk(disk, 0, 0, current) & FAT32_ENTRY_MASK;
            if next >= FAT32_EOC_MIN {
                return chain;
            }
            current = next;
        }
        panic!("fixture chain is invalid or exceeds the test bound");
    }

    fn free_cluster_summary(disk: &SparseDisk) -> (u32, u32) {
        let mut free_count = 0u32;
        let mut first_free = FAT32_FSINFO_UNKNOWN;
        for cluster in 2..=CLUSTERS + 1 {
            if fat_entry_from_disk(disk, 0, 0, cluster) & FAT32_ENTRY_MASK == 0 {
                free_count += 1;
                if first_free == FAT32_FSINFO_UNKNOWN {
                    first_free = cluster;
                }
            }
        }
        (free_count, first_free)
    }

    fn short_checksum(short: &[u8; 11]) -> u8 {
        short
            .iter()
            .fold(0u8, |sum, byte| sum.rotate_right(1).wrapping_add(*byte))
    }

    fn lfn_entry(name: &str, short: &[u8; 11]) -> [u8; 32] {
        const OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        let mut units: Vec<u16> = name.encode_utf16().collect();
        units.push(0);
        while units.len() < 13 {
            units.push(0xffff);
        }
        assert!(units.len() <= 13);
        let mut entry = [0u8; 32];
        entry[0] = 0x41;
        entry[11] = 0x0f;
        entry[13] = short_checksum(short);
        for (unit, offset) in units.iter().zip(OFFSETS) {
            entry[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
        }
        entry
    }

    fn dir_entry(name: &[u8; 11], attributes: u8, cluster: u32, size: u32) -> [u8; 32] {
        let mut entry = [0u8; 32];
        entry[..11].copy_from_slice(name);
        entry[11] = attributes;
        entry[20..22].copy_from_slice(&((cluster >> 16) as u16).to_le_bytes());
        entry[26..28].copy_from_slice(&(cluster as u16).to_le_bytes());
        entry[28..32].copy_from_slice(&size.to_le_bytes());
        entry
    }

    fn set_cluster_entry(
        disk: &mut SparseDisk,
        cluster: u32,
        sectors_per_cluster: u32,
        ordinal: usize,
        entry: &[u8; 32],
    ) {
        let lba = DATA_START
            + (cluster - 2) * sectors_per_cluster
            + (ordinal / (SECTOR_SIZE / 32)) as u32;
        let offset = (ordinal % (SECTOR_SIZE / 32)) * 32;
        let mut sector = disk.sectors.get(&lba).copied().unwrap_or([0; SECTOR_SIZE]);
        sector[offset..offset + 32].copy_from_slice(entry);
        disk.sectors.insert(lba, sector);
    }

    fn disk_with_sectors_per_cluster(sectors_per_cluster: u8) -> SparseDisk {
        let total_sectors = DATA_START + CLUSTERS * u32::from(sectors_per_cluster);
        let mut disk = format_disk(0, total_sectors);
        let mut boot = disk.sectors[&0];
        boot[13] = sectors_per_cluster;
        boot[32..36].copy_from_slice(&total_sectors.to_le_bytes());
        disk.sectors.insert(0, boot);
        disk.sector_count = total_sectors;
        disk
    }

    fn expected_payload() -> Vec<u8> {
        (0..FILE_CONTENT_LEN)
            .map(|index| ((index * 17 + 3) & 0xff) as u8)
            .collect()
    }

    #[test]
    fn mounts_superfloppy_and_reads_unicode_nested_paths_and_pages() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        let volume = Volume::mount(&mut disk).expect("FAT32 superfloppy mounts");
        assert_eq!(volume.cluster_count(), CLUSTERS);
        assert_eq!(volume.root_cluster(), ROOT_CLUSTER);
        let mut output = [0u8; FILE_CONTENT_LEN];
        let read = volume
            .read_file(&mut disk, "文档😀.TXT", &mut output)
            .expect("Unicode LFN lookup and read");
        assert_eq!(read, FILE_CONTENT_LEN);
        assert_eq!(output.as_slice(), expected_payload());
        let mut nested = [0u8; 16];
        assert_eq!(
            volume.read_file(&mut disk, "NESTED~1/CHILD.TXT", &mut nested),
            Ok(4)
        );
        assert_eq!(&nested[..4], b"nest");
        let mut page = [UnicodeLongDirectoryEntry {
            name: [0; MAX_LFN_UTF8_BYTES + 1],
            short_name: [0; 11],
            attributes: 0,
            size: 0,
            has_long_name: 0,
        }; 4];
        let result = volume
            .list_directory_unicode_page(&mut disk, "", 0, &mut page)
            .expect("root enumeration");
        assert_eq!(result.count, 2);
        assert_eq!(
            core::str::from_utf8(&page[0].name[.."文档😀.TXT".len()]).unwrap(),
            "文档😀.TXT"
        );
        assert_eq!(page[0].has_long_name, 1);
        let mut legacy = [LongDirectoryEntry {
            name: [0; MAX_LFN_NAME_BYTES + 1],
            short_name: [0; 11],
            attributes: 0,
            size: 0,
            has_long_name: 0,
        }; 4];
        let legacy_page = volume
            .list_directory_long_page(&mut disk, "", 0, &mut legacy)
            .expect("legacy syscall-79 layout");
        assert_eq!(legacy_page.count, 2);
        assert_eq!(legacy[0].has_long_name, 1);
        let stat = volume.stat_path(&mut disk, "NESTED~1/CHILD.TXT").unwrap();
        assert_eq!(stat.size, 4);
        assert_eq!(stat.attributes & 0x10, 0);
    }

    #[test]
    fn reads_across_offsets_and_short_name_aliases() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        let volume = Volume::mount(&mut disk).unwrap();
        let mut output = [0u8; 37];
        assert_eq!(
            volume.read_file_at(&mut disk, "FILE~1.TXT", 503, &mut output),
            Ok(37)
        );
        let expected = expected_payload();
        assert_eq!(output.as_slice(), &expected[503..540]);
        assert_eq!(
            volume.read_file_at(&mut disk, "FILE~1.TXT", 700, &mut output),
            Ok(0)
        );
        assert_eq!(
            volume.read_file_at(&mut disk, "FILE~1.TXT", 600, &mut output),
            Ok(37)
        );
        assert_eq!(output.as_slice(), &expected[600..637]);
    }

    #[test]
    fn mounts_mbr_fat32_partition_with_hidden_lba_and_bounds() {
        let start = 2048;
        let mut disk = format_disk(start, TOTAL_SECTORS);
        let volume = Volume::mount(&mut disk).expect("FAT32 MBR primary partition mounts");
        assert_eq!(volume.volume_start(), start);
        let mut output = [0u8; 8];
        assert_eq!(
            volume.read_file_at(&mut disk, "文档😀.TXT", 0, &mut output),
            Ok(8)
        );
        assert_eq!(output.as_slice(), &expected_payload()[..8]);
    }

    #[test]
    fn rejects_bad_bpb_geometry_root_cluster_and_partition_bounds() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        let mut boot = disk.sectors[&0];
        boot[11..13].copy_from_slice(&1024u16.to_le_bytes());
        disk.sectors.insert(0, boot);
        assert_eq!(Volume::mount(&mut disk), Err(Error::UnsupportedSectorSize));

        let mut disk = format_disk(0, TOTAL_SECTORS);
        let mut boot = disk.sectors[&0];
        boot[44..48].copy_from_slice(&(CLUSTERS + 2).to_le_bytes());
        disk.sectors.insert(0, boot);
        assert_eq!(Volume::mount(&mut disk), Err(Error::InvalidStartCluster));

        let mut disk = format_disk(0, TOTAL_SECTORS);
        let mut boot = disk.sectors[&0];
        boot[36..40].copy_from_slice(&1u32.to_le_bytes());
        disk.sectors.insert(0, boot);
        assert_eq!(Volume::mount(&mut disk), Err(Error::InvalidFatTable));

        let start = 2048;
        let mut disk = format_disk(start, TOTAL_SECTORS - 1);
        assert_eq!(Volume::mount(&mut disk), Err(Error::VolumeOutOfRange));
    }

    #[test]
    fn rejects_ambiguous_or_overlapping_mbr_fat_layouts() {
        let start = 2048;
        let mut disk = format_disk(start, TOTAL_SECTORS);
        let mut mbr = disk.sectors[&0];
        let second = 16 + 446;
        mbr[second + 4] = 0x0b;
        mbr[second + 8..second + 12].copy_from_slice(&(start + TOTAL_SECTORS + 1).to_le_bytes());
        mbr[second + 12..second + 16].copy_from_slice(&1u32.to_le_bytes());
        disk.sectors.insert(0, mbr);
        assert_eq!(Volume::mount(&mut disk), Err(Error::UnsupportedFat32Layout));

        let mut disk = format_disk(start, TOTAL_SECTORS);
        let mut mbr = disk.sectors[&0];
        let second = 16 + 446;
        mbr[second + 4] = 0x83;
        mbr[second + 8..second + 12].copy_from_slice(&(start + 100).to_le_bytes());
        mbr[second + 12..second + 16].copy_from_slice(&100u32.to_le_bytes());
        disk.sectors.insert(0, mbr);
        assert_eq!(Volume::mount(&mut disk), Err(Error::UnsupportedFat32Layout));
    }

    #[test]
    fn rejects_short_cyclic_bad_reserved_and_out_of_range_file_chains_before_copying() {
        let cases = [
            (0x0fff_ffff, Error::ChainTooShort),
            (FILE_FIRST_CLUSTER, Error::ClusterLoop),
            (0x0fff_fff7, Error::BadCluster),
            (0x0fff_fff0, Error::ReservedCluster),
            (CLUSTERS + 2, Error::ClusterOutOfRange),
        ];
        for (following, expected_error) in cases {
            let mut disk = format_disk(0, TOTAL_SECTORS);
            set_fat_entry(&mut disk, 0, FILE_FIRST_CLUSTER, following);
            let volume = Volume::mount(&mut disk).unwrap();
            let mut output = [0xa5u8; FILE_CONTENT_LEN];
            let error = volume
                .read_file(&mut disk, "文档😀.TXT", &mut output)
                .unwrap_err();
            assert_eq!(error, expected_error, "bad next FAT entry {following:#x}");
            assert!(output.iter().all(|byte| *byte == 0xa5));
        }
    }

    #[test]
    fn rejects_directory_cluster_cycles_and_fat_mirror_disagreement() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fat_entry(&mut disk, 0, ROOT_CLUSTER, ROOT_CLUSTER);
        let root_lba = DATA_START + ROOT_CLUSTER - 2;
        let mut root = disk.sectors[&root_lba];
        for entry in root[96..].chunks_exact_mut(32) {
            entry[0] = 0xe5;
        }
        disk.sectors.insert(root_lba, root);
        let volume = Volume::mount(&mut disk).unwrap();
        let mut page = [DirectoryEntry {
            name: [0; 11],
            attributes: 0,
            size: 0,
        }; 4];
        assert_eq!(
            volume.list_directory_page(&mut disk, "", 0, &mut page),
            Err(Error::ClusterLoop)
        );

        let mut disk = format_disk(0, TOTAL_SECTORS);
        let lba = RESERVED + FAT_SECTORS + (FILE_FIRST_CLUSTER as usize * 4 / SECTOR_SIZE) as u32;
        let mut fat = disk.sectors[&lba];
        let offset = FILE_FIRST_CLUSTER as usize * 4 % SECTOR_SIZE;
        fat[offset..offset + 4].copy_from_slice(&0x0fff_ffffu32.to_le_bytes());
        disk.sectors.insert(lba, fat);
        let volume = Volume::mount(&mut disk).unwrap();
        let mut output = [0u8; FILE_CONTENT_LEN];
        assert_eq!(
            volume.read_file(&mut disk, "文档😀.TXT", &mut output),
            Err(Error::InvalidFatTable)
        );
    }

    #[test]
    fn creates_unicode_and_short_files_and_writes_across_sector_and_cluster_boundaries() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fsinfo(&mut disk, 0, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        set_fsinfo_at(&mut disk, 7, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        for (copy, reserved_bits) in [(0u32, 0xa000_0000u32), (1, 0xb000_0000)] {
            let lba = RESERVED + copy * FAT_SECTORS;
            let mut sector = disk.sectors[&lba];
            sector[7 * 4..7 * 4 + 4].copy_from_slice(&reserved_bits.to_le_bytes());
            disk.sectors.insert(lba, sector);
        }
        let volume = Volume::mount(&mut disk).unwrap();

        volume.create_file(&mut disk, "新規😀.TXT").unwrap();
        volume.create_file(&mut disk, "NOTES.TXT").unwrap();
        volume.create_file(&mut disk, "BOUNDARY.BIN").unwrap();
        assert_eq!(
            volume.create_file(&mut disk, "NOTES.TXT"),
            Err(Error::FileExists)
        );
        assert_eq!(
            volume.create_file(&mut disk, "文档😀.TXT"),
            Err(Error::FileExists)
        );
        assert_eq!(volume.stat_path(&mut disk, "NOTES.TXT").unwrap().size, 0);

        let source: Vec<u8> = (0..700).map(|index| (index * 29 + 7) as u8).collect();
        assert_eq!(
            volume.write_file_at(&mut disk, "BOUNDARY.BIN", 0, &source),
            Ok(source.len())
        );
        assert_eq!(fat_entry_from_disk(&disk, 0, 0, 7) & FAT32_ENTRY_MASK, 8);
        assert_eq!(fat_entry_from_disk(&disk, 0, 1, 7) & FAT32_ENTRY_MASK, 8);
        assert_eq!(
            fat_entry_from_disk(&disk, 0, 0, 7) & !FAT32_ENTRY_MASK,
            0xa000_0000
        );
        assert_eq!(
            fat_entry_from_disk(&disk, 0, 1, 7) & !FAT32_ENTRY_MASK,
            0xb000_0000
        );
        assert!(fat_entry_from_disk(&disk, 0, 0, 8) & FAT32_ENTRY_MASK >= FAT32_EOC_MIN);
        for lba in [1, 7] {
            let fsinfo = disk.sectors[&lba];
            assert_eq!(
                u32::from_le_bytes(fsinfo[488..492].try_into().unwrap()),
                CLUSTERS - 7
            );
            assert_eq!(u32::from_le_bytes(fsinfo[492..496].try_into().unwrap()), 9);
        }

        let patch = *b"BOUNDARY";
        assert_eq!(
            volume.write_file_at(&mut disk, "BOUNDARY.BIN", 508, &patch),
            Ok(8)
        );
        let mut actual = [0u8; 700];
        assert_eq!(
            volume.read_file(&mut disk, "BOUNDARY.BIN", &mut actual),
            Ok(700)
        );
        let mut expected = source;
        expected[508..516].copy_from_slice(&patch);
        assert_eq!(actual.as_slice(), expected.as_slice());
        assert_eq!(
            volume.write_file_at(&mut disk, "BOUNDARY.BIN", 701, b"x"),
            Err(Error::InvalidOffset)
        );

        let mut entries = [UnicodeLongDirectoryEntry {
            name: [0; MAX_LFN_UTF8_BYTES + 1],
            short_name: [0; 11],
            attributes: 0,
            size: 0,
            has_long_name: 0,
        }; 8];
        let page = volume
            .list_directory_unicode_page(&mut disk, "", 0, &mut entries)
            .unwrap();
        assert_eq!(page.count, 5);
        let created = entries[..page.count]
            .iter()
            .find(|entry| entry.name.starts_with("新規😀.TXT".as_bytes()))
            .unwrap();
        assert_eq!(created.has_long_name, 1);
        let short = core::str::from_utf8(&created.short_name).unwrap();
        let alias = format!("{}.{}", short[..8].trim_end(), short[8..].trim_end());
        assert_eq!(volume.stat_path(&mut disk, &alias).unwrap().size, 0);
    }

    #[test]
    fn growth_allocates_fragmented_clusters_and_preserves_partial_sector_bytes() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fsinfo(&mut disk, 0, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        set_fsinfo_at(&mut disk, 7, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        for cluster in [7, 9, 11, 13] {
            set_fat_entry(&mut disk, 0, cluster, FAT32_ENTRY_MASK);
        }
        for (index, (cluster, fill)) in [(8, 0xa1), (10, 0xb2), (12, 0xc3), (14, 0xd4)]
            .into_iter()
            .enumerate()
        {
            for (copy, reserved_bits) in [(0, 0xa000_0000), (1, 0xb000_0000)] {
                set_fat_entry_copy(&mut disk, 0, copy, cluster, reserved_bits);
            }
            disk.sectors
                .insert(DATA_START + cluster - 2, [fill; SECTOR_SIZE]);
            assert_eq!(index, (cluster - 8) as usize / 2);
        }
        let volume = Volume::mount(&mut disk).unwrap();
        volume.create_file(&mut disk, "FRAG.BIN").unwrap();
        assert_eq!(
            volume.write_file_at(&mut disk, "FRAG.BIN", 0, b"prefix!"),
            Ok(7)
        );

        let extension: Vec<u8> = (0..1700).map(|index| (index * 31 + 9) as u8).collect();
        assert_eq!(
            volume.write_file_at(&mut disk, "FRAG.BIN", 7, &extension),
            Ok(extension.len())
        );
        let mut expected = b"prefix!".to_vec();
        expected.extend_from_slice(&extension);
        let mut actual = vec![0; expected.len()];
        assert_eq!(
            volume.read_file(&mut disk, "FRAG.BIN", &mut actual),
            Ok(expected.len())
        );
        assert_eq!(actual, expected);
        assert_eq!(volume.stat_path(&mut disk, "FRAG.BIN").unwrap().size, 1707);

        for (copy, reserved_bits) in [(0, 0xa000_0000), (1, 0xb000_0000)] {
            for (cluster, next) in [(8, 10), (10, 12), (12, 14), (14, FAT32_ENTRY_MASK)] {
                assert_eq!(
                    fat_entry_from_disk(&disk, 0, copy, cluster),
                    reserved_bits | next,
                    "copy {copy} cluster {cluster}"
                );
            }
        }
        let last_cluster_lba = DATA_START + 14 - 2;
        assert!(disk.sectors[&last_cluster_lba][171..]
            .iter()
            .all(|byte| *byte == 0xd4));
        for lba in [1, 7] {
            let fsinfo = disk.sectors[&lba];
            assert_eq!(
                u32::from_le_bytes(fsinfo[488..492].try_into().unwrap()),
                CLUSTERS - 13
            );
            assert_eq!(u32::from_le_bytes(fsinfo[492..496].try_into().unwrap()), 15);
        }
    }

    #[test]
    fn fragmented_growth_rolls_back_data_tail_fats_and_fsinfo_on_failure() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fsinfo(&mut disk, 0, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        set_fsinfo_at(&mut disk, 7, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        for cluster in [7, 9, 11, 13] {
            set_fat_entry(&mut disk, 0, cluster, FAT32_ENTRY_MASK);
        }
        let volume = Volume::mount(&mut disk).unwrap();
        volume.create_file(&mut disk, "ROLLBACK.BIN").unwrap();
        assert_eq!(
            volume.write_file_at(&mut disk, "ROLLBACK.BIN", 0, b"prefix!"),
            Ok(7)
        );
        let mut fault = FaultDisk::new(disk);
        let original = fault.inner.sectors.clone();
        fault.fail_before(&[14]);
        let extension = vec![0x6b; 1700];
        assert_eq!(
            volume.write_file_at(&mut fault, "ROLLBACK.BIN", 7, &extension),
            Err(Error::DeviceWrite("injected write failure"))
        );
        for lba in original.keys().chain(fault.inner.sectors.keys()) {
            assert_eq!(
                fault
                    .inner
                    .sectors
                    .get(lba)
                    .copied()
                    .unwrap_or([0; SECTOR_SIZE]),
                original.get(lba).copied().unwrap_or([0; SECTOR_SIZE]),
                "sector {lba} was not restored"
            );
        }
        assert_eq!(
            volume.stat_path(&mut fault, "ROLLBACK.BIN").unwrap().size,
            7
        );
        for cluster in [10, 12, 14] {
            assert_eq!(
                fat_entry_from_disk(&fault.inner, 0, 0, cluster) & FAT32_ENTRY_MASK,
                0
            );
            assert_eq!(
                fat_entry_from_disk(&fault.inner, 0, 1, cluster) & FAT32_ENTRY_MASK,
                0
            );
        }
        assert_eq!(
            fat_entry_from_disk(&fault.inner, 0, 0, 8) & FAT32_ENTRY_MASK,
            FAT32_ENTRY_MASK
        );
        assert_eq!(
            fat_entry_from_disk(&fault.inner, 0, 1, 8) & FAT32_ENTRY_MASK,
            FAT32_ENTRY_MASK
        );
    }

    #[test]
    fn multicluster_out_of_space_leaves_existing_file_and_metadata_untouched() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        for copy in 0..FAT_COUNT {
            for sector_index in 0..FAT_SECTORS {
                disk.sectors.insert(
                    RESERVED + copy * FAT_SECTORS + sector_index,
                    [0xff; SECTOR_SIZE],
                );
            }
        }
        for (cluster, value) in [
            (0, 0x0fff_fff8),
            (1, 0x0fff_ffff),
            (2, 0x0fff_ffff),
            (3, 0x0fff_ffff),
            (4, 5),
            (5, 0x0fff_ffff),
            (7, 0x0fff_ffff),
            (6, 0x0fff_ffff),
        ] {
            set_fat_entry(&mut disk, 0, cluster, value);
        }
        set_fsinfo(&mut disk, 0, 0, FAT32_FSINFO_UNKNOWN);
        set_fsinfo_at(&mut disk, 7, 0, FAT32_FSINFO_UNKNOWN);
        for copy in 0..FAT_COUNT {
            assert!((2..=(CLUSTERS + 1)).all(|cluster| {
                fat_entry_from_disk(&disk, 0, copy, cluster) & FAT32_ENTRY_MASK != 0
            }));
        }
        let volume = Volume::mount(&mut disk).unwrap();
        let mut fault = FaultDisk::new(disk);
        let original = fault.inner.sectors.clone();
        let extension = vec![0x81; 1700];
        assert_eq!(
            volume.write_file_at(&mut fault, "文档😀.TXT", FILE_CONTENT_LEN, &extension),
            Err(Error::NoSpace)
        );
        assert_eq!(fault.writes, 0);
        assert_eq!(fault.inner.sectors, original);
        assert_eq!(
            volume.stat_path(&mut fault, "文档😀.TXT").unwrap().size,
            700
        );
        let mut actual = [0u8; FILE_CONTENT_LEN];
        assert_eq!(
            volume.read_file(&mut fault, "文档😀.TXT", &mut actual),
            Ok(FILE_CONTENT_LEN)
        );
        assert_eq!(actual.as_slice(), expected_payload());
    }

    #[test]
    fn growth_rejects_malformed_existing_chains_before_any_write() {
        let cases = [
            (0, Error::FreeCluster),
            (FILE_FIRST_CLUSTER, Error::ClusterLoop),
            (FAT32_ENTRY_MASK, Error::ChainTooShort),
            (FAT32_BAD_CLUSTER, Error::BadCluster),
            (FAT32_RESERVED_MIN, Error::ReservedCluster),
            (CLUSTERS + 2, Error::ClusterOutOfRange),
        ];
        for (following, expected) in cases {
            let mut disk = format_disk(0, TOTAL_SECTORS);
            set_fat_entry(&mut disk, 0, FILE_FIRST_CLUSTER, following);
            let volume = Volume::mount(&mut disk).unwrap();
            let mut fault = FaultDisk::new(disk);
            assert_eq!(
                volume.write_file_at(&mut fault, "文档😀.TXT", FILE_CONTENT_LEN, b"x"),
                Err(expected),
                "malformed next entry {following:#x}"
            );
            assert_eq!(fault.writes, 0, "malformed next entry {following:#x}");
        }

        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fat_entry_copy(&mut disk, 0, 1, FILE_FIRST_CLUSTER, FAT32_ENTRY_MASK);
        let volume = Volume::mount(&mut disk).unwrap();
        let mut fault = FaultDisk::new(disk);
        assert_eq!(
            volume.write_file_at(&mut fault, "文档😀.TXT", FILE_CONTENT_LEN, b"x"),
            Err(Error::InvalidFatTable)
        );
        assert_eq!(fault.writes, 0);
    }

    #[test]
    fn updates_a_valid_backup_fsinfo_when_the_primary_copy_is_invalid() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fsinfo_at(&mut disk, 7, CLUSTERS - 5, 7);
        let invalid_primary = disk.sectors.get(&1).copied().unwrap_or([0; SECTOR_SIZE]);
        let volume = Volume::mount(&mut disk).unwrap();
        volume.create_file(&mut disk, "BACKUP.BIN").unwrap();
        assert_eq!(
            volume.write_file_at(&mut disk, "BACKUP.BIN", 0, b"data"),
            Ok(4)
        );

        assert_eq!(
            disk.sectors.get(&1).copied().unwrap_or([0; SECTOR_SIZE]),
            invalid_primary
        );
        let backup = disk.sectors[&7];
        assert_eq!(read_u32(&backup, 0), FAT32_FSINFO_LEAD);
        assert_eq!(read_u32(&backup, 484), FAT32_FSINFO_STRUCT);
        assert_eq!(read_u32(&backup, 508), FAT32_FSINFO_TRAIL);
        assert_eq!(
            u32::from_le_bytes(backup[488..492].try_into().unwrap()),
            CLUSTERS - 6
        );
        assert_eq!(u32::from_le_bytes(backup[492..496].try_into().unwrap()), 8);
    }

    #[test]
    fn invalid_fsinfo_is_ignored_and_no_space_or_directory_full_are_reported() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        let invalid_fsinfo = disk.sectors.get(&1).copied().unwrap_or([0; SECTOR_SIZE]);
        let invalid_backup_fsinfo = disk.sectors.get(&7).copied().unwrap_or([0; SECTOR_SIZE]);
        let volume = Volume::mount(&mut disk).unwrap();
        volume.create_file(&mut disk, "NOFSI.BIN").unwrap();
        assert_eq!(
            volume.write_file_at(&mut disk, "NOFSI.BIN", 0, b"data"),
            Ok(4)
        );
        assert_eq!(
            disk.sectors.get(&1).copied().unwrap_or([0; SECTOR_SIZE]),
            invalid_fsinfo
        );
        assert_eq!(
            disk.sectors.get(&7).copied().unwrap_or([0; SECTOR_SIZE]),
            invalid_backup_fsinfo
        );

        let mut full = format_disk(0, TOTAL_SECTORS);
        for copy in 0..FAT_COUNT {
            for sector_index in 0..FAT_SECTORS {
                full.sectors.insert(
                    RESERVED + copy * FAT_SECTORS + sector_index,
                    [0xff; SECTOR_SIZE],
                );
            }
        }
        for (cluster, value) in [
            (0, 0x0fff_fff8),
            (1, 0x0fff_ffff),
            (2, 0x0fff_ffff),
            (3, 4),
            (4, 0x0fff_ffff),
            (5, 0x0fff_ffff),
            (6, 0x0fff_ffff),
        ] {
            set_fat_entry(&mut full, 0, cluster, value);
        }
        let full_volume = Volume::mount(&mut full).unwrap();
        full_volume.create_file(&mut full, "FULL.BIN").unwrap();
        assert_eq!(
            full_volume.write_file_at(&mut full, "FULL.BIN", 0, b"x"),
            Err(Error::NoSpace)
        );

        let mut directory_full = format_disk(0, TOTAL_SECTORS);
        let root_lba = DATA_START + ROOT_CLUSTER - 2;
        let mut root = directory_full.sectors[&root_lba];
        for slot in root[96..].chunks_exact_mut(32) {
            slot[0] = b'X';
            slot[11] = 0x20;
        }
        directory_full.sectors.insert(root_lba, root);
        let full_dir_volume = Volume::mount(&mut directory_full).unwrap();
        assert_eq!(
            full_dir_volume.create_file(&mut directory_full, "NOMORE.TXT"),
            Err(Error::DirectoryFull)
        );
    }

    #[test]
    fn rejects_old_file_chain_shorter_than_its_declared_size() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fat_entry(&mut disk, 0, FILE_FIRST_CLUSTER, FAT32_EOC_MIN);
        let volume = Volume::mount(&mut disk).unwrap();
        assert_eq!(
            volume.write_file_at(&mut disk, "文档😀.TXT", 0, b"x"),
            Err(Error::ChainTooShort)
        );
    }

    #[test]
    fn write_call_limit_accepts_4k_and_rejects_more_without_disk_writes() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        let volume = Volume::mount(&mut disk).unwrap();
        volume.create_file(&mut disk, "CAP.BIN").unwrap();
        let expected = vec![0x6d; MAX_WRITE_BYTES];
        assert_eq!(
            volume.write_file_at(&mut disk, "CAP.BIN", 0, &expected),
            Ok(MAX_WRITE_BYTES)
        );

        let mut fault = FaultDisk::new(disk);
        let oversized = vec![0x99; MAX_WRITE_BYTES + 1];
        assert_eq!(
            volume.write_file_at(&mut fault, "CAP.BIN", 0, &oversized),
            Err(Error::WriteTooLarge)
        );
        assert_eq!(fault.writes, 0);
        assert_eq!(
            volume.stat_path(&mut fault, "CAP.BIN").unwrap().size,
            MAX_WRITE_BYTES as u32
        );
        let mut actual = vec![0; MAX_WRITE_BYTES];
        assert_eq!(
            volume.read_file(&mut fault, "CAP.BIN", &mut actual),
            Ok(MAX_WRITE_BYTES)
        );
        assert_eq!(actual, expected);
    }

    #[test]
    fn create_and_data_write_failures_report_verified_rollback_or_partial_copy() {
        let volume = Volume::mount(&mut format_disk(0, TOTAL_SECTORS)).unwrap();
        let mut disk = FaultDisk::new(format_disk(0, TOTAL_SECTORS));
        disk.fail_before(&[1]);
        assert_eq!(
            volume.create_file(&mut disk, "SAFE.TXT"),
            Err(Error::DeviceWrite("injected write failure"))
        );
        assert_eq!(
            volume.stat_path(&mut disk, "SAFE.TXT"),
            Err(Error::FileNotFound)
        );

        let mut disk = FaultDisk::new(format_disk(0, TOTAL_SECTORS));
        disk.fail_after(&[1]);
        disk.fail_before(&[2]);
        assert_eq!(
            volume.create_file(&mut disk, "PARTIAL.TXT"),
            Err(Error::PartialCopy)
        );
        assert_eq!(volume.stat_path(&mut disk, "PARTIAL.TXT").unwrap().size, 0);

        let mut disk = FaultDisk::new(format_disk(0, TOTAL_SECTORS));
        volume.create_file(&mut disk, "DATA.BIN").unwrap();
        disk.writes = 0;
        disk.fail_after(&[1]);
        disk.fail_before(&[2]);
        assert_eq!(
            volume.write_file_at(&mut disk, "DATA.BIN", 0, b"x"),
            Err(Error::PartialCopy)
        );
        assert_eq!(volume.stat_path(&mut disk, "DATA.BIN").unwrap().size, 0);
    }

    #[test]
    fn mirrored_fat_fsinfo_and_metadata_failures_roll_back_allocations_and_copies() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fsinfo(&mut disk, 0, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        set_fsinfo_at(&mut disk, 7, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        let volume = Volume::mount(&mut disk).unwrap();
        volume.create_file(&mut disk, "MIRROR.BIN").unwrap();
        let mut fault = FaultDisk::new(disk);
        fault.fail_before(&[3]);
        assert_eq!(
            volume.write_file_at(&mut fault, "MIRROR.BIN", 0, b"x"),
            Err(Error::DeviceWrite("injected write failure"))
        );
        assert_eq!(
            fat_entry_from_disk(&fault.inner, 0, 0, 7) & FAT32_ENTRY_MASK,
            0
        );
        assert_eq!(
            fat_entry_from_disk(&fault.inner, 0, 1, 7) & FAT32_ENTRY_MASK,
            0
        );
        assert_eq!(volume.stat_path(&mut fault, "MIRROR.BIN").unwrap().size, 0);

        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fsinfo(&mut disk, 0, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        set_fsinfo_at(&mut disk, 7, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        let original_fsinfo = disk.sectors[&1];
        let original_backup_fsinfo = disk.sectors[&7];
        let volume = Volume::mount(&mut disk).unwrap();
        volume.create_file(&mut disk, "META.BIN").unwrap();
        let mut fault = FaultDisk::new(disk);
        fault.fail_before(&[5]);
        assert_eq!(
            volume.write_file_at(&mut fault, "META.BIN", 0, b"x"),
            Err(Error::DeviceWrite("injected write failure"))
        );
        assert_eq!(fault.inner.sectors[&1], original_fsinfo);
        assert_eq!(fault.inner.sectors[&7], original_backup_fsinfo);
        assert_eq!(volume.stat_path(&mut fault, "META.BIN").unwrap().size, 0);

        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fsinfo(&mut disk, 0, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        set_fsinfo_at(&mut disk, 7, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        let original_fsinfo = disk.sectors[&1];
        let original_backup_fsinfo = disk.sectors[&7];
        let volume = Volume::mount(&mut disk).unwrap();
        volume.create_file(&mut disk, "META.BIN").unwrap();
        let mut fault = FaultDisk::new(disk);
        fault.fail_before(&[6]);
        assert_eq!(
            volume.write_file_at(&mut fault, "META.BIN", 0, b"x"),
            Err(Error::DeviceWrite("injected write failure"))
        );
        assert_eq!(volume.stat_path(&mut fault, "META.BIN").unwrap().size, 0);
        assert_eq!(
            fat_entry_from_disk(&fault.inner, 0, 0, 7) & FAT32_ENTRY_MASK,
            0
        );
        assert_eq!(
            fat_entry_from_disk(&fault.inner, 0, 1, 7) & FAT32_ENTRY_MASK,
            0
        );
        assert_eq!(fault.inner.sectors[&1], original_fsinfo);
        assert_eq!(fault.inner.sectors[&7], original_backup_fsinfo);
    }

    #[test]
    fn unlink_removes_lfn_slots_frees_the_complete_chain_updates_fsinfo_and_reuses_clusters() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fat_entry(&mut disk, 0, FILE_SECOND_CLUSTER, 8);
        set_fat_entry(&mut disk, 0, 8, FAT32_ENTRY_MASK);
        set_fsinfo(&mut disk, 0, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        set_fsinfo_at(&mut disk, 7, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        let volume = Volume::mount(&mut disk).unwrap();

        volume.unlink_file(&mut disk, "文档😀.TXT").unwrap();
        assert_eq!(
            volume.stat_path(&mut disk, "文档😀.TXT"),
            Err(Error::FileNotFound)
        );
        assert_eq!(
            volume.stat_path(&mut disk, "FILE~1.TXT"),
            Err(Error::FileNotFound)
        );
        let root = disk.sectors[&(DATA_START + ROOT_CLUSTER - 2)];
        assert_eq!(root[0], 0xe5, "the VFAT long-name slot is deleted");
        assert_eq!(root[32], 0xe5, "the 8.3 directory slot is deleted");
        for cluster in [FILE_FIRST_CLUSTER, FILE_SECOND_CLUSTER, 8] {
            for copy in 0..FAT_COUNT {
                assert_eq!(
                    fat_entry_from_disk(&disk, 0, copy, cluster) & FAT32_ENTRY_MASK,
                    0,
                    "cluster {cluster} is free in FAT copy {copy}"
                );
            }
        }
        for lba in [1, 7] {
            let fsinfo = disk.sectors[&lba];
            assert_eq!(read_u32(&fsinfo, 488), 65_522);
            assert_eq!(read_u32(&fsinfo, 492), FILE_FIRST_CLUSTER);
        }

        volume.create_file(&mut disk, "REUSE.BIN").unwrap();
        let replacement = vec![0x5a; FILE_CONTENT_LEN];
        assert_eq!(
            volume.write_file_at(&mut disk, "REUSE.BIN", 0, &replacement),
            Ok(replacement.len())
        );
        let replacement_entry = volume.resolve_path(&mut disk, "REUSE.BIN").unwrap();
        assert_eq!(replacement_entry.start_cluster, FILE_FIRST_CLUSTER);
        assert_eq!(
            fat_entry_from_disk(&disk, 0, 0, FILE_FIRST_CLUSTER) & FAT32_ENTRY_MASK,
            FILE_SECOND_CLUSTER
        );
        let mut actual = vec![0; replacement.len() + 16];
        actual[replacement.len()..].fill(0xa5);
        assert_eq!(
            volume.read_file(&mut disk, "REUSE.BIN", &mut actual),
            Ok(replacement.len())
        );
        assert_eq!(&actual[..replacement.len()], replacement.as_slice());
        assert_eq!(&actual[replacement.len()..], &[0xa5; 16]);
    }

    #[test]
    fn unlink_accepts_empty_83_files_and_rejects_invalid_targets_without_writes() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        let root_lba = DATA_START + ROOT_CLUSTER - 2;
        let mut root = disk.sectors[&root_lba];
        root[96..128].copy_from_slice(&dir_entry(b"EMPTY   TXT", 0x20, 0, 0));
        root[128..160].copy_from_slice(&dir_entry(b"LOCKED  TXT", 0x21, 0, 0));
        disk.sectors.insert(root_lba, root);
        let volume = Volume::mount(&mut disk).unwrap();
        let before = disk.sectors.clone();

        assert_eq!(
            volume.unlink_file(&mut disk, "NESTED~1"),
            Err(Error::IsDirectory)
        );
        assert_eq!(
            volume.unlink_file(&mut disk, "LOCKED.TXT"),
            Err(Error::ReadOnly)
        );
        assert_eq!(
            volume.unlink_file(&mut disk, "MISSING.TXT"),
            Err(Error::FileNotFound)
        );
        assert_eq!(disk.sectors, before);

        volume.unlink_file(&mut disk, "EMPTY.TXT").unwrap();
        assert_eq!(
            volume.stat_path(&mut disk, "EMPTY.TXT"),
            Err(Error::FileNotFound)
        );
        assert_eq!(
            fat_entry_from_disk(&disk, 0, 0, FILE_FIRST_CLUSTER) & FAT32_ENTRY_MASK,
            FILE_SECOND_CLUSTER
        );
    }

    #[test]
    fn unlink_rejects_corrupt_chains_before_any_directory_fat_or_fsinfo_write() {
        let cases = [
            (0, Error::FreeCluster),
            (FAT32_BAD_CLUSTER, Error::BadCluster),
            (FAT32_RESERVED_MIN, Error::ReservedCluster),
            (CLUSTERS + 2, Error::ClusterOutOfRange),
            (FILE_FIRST_CLUSTER, Error::ClusterLoop),
            (FAT32_ENTRY_MASK, Error::ChainTooShort),
        ];
        for (next, expected) in cases {
            let mut disk = format_disk(0, TOTAL_SECTORS);
            set_fsinfo(&mut disk, 0, 65_520, 7);
            set_fsinfo_at(&mut disk, 7, 65_520, 7);
            set_fat_entry(&mut disk, 0, FILE_FIRST_CLUSTER, next);
            let original = disk.sectors.clone();
            let volume = Volume::mount(&mut disk).unwrap();
            assert_eq!(
                volume.unlink_file(&mut disk, "文档😀.TXT"),
                Err(expected),
                "unexpected result for next FAT value 0x{next:08x}"
            );
            assert_eq!(disk.sectors, original, "chain failure mutated the image");
        }

        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fat_entry(&mut disk, 0, FILE_SECOND_CLUSTER, FILE_FIRST_CLUSTER);
        let original = disk.sectors.clone();
        let volume = Volume::mount(&mut disk).unwrap();
        assert_eq!(
            volume.unlink_file(&mut disk, "文档😀.TXT"),
            Err(Error::ClusterLoop)
        );
        assert_eq!(disk.sectors, original);

        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fat_entry_copy(&mut disk, 0, 1, FILE_FIRST_CLUSTER, FAT32_EOC_MIN);
        let original = disk.sectors.clone();
        let volume = Volume::mount(&mut disk).unwrap();
        assert_eq!(
            volume.unlink_file(&mut disk, "文档😀.TXT"),
            Err(Error::InvalidFatTable)
        );
        assert_eq!(disk.sectors, original);
    }

    #[test]
    fn unlink_rejects_direct_and_fat_predecessor_cross_links_without_writes() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        let root_lba = DATA_START + ROOT_CLUSTER - 2;
        let mut root = disk.sectors[&root_lba];
        root[96..128].copy_from_slice(&dir_entry(b"DUPLICATE  ", 0x20, FILE_FIRST_CLUSTER, 1));
        disk.sectors.insert(root_lba, root);
        let original = disk.sectors.clone();
        let volume = Volume::mount(&mut disk).unwrap();
        assert_eq!(
            volume.unlink_file(&mut disk, "文档😀.TXT"),
            Err(Error::CrossLinked)
        );
        assert_eq!(disk.sectors, original);

        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fat_entry(&mut disk, 0, 8, FILE_FIRST_CLUSTER);
        let original = disk.sectors.clone();
        let volume = Volume::mount(&mut disk).unwrap();
        assert_eq!(
            volume.unlink_file(&mut disk, "文档😀.TXT"),
            Err(Error::CrossLinked)
        );
        assert_eq!(disk.sectors, original);
    }

    #[test]
    fn unlink_updates_a_valid_backup_fsinfo_without_touching_an_invalid_primary() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        let invalid_primary = [0xa5; SECTOR_SIZE];
        disk.sectors.insert(1, invalid_primary);
        set_fsinfo_at(&mut disk, 7, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        let volume = Volume::mount(&mut disk).unwrap();

        volume.unlink_file(&mut disk, "FILE~1.TXT").unwrap();

        assert_eq!(disk.sectors[&1], invalid_primary);
        let backup = disk.sectors[&7];
        assert_eq!(read_u32(&backup, 488), 65_522);
        assert_eq!(read_u32(&backup, 492), FILE_FIRST_CLUSTER);
    }

    #[test]
    fn unlink_on_a_full_root_directory_reuses_deleted_slots() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        let root_lba = DATA_START + ROOT_CLUSTER - 2;
        let mut root = disk.sectors[&root_lba];
        for slot in 3..SECTOR_SIZE / 32 {
            let mut alias = [b' '; 11];
            let base = format!("F{:07}", slot);
            alias[..8].copy_from_slice(base.as_bytes());
            alias[8..].copy_from_slice(b"TXT");
            let offset = slot * 32;
            root[offset..offset + 32].copy_from_slice(&dir_entry(&alias, 0x20, 0, 0));
        }
        disk.sectors.insert(root_lba, root);
        let volume = Volume::mount(&mut disk).unwrap();

        volume.unlink_file(&mut disk, "文档😀.TXT").unwrap();
        assert_eq!(
            volume.stat_path(&mut disk, "文档😀.TXT"),
            Err(Error::FileNotFound)
        );
        volume.create_file(&mut disk, "REUSED.TXT").unwrap();
        assert_eq!(volume.stat_path(&mut disk, "REUSED.TXT").unwrap().size, 0);
        let root = disk.sectors[&root_lba];
        assert_eq!(&root[..11], b"REUSED  TXT");
        assert_eq!(root[32], 0xe5, "the deleted short alias stays deleted");
    }

    #[test]
    fn unlink_rolls_back_each_directory_fat_and_fsinfo_write_failure() {
        let mut base = format_disk(0, TOTAL_SECTORS);
        set_fsinfo(&mut base, 0, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        set_fsinfo_at(&mut base, 7, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        let original = base.sectors.clone();

        for after in [false, true] {
            for failure in 1..=7 {
                let mut fault = FaultDisk::new(base.clone());
                if after {
                    fault.fail_after(&[failure]);
                } else {
                    fault.fail_before(&[failure]);
                }
                let volume = Volume::mount(&mut fault).unwrap();
                assert!(
                    volume.unlink_file(&mut fault, "文档😀.TXT").is_err(),
                    "write {failure} should be injected (after={after})"
                );
                assert_eq!(
                    fault.inner.sectors, original,
                    "failed unlink did not restore write {failure} (after={after})"
                );
                assert_eq!(
                    volume.stat_path(&mut fault, "文档😀.TXT").unwrap().size,
                    FILE_CONTENT_LEN as u32
                );
            }
        }
    }

    #[test]
    fn unlink_keeps_the_name_hidden_when_fat_rollback_cannot_be_verified() {
        let mut base = format_disk(0, TOTAL_SECTORS);
        set_fsinfo(&mut base, 0, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        set_fsinfo_at(&mut base, 7, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        let mut fault = FaultDisk::new(base);
        fault.fail_after(&[2]);
        let rollback_failures: Vec<usize> = (3..=20).collect();
        fault.fail_before(&rollback_failures);
        let volume = Volume::mount(&mut fault).unwrap();

        assert_eq!(
            volume.unlink_file(&mut fault, "文档😀.TXT"),
            Err(Error::PartialCopy)
        );
        assert_eq!(
            volume.stat_path(&mut fault, "文档😀.TXT"),
            Err(Error::FileNotFound)
        );
        let root = fault.inner.sectors[&(DATA_START + ROOT_CLUSTER - 2)];
        assert_eq!(root[0], 0xe5);
        assert_eq!(root[32], 0xe5);
        assert_eq!(
            fat_entry_from_disk(&fault.inner, 0, 0, FILE_FIRST_CLUSTER) & FAT32_ENTRY_MASK,
            0
        );
        assert_eq!(
            fat_entry_from_disk(&fault.inner, 0, 1, FILE_FIRST_CLUSTER) & FAT32_ENTRY_MASK,
            FILE_SECOND_CLUSTER
        );
    }

    #[test]
    fn creates_unicode_mkdir_p_tree_with_correct_dot_entries_and_file_operations() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fsinfo(&mut disk, 0, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        set_fsinfo_at(&mut disk, 7, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        let volume = Volume::mount(&mut disk).unwrap();
        let path = "Docs😀/资料/DEEP";
        volume.create_directories(&mut disk, path).unwrap();
        volume.create_directories(&mut disk, path).unwrap();
        assert_eq!(
            volume.stat_path(&mut disk, path).unwrap().attributes & 0x10,
            0x10
        );

        let (components, count) = long_path::<&'static str>(path).unwrap();
        assert_eq!(count, 3);
        let first = volume
            .find_entry(&mut disk, ROOT_CLUSTER, &components[0])
            .unwrap();
        let second = volume
            .find_entry(&mut disk, first.start_cluster, &components[1])
            .unwrap();
        let third = volume
            .find_entry(&mut disk, second.start_cluster, &components[2])
            .unwrap();
        for (cluster, parent) in [
            (first.start_cluster, 0),
            (second.start_cluster, first.start_cluster),
            (third.start_cluster, second.start_cluster),
        ] {
            let lba = DATA_START + cluster - 2;
            let sector = disk.sectors[&lba];
            assert_eq!(&sector[..11], b".          ");
            assert_eq!(read_u32(&sector, 28), 0);
            assert_eq!(
                (u32::from(read_u16(&sector, 20)) << 16) | u32::from(read_u16(&sector, 26)),
                cluster
            );
            assert_eq!(&sector[32..43], b"..         ");
            assert_eq!(
                (u32::from(read_u16(&sector, 52)) << 16) | u32::from(read_u16(&sector, 58)),
                parent
            );
            for copy in 0..FAT_COUNT {
                assert!(
                    fat_entry_from_disk(&disk, 0, copy, cluster) & FAT32_ENTRY_MASK
                        >= FAT32_EOC_MIN
                );
            }
        }

        volume
            .create_file(&mut disk, "Docs😀/资料/DEEP/NOTE.TXT")
            .unwrap();
        assert_eq!(
            volume.write_file_at(&mut disk, "Docs😀/资料/DEEP/NOTE.TXT", 0, b"directory I/O"),
            Ok(13)
        );
        let mut contents = [0u8; 16];
        assert_eq!(
            volume.read_file(&mut disk, "Docs😀/资料/DEEP/NOTE.TXT", &mut contents),
            Ok(13)
        );
        assert_eq!(&contents[..13], b"directory I/O");
        let mut page = [UnicodeLongDirectoryEntry {
            name: [0; MAX_LFN_UTF8_BYTES + 1],
            short_name: [0; 11],
            attributes: 0,
            size: 0,
            has_long_name: 0,
        }; 1];
        assert_eq!(
            volume
                .list_directory_unicode_page(&mut disk, path, 0, &mut page)
                .unwrap()
                .count,
            1
        );
        assert_eq!(
            core::str::from_utf8(&page[0].name[..8]).unwrap(),
            "NOTE.TXT"
        );
        volume
            .unlink_file(&mut disk, "Docs😀/资料/DEEP/NOTE.TXT")
            .unwrap();
        assert_eq!(
            volume.stat_path(&mut disk, "Docs😀/资料/DEEP/NOTE.TXT"),
            Err(Error::FileNotFound)
        );
        for lba in [1, 7] {
            let fsinfo = disk.sectors[&lba];
            assert_eq!(read_u32(&fsinfo, 488), CLUSTERS - 5 - 3);
            assert_eq!(read_u32(&fsinfo, 492), 10);
        }
    }

    #[test]
    fn grows_a_full_root_directory_for_a_maximum_unicode_component() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fsinfo(&mut disk, 0, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        set_fsinfo_at(&mut disk, 7, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        let root_lba = DATA_START + ROOT_CLUSTER - 2;
        disk.sectors.insert(root_lba, [0xe5; SECTOR_SIZE]);
        let name = "D".repeat(MAX_LFN_CODE_UNITS);
        let volume = Volume::mount(&mut disk).unwrap();
        volume.create_directories(&mut disk, &name).unwrap();
        let entry = volume
            .find_entry(
                &mut disk,
                ROOT_CLUSTER,
                &long_path::<&'static str>(&name).unwrap().0[0],
            )
            .unwrap();
        assert_eq!(
            fat_entry_from_disk(&disk, 0, 0, ROOT_CLUSTER) & FAT32_ENTRY_MASK,
            8
        );
        assert_eq!(
            fat_entry_from_disk(&disk, 0, 1, ROOT_CLUSTER) & FAT32_ENTRY_MASK,
            8
        );
        assert!(fat_entry_from_disk(&disk, 0, 0, 7) & FAT32_ENTRY_MASK >= FAT32_EOC_MIN);
        assert!(fat_entry_from_disk(&disk, 0, 1, 8) & FAT32_ENTRY_MASK >= FAT32_EOC_MIN);
        assert_eq!(entry.start_cluster, 7);
        assert_eq!(
            volume.stat_path(&mut disk, &name).unwrap().attributes & 0x10,
            0x10
        );
        for lba in [1, 7] {
            let fsinfo = disk.sectors[&lba];
            assert_eq!(read_u32(&fsinfo, 488), CLUSTERS - 5 - 2);
            assert_eq!(read_u32(&fsinfo, 492), 9);
        }
    }

    #[test]
    fn mkdir_growth_rolls_back_each_write_phase_before_and_after_commit() {
        let mut base = format_disk(0, TOTAL_SECTORS);
        set_fsinfo(&mut base, 0, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        set_fsinfo_at(&mut base, 7, FAT32_FSINFO_UNKNOWN, FAT32_FSINFO_UNKNOWN);
        let root_lba = DATA_START + ROOT_CLUSTER - 2;
        base.sectors.insert(root_lba, [0xe5; SECTOR_SIZE]);
        let name = "D".repeat(MAX_LFN_CODE_UNITS);
        let mut successful = FaultDisk::new(base.clone());
        let volume = Volume::mount(&mut successful).unwrap();
        volume.create_directories(&mut successful, &name).unwrap();
        let write_count = successful.writes;
        assert!(write_count > 0 && write_count < 64);

        for after in [false, true] {
            for failure in 1..=write_count {
                let mut fault = FaultDisk::new(base.clone());
                if after {
                    fault.fail_after(&[failure]);
                } else {
                    fault.fail_before(&[failure]);
                }
                let volume = Volume::mount(&mut fault).unwrap();
                assert!(
                    volume.create_directories(&mut fault, &name).is_err(),
                    "write {failure} should fail (after={after})"
                );
                assert_eq!(
                    volume.stat_path(&mut fault, &name),
                    Err(Error::FileNotFound),
                    "failed directory became visible (write={failure}, after={after})"
                );
                assert_eq!(
                    fat_entry_from_disk(&fault.inner, 0, 0, ROOT_CLUSTER) & FAT32_ENTRY_MASK,
                    FAT32_ENTRY_MASK
                );
                for cluster in [7, 8] {
                    for copy in 0..FAT_COUNT {
                        assert_eq!(
                            fat_entry_from_disk(&fault.inner, 0, copy, cluster) & FAT32_ENTRY_MASK,
                            0,
                            "allocation leaked (cluster={cluster}, copy={copy}, write={failure}, after={after})"
                        );
                    }
                }
                for lba in [1, 7] {
                    let expected = base.sectors[&lba];
                    assert_eq!(fault.inner.sectors[&lba], expected);
                }
                assert_eq!(fault.inner.sectors[&root_lba], base.sectors[&root_lba]);
            }
        }
    }

    #[test]
    fn mkdir_rejects_growth_past_maximum_directory_capacity_without_writes() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        let mut clusters = Vec::with_capacity(MAX_DIRECTORY_CLUSTERS);
        clusters.push(ROOT_CLUSTER);
        clusters.extend(100..(100 + MAX_DIRECTORY_CLUSTERS as u32 - 1));
        assert_eq!(clusters.len(), MAX_DIRECTORY_CLUSTERS);

        for (cluster_index, &cluster) in clusters.iter().enumerate() {
            let next = clusters
                .get(cluster_index + 1)
                .copied()
                .unwrap_or(FAT32_ENTRY_MASK);
            set_fat_entry(&mut disk, 0, cluster, next);
            let mut sector = [0u8; SECTOR_SIZE];
            for slot in 0..SECTOR_SIZE / 32 {
                let entry_index = cluster_index * (SECTOR_SIZE / 32) + slot;
                let mut entry = [0u8; 32];
                entry[0] = b'F';
                let mut number = entry_index as u32;
                for digit in (1..8).rev() {
                    entry[digit] = b'0' + (number % 10) as u8;
                    number /= 10;
                }
                entry[8..11].copy_from_slice(b"TXT");
                entry[11] = 0x20;
                let offset = slot * 32;
                sector[offset..offset + 32].copy_from_slice(&entry);
            }
            disk.sectors.insert(DATA_START + cluster - 2, sector);
        }

        let original = disk.sectors.clone();
        let volume = Volume::mount(&mut disk).unwrap();
        assert_eq!(
            volume.create_directories(&mut disk, "NO-MORE"),
            Err(Error::DirectoryFull)
        );
        assert_eq!(disk.sectors, original, "capacity rejection must not write");
    }

    #[test]
    fn mkdir_p_is_idempotent_rejects_files_and_bad_paths_without_mutation() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        let original = disk.sectors.clone();
        let volume = Volume::mount(&mut disk).unwrap();
        assert_eq!(volume.create_directories(&mut disk, "NESTED~1/NEW"), Ok(()));
        assert_eq!(volume.create_directories(&mut disk, "NESTED~1/NEW"), Ok(()));
        assert_ne!(disk.sectors, original, "successful mkdir-p must write");
        let after_success = disk.sectors.clone();
        assert_eq!(
            volume.create_directories(&mut disk, "FILE~1.TXT/CHILD"),
            Err(Error::NotDirectory)
        );
        assert_eq!(
            volume.create_directories(&mut disk, "../INVALID"),
            Err(Error::InvalidPath)
        );
        assert_eq!(
            volume.create_directories(&mut disk, ""),
            Err(Error::InvalidPath)
        );
        assert_eq!(
            disk.sectors, after_success,
            "invalid mkdir-p paths must not write"
        );
    }

    #[test]
    fn removes_empty_unicode_nested_and_83_directories_and_reuses_the_reclaimed_cluster() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        set_fsinfo(&mut disk, 0, CLUSTERS - 5, FAT32_FSINFO_UNKNOWN);
        set_fsinfo_at(&mut disk, 7, CLUSTERS - 5, FAT32_FSINFO_UNKNOWN);
        let volume = Volume::mount(&mut disk).unwrap();

        volume
            .create_directories(&mut disk, "Docs😀/资料/Deep")
            .unwrap();
        let deep = volume.resolve_path(&mut disk, "Docs😀/资料/Deep").unwrap();
        assert_eq!(deep.attributes & 0x10, 0x10);
        assert_eq!(
            volume.remove_directory(&mut disk, "Docs😀/资料/Deep"),
            Ok(())
        );
        assert_eq!(volume.remove_directory(&mut disk, "Docs😀/资料"), Ok(()));
        assert_eq!(volume.remove_directory(&mut disk, "Docs😀"), Ok(()));
        for path in ["Docs😀", "Docs😀/资料", "Docs😀/资料/Deep"] {
            assert_eq!(volume.stat_path(&mut disk, path), Err(Error::FileNotFound));
        }

        volume
            .create_directories(&mut disk, "NESTED~1/Empty😀")
            .unwrap();
        let nested_empty = volume.resolve_path(&mut disk, "NESTED~1/Empty😀").unwrap();
        assert_eq!(
            volume.remove_directory(&mut disk, "NESTED~1/Empty😀"),
            Ok(())
        );
        assert_eq!(
            volume.stat_path(&mut disk, "NESTED~1/Empty😀"),
            Err(Error::FileNotFound)
        );

        volume.create_directories(&mut disk, "SHORT").unwrap();
        let short = volume.resolve_path(&mut disk, "SHORT").unwrap();
        assert_eq!(short.start_cluster, nested_empty.start_cluster);
        volume.remove_directory(&mut disk, "SHORT").unwrap();
        for copy in 0..FAT_COUNT {
            assert_eq!(
                fat_entry_from_disk(&disk, 0, copy, short.start_cluster) & FAT32_ENTRY_MASK,
                0
            );
        }
        for lba in [1, 7] {
            let fsinfo = disk.sectors[&lba];
            assert_eq!(read_u32(&fsinfo, 488), CLUSTERS - 5);
            assert_eq!(read_u32(&fsinfo, 492), 7);
        }

        volume.create_directories(&mut disk, "REUSE").unwrap();
        let reuse = volume.resolve_path(&mut disk, "REUSE").unwrap();
        assert_eq!(reuse.start_cluster, short.start_cluster);
        volume.remove_directory(&mut disk, "REUSE").unwrap();
    }

    #[test]
    fn rmdir_refuses_root_dots_files_nonempty_and_readonly_directories_without_writes() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        let volume = Volume::mount(&mut disk).unwrap();
        volume.create_directories(&mut disk, "LOCKED").unwrap();
        let locked = volume.resolve_path(&mut disk, "LOCKED").unwrap();
        let offset = usize::from(locked.directory_offset);
        let mut parent = disk.sectors[&locked.directory_lba];
        parent[offset + 11] |= 0x01;
        disk.sectors.insert(locked.directory_lba, parent);
        let original = disk.sectors.clone();

        for path in ["", ".", "..", "NESTED~1/.", "NESTED~1/.."] {
            assert_eq!(
                volume.remove_directory(&mut disk, path),
                Err(Error::InvalidPath),
                "path {path:?} must not name a removable directory"
            );
        }
        assert_eq!(
            volume.remove_directory(&mut disk, "NESTED~1"),
            Err(Error::DirectoryNotEmpty)
        );
        assert_eq!(
            volume.remove_directory(&mut disk, "FILE~1.TXT"),
            Err(Error::NotDirectory)
        );
        assert_eq!(
            volume.remove_directory(&mut disk, "LOCKED"),
            Err(Error::ReadOnly)
        );
        assert_eq!(
            volume.remove_directory(&mut disk, "MISSING"),
            Err(Error::FileNotFound)
        );
        assert_eq!(disk.sectors, original);
    }

    #[test]
    fn rmdir_rejects_corrupt_entries_loops_mirror_mismatch_and_crosslinks_before_writes() {
        for corruption in [
            "dot",
            "dotdot",
            "stale_entry",
            "loop",
            "mirror",
            "crosslink",
        ] {
            let mut disk = format_disk(0, TOTAL_SECTORS);
            let volume = Volume::mount(&mut disk).unwrap();
            volume.create_directories(&mut disk, "BROKEN😀").unwrap();
            let entry = volume.resolve_path(&mut disk, "BROKEN😀").unwrap();
            let data_lba = DATA_START + entry.start_cluster - 2;
            let root_lba = DATA_START + ROOT_CLUSTER - 2;
            let expected = match corruption {
                "dot" => {
                    let mut sector = disk.sectors[&data_lba];
                    sector[26..28].copy_from_slice(&0u16.to_le_bytes());
                    disk.sectors.insert(data_lba, sector);
                    Error::UnsupportedOperation
                }
                "dotdot" => {
                    let mut sector = disk.sectors[&data_lba];
                    sector[52..54].copy_from_slice(&99u16.to_le_bytes());
                    disk.sectors.insert(data_lba, sector);
                    Error::UnsupportedOperation
                }
                "stale_entry" => {
                    let mut sector = disk.sectors[&data_lba];
                    sector[64..96].copy_from_slice(&dir_entry(b"STALE   TXT", 0x20, 0, 0));
                    disk.sectors.insert(data_lba, sector);
                    Error::DirectoryNotEmpty
                }
                "loop" => {
                    set_fat_entry(&mut disk, 0, entry.start_cluster, entry.start_cluster);
                    Error::ClusterLoop
                }
                "mirror" => {
                    set_fat_entry_copy(
                        &mut disk,
                        0,
                        1,
                        entry.start_cluster,
                        entry.start_cluster + 1,
                    );
                    Error::InvalidFatTable
                }
                "crosslink" => {
                    let mut root = disk.sectors[&root_lba];
                    root[160..192].copy_from_slice(&dir_entry(
                        b"DUP     DIR",
                        0x10,
                        entry.start_cluster,
                        0,
                    ));
                    disk.sectors.insert(root_lba, root);
                    Error::CrossLinked
                }
                _ => unreachable!(),
            };
            let original = disk.sectors.clone();
            assert_eq!(
                volume.remove_directory(&mut disk, "BROKEN😀"),
                Err(expected),
                "unexpected result for {corruption}"
            );
            assert_eq!(
                disk.sectors, original,
                "{corruption} rejection wrote metadata"
            );
        }
    }

    #[test]
    fn rmdir_rolls_back_each_parent_fat_and_fsinfo_write_failure() {
        let mut base = format_disk(0, TOTAL_SECTORS);
        set_fsinfo(&mut base, 0, CLUSTERS - 5, FAT32_FSINFO_UNKNOWN);
        set_fsinfo_at(&mut base, 7, CLUSTERS - 5, FAT32_FSINFO_UNKNOWN);
        let volume = Volume::mount(&mut base).unwrap();
        volume.create_directories(&mut base, "Fault😀").unwrap();
        let original = base.sectors.clone();

        let mut successful = FaultDisk::new(base.clone());
        let volume = Volume::mount(&mut successful).unwrap();
        volume.remove_directory(&mut successful, "Fault😀").unwrap();
        let write_count = successful.writes;
        assert_eq!(
            write_count, 5,
            "parent, two mirrored FATs, two FSInfo copies"
        );

        for after in [false, true] {
            for failure in 1..=write_count {
                let mut fault = FaultDisk::new(base.clone());
                if after {
                    fault.fail_after(&[failure]);
                } else {
                    fault.fail_before(&[failure]);
                }
                let volume = Volume::mount(&mut fault).unwrap();
                assert!(
                    volume.remove_directory(&mut fault, "Fault😀").is_err(),
                    "write {failure} should fail (after={after})"
                );
                assert_eq!(
                    fault.inner.sectors, original,
                    "rmdir rollback failed for write {failure} (after={after})"
                );
                assert_eq!(
                    volume.stat_path(&mut fault, "Fault😀").unwrap().attributes & 0x10,
                    0x10
                );
            }
        }
    }

    #[test]
    fn rmdir_leaves_name_hidden_when_fat_rollback_cannot_be_verified() {
        let mut base = format_disk(0, TOTAL_SECTORS);
        set_fsinfo(&mut base, 0, CLUSTERS - 5, FAT32_FSINFO_UNKNOWN);
        set_fsinfo_at(&mut base, 7, CLUSTERS - 5, FAT32_FSINFO_UNKNOWN);
        let volume = Volume::mount(&mut base).unwrap();
        volume.create_directories(&mut base, "Hidden").unwrap();
        let entry = volume.resolve_path(&mut base, "Hidden").unwrap();
        let mut fault = FaultDisk::new(base);
        fault.fail_after(&[2]);
        let rollback_failures: Vec<usize> = (3..=63).collect();
        fault.fail_before(&rollback_failures);
        let volume = Volume::mount(&mut fault).unwrap();

        assert_eq!(
            volume.remove_directory(&mut fault, "Hidden"),
            Err(Error::PartialCopy)
        );
        assert_eq!(
            volume.stat_path(&mut fault, "Hidden"),
            Err(Error::FileNotFound)
        );
        let root = fault.inner.sectors[&(DATA_START + ROOT_CLUSTER - 2)];
        assert_eq!(root[usize::from(entry.directory_offset)], 0xe5);
    }

    #[test]
    fn remove_tree_deletes_nested_unicode_and_83_entries_reclaims_and_reuses_clusters() {
        let mut disk = remove_tree_fixture();
        let volume = Volume::mount(&mut disk).unwrap();
        let tree = volume.resolve_path(&mut disk, "Tree😀").unwrap();
        let top_file = volume.resolve_path(&mut disk, "Tree😀/文档😀.TXT").unwrap();
        let subtree = volume.resolve_path(&mut disk, "Tree😀/子目录").unwrap();
        let nested_file = volume
            .resolve_path(&mut disk, "Tree😀/子目录/NOTE.TXT")
            .unwrap();
        let short_file = volume
            .resolve_path(&mut disk, "Tree😀/子目录/A.TXT")
            .unwrap();
        let mut payload = vec![0; 720];
        let expected_top: Vec<u8> = (0..700).map(|index| (index * 31 + 9) as u8).collect();
        assert_eq!(
            volume.read_file(&mut disk, "Tree😀/文档😀.TXT", &mut payload),
            Ok(700)
        );
        assert_eq!(&payload[..700], expected_top.as_slice());

        let mut released = Vec::new();
        for directory in [tree, subtree] {
            released.extend(allocation_chain_from_disk(&disk, directory.start_cluster));
        }
        for file in [top_file, nested_file, short_file] {
            released.extend(allocation_chain_from_disk(&disk, file.start_cluster));
        }
        assert_eq!(released.len(), 6);
        assert_eq!(
            released
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            6
        );

        let before_nonempty_rmdir = disk.sectors.clone();
        assert_eq!(
            volume.remove_directory(&mut disk, "Tree😀"),
            Err(Error::DirectoryNotEmpty)
        );
        assert_eq!(disk.sectors, before_nonempty_rmdir);

        let lowest_released = *released.iter().min().unwrap();
        volume.remove_tree(&mut disk, "Tree😀").unwrap();
        for path in [
            "Tree😀",
            "Tree😀/文档😀.TXT",
            "Tree😀/子目录",
            "Tree😀/子目录/NOTE.TXT",
            "Tree😀/子目录/A.TXT",
        ] {
            assert_eq!(volume.stat_path(&mut disk, path), Err(Error::FileNotFound));
        }
        assert!(volume.stat_path(&mut disk, "FILE~1.TXT").is_ok());
        assert!(volume.stat_path(&mut disk, "NESTED~1").is_ok());
        for cluster in &released {
            for copy in 0..FAT_COUNT {
                assert_eq!(
                    fat_entry_from_disk(&disk, 0, copy, *cluster) & FAT32_ENTRY_MASK,
                    0,
                    "cluster {cluster} must be free in FAT copy {copy}"
                );
            }
        }
        let (free_count, first_free) = free_cluster_summary(&disk);
        for lba in [1, 7] {
            let fsinfo = disk.sectors[&lba];
            assert_eq!(read_u32(&fsinfo, 488), free_count);
            assert_eq!(read_u32(&fsinfo, 492), first_free);
        }

        volume.create_directories(&mut disk, "REUSE😀").unwrap();
        let reuse = volume.resolve_path(&mut disk, "REUSE😀").unwrap();
        assert_eq!(reuse.start_cluster, lowest_released);
        volume.create_file(&mut disk, "REUSE😀/NEW.TXT").unwrap();
        assert_eq!(
            volume.write_file_at(&mut disk, "REUSE😀/NEW.TXT", 0, b"new"),
            Ok(3)
        );
        let mut output = [0xa5; 32];
        assert_eq!(
            volume.read_file(&mut disk, "REUSE😀/NEW.TXT", &mut output),
            Ok(3)
        );
        assert_eq!(&output[..3], b"new");
        assert_eq!(&output[3..], &[0xa5; 29]);

        volume.create_directories(&mut disk, "Empty😀").unwrap();
        volume.remove_tree(&mut disk, "Empty😀").unwrap();
        assert_eq!(
            volume.stat_path(&mut disk, "Empty😀"),
            Err(Error::FileNotFound)
        );
    }

    #[test]
    fn remove_tree_refuses_root_dot_file_readonly_and_reserved_attribute_targets() {
        let mut disk = remove_tree_fixture();
        let volume = Volume::mount(&mut disk).unwrap();
        volume.create_directories(&mut disk, "LOCKED").unwrap();
        let locked = volume.resolve_path(&mut disk, "LOCKED").unwrap();
        let offset = usize::from(locked.directory_offset);
        let mut parent = disk.sectors[&locked.directory_lba];
        parent[offset + 11] |= 0x01;
        disk.sectors.insert(locked.directory_lba, parent);
        let original = disk.sectors.clone();

        for path in ["", "/", ".", "..", "Tree😀/.", "Tree😀/.."] {
            assert_eq!(
                volume.remove_tree(&mut disk, path),
                Err(Error::InvalidPath),
                "path {path:?} must not name a removable directory"
            );
        }
        assert_eq!(
            volume.remove_tree(&mut disk, "FILE~1.TXT"),
            Err(Error::NotDirectory)
        );
        assert_eq!(
            volume.remove_tree(&mut disk, "LOCKED"),
            Err(Error::ReadOnly)
        );
        assert_eq!(disk.sectors, original);
        let mut parent = disk.sectors[&locked.directory_lba];
        parent[offset + 11] &= !0x01;
        parent[offset + 11] |= 0x80;
        disk.sectors.insert(locked.directory_lba, parent);
        let reserved_attribute_image = disk.sectors.clone();
        assert_eq!(
            volume.remove_tree(&mut disk, "LOCKED"),
            Err(Error::UnsupportedOperation)
        );
        assert_eq!(disk.sectors, reserved_attribute_image);
    }

    #[test]
    fn remove_tree_rejects_malformed_vfat_loops_mirrors_and_crosslinks_before_writes() {
        for corruption in [
            "lfn_checksum",
            "dot",
            "directory_loop",
            "file_loop",
            "mirror",
            "internal_crosslink",
            "external_reference",
            "fat_predecessor",
        ] {
            let mut disk = remove_tree_fixture();
            let volume = Volume::mount(&mut disk).unwrap();
            let target = volume.resolve_path(&mut disk, "Tree😀").unwrap();
            let subdirectory = volume.resolve_path(&mut disk, "Tree😀/子目录").unwrap();
            let top_file = volume.resolve_path(&mut disk, "Tree😀/文档😀.TXT").unwrap();
            let nested_short_file = volume
                .resolve_path(&mut disk, "Tree😀/子目录/A.TXT")
                .unwrap();
            let expected = match corruption {
                "lfn_checksum" => {
                    let lfn_offset = usize::from(top_file.directory_offset) - 32;
                    let mut sector = disk.sectors[&top_file.directory_lba];
                    sector[lfn_offset + 13] ^= 1;
                    disk.sectors.insert(top_file.directory_lba, sector);
                    Error::UnsupportedOperation
                }
                "dot" => {
                    let lba = DATA_START + target.start_cluster - 2;
                    let mut sector = disk.sectors[&lba];
                    sector[26..28].copy_from_slice(&0u16.to_le_bytes());
                    disk.sectors.insert(lba, sector);
                    Error::UnsupportedOperation
                }
                "directory_loop" => {
                    set_fat_entry(
                        &mut disk,
                        0,
                        subdirectory.start_cluster,
                        subdirectory.start_cluster,
                    );
                    Error::ClusterLoop
                }
                "file_loop" => {
                    let chain = allocation_chain_from_disk(&disk, top_file.start_cluster);
                    assert_eq!(chain.len(), 2);
                    set_fat_entry(&mut disk, 0, chain[1], chain[0]);
                    Error::ClusterLoop
                }
                "mirror" => {
                    set_fat_entry_copy(
                        &mut disk,
                        0,
                        1,
                        subdirectory.start_cluster,
                        subdirectory.start_cluster + 1,
                    );
                    Error::InvalidFatTable
                }
                "internal_crosslink" => {
                    let mut sector = disk.sectors[&nested_short_file.directory_lba];
                    let offset = usize::from(nested_short_file.directory_offset);
                    sector[offset + 20..offset + 22]
                        .copy_from_slice(&((top_file.start_cluster >> 16) as u16).to_le_bytes());
                    sector[offset + 26..offset + 28]
                        .copy_from_slice(&(top_file.start_cluster as u16).to_le_bytes());
                    disk.sectors.insert(nested_short_file.directory_lba, sector);
                    Error::CrossLinked
                }
                "external_reference" => {
                    let lba = DATA_START + ROOT_CLUSTER - 2;
                    let mut sector = disk.sectors[&lba];
                    sector[32 + 20..32 + 22]
                        .copy_from_slice(&((top_file.start_cluster >> 16) as u16).to_le_bytes());
                    sector[32 + 26..32 + 28]
                        .copy_from_slice(&(top_file.start_cluster as u16).to_le_bytes());
                    disk.sectors.insert(lba, sector);
                    Error::CrossLinked
                }
                "fat_predecessor" => {
                    set_fat_entry(&mut disk, 0, 13, target.start_cluster);
                    Error::CrossLinked
                }
                _ => unreachable!(),
            };
            let original = disk.sectors.clone();
            assert_eq!(
                volume.remove_tree(&mut disk, "Tree😀"),
                Err(expected),
                "unexpected result for {corruption}"
            );
            assert_eq!(
                disk.sectors, original,
                "{corruption} rejection wrote metadata"
            );
        }
    }

    #[test]
    fn remove_tree_enforces_node_depth_and_total_cluster_bounds_without_writes() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        let root_lba = DATA_START + ROOT_CLUSTER - 2;
        let mut root = disk.sectors[&root_lba];
        root[96..128].copy_from_slice(&dir_entry(b"DEEP       ", 0x10, 20, 0));
        disk.sectors.insert(root_lba, root);
        for index in 0..18u32 {
            let cluster = 20 + index;
            set_fat_entry(&mut disk, 0, cluster, FAT32_ENTRY_MASK);
            set_cluster_entry(
                &mut disk,
                cluster,
                1,
                0,
                &dir_entry(b".          ", 0x10, cluster, 0),
            );
            set_cluster_entry(
                &mut disk,
                cluster,
                1,
                1,
                &dir_entry(
                    b"..         ",
                    0x10,
                    if index == 0 { 0 } else { cluster - 1 },
                    0,
                ),
            );
            if index != 17 {
                let name = format!("D{:07}", index);
                let mut alias = [b' '; 11];
                alias[..8].copy_from_slice(name.as_bytes());
                set_cluster_entry(
                    &mut disk,
                    cluster,
                    1,
                    2,
                    &dir_entry(&alias, 0x10, cluster + 1, 0),
                );
            }
        }
        let original = disk.sectors.clone();
        let volume = Volume::mount(&mut disk).unwrap();
        assert_eq!(
            volume.remove_tree(&mut disk, "DEEP"),
            Err(Error::DirectoryTooLarge),
            "depth beyond 16 must be rejected"
        );
        assert_eq!(disk.sectors, original);

        let mut disk = disk_with_sectors_per_cluster(16);
        let root_lba = DATA_START + ROOT_CLUSTER - 2;
        let mut root = disk.sectors[&root_lba];
        root[96..128].copy_from_slice(&dir_entry(b"TREE       ", 0x10, 20, 0));
        disk.sectors.insert(root_lba, root);
        set_fat_entry(&mut disk, 0, 20, 21);
        set_fat_entry(&mut disk, 0, 21, FAT32_ENTRY_MASK);
        set_cluster_entry(
            &mut disk,
            20,
            16,
            0,
            &dir_entry(b".          ", 0x10, 20, 0),
        );
        set_cluster_entry(&mut disk, 20, 16, 1, &dir_entry(b"..         ", 0x10, 0, 0));
        for child in 0..256usize {
            let (cluster, ordinal) = if child < 254 {
                (20, child + 2)
            } else {
                (21, child - 254)
            };
            let base = format!("F{:07}", child);
            let mut alias = [b' '; 11];
            alias[..8].copy_from_slice(base.as_bytes());
            alias[8..].copy_from_slice(b"TXT");
            set_cluster_entry(
                &mut disk,
                cluster,
                16,
                ordinal,
                &dir_entry(&alias, 0x20, 0, 0),
            );
        }
        let original = disk.sectors.clone();
        let volume = Volume::mount(&mut disk).unwrap();
        assert_eq!(
            volume.remove_tree(&mut disk, "TREE"),
            Err(Error::DirectoryTooLarge),
            "more than 256 nodes must be rejected"
        );
        assert_eq!(disk.sectors, original);

        let mut disk = format_disk(0, TOTAL_SECTORS);
        let root_lba = DATA_START + ROOT_CLUSTER - 2;
        let mut root = disk.sectors[&root_lba];
        root[96..128].copy_from_slice(&dir_entry(b"TREE       ", 0x10, 20, 0));
        disk.sectors.insert(root_lba, root);
        for cluster in 20..=275u32 {
            set_fat_entry(
                &mut disk,
                0,
                cluster,
                if cluster == 275 {
                    FAT32_ENTRY_MASK
                } else {
                    cluster + 1
                },
            );
        }
        for cluster in 276..=531u32 {
            set_fat_entry(
                &mut disk,
                0,
                cluster,
                if cluster == 531 {
                    FAT32_ENTRY_MASK
                } else {
                    cluster + 1
                },
            );
        }
        set_fat_entry(&mut disk, 0, 532, FAT32_ENTRY_MASK);
        set_cluster_entry(&mut disk, 20, 1, 0, &dir_entry(b".          ", 0x10, 20, 0));
        set_cluster_entry(&mut disk, 20, 1, 1, &dir_entry(b"..         ", 0x10, 0, 0));
        set_cluster_entry(
            &mut disk,
            20,
            1,
            2,
            &dir_entry(b"SUB        ", 0x10, 276, 0),
        );
        set_cluster_entry(
            &mut disk,
            276,
            1,
            0,
            &dir_entry(b".          ", 0x10, 276, 0),
        );
        set_cluster_entry(
            &mut disk,
            276,
            1,
            1,
            &dir_entry(b"..         ", 0x10, 20, 0),
        );
        set_cluster_entry(
            &mut disk,
            276,
            1,
            2,
            &dir_entry(b"FILE    BIN", 0x20, 532, 1),
        );
        let original = disk.sectors.clone();
        let volume = Volume::mount(&mut disk).unwrap();
        assert_eq!(
            volume.remove_tree(&mut disk, "TREE"),
            Err(Error::DirectoryTooLarge),
            "513 owned clusters must be rejected"
        );
        assert_eq!(disk.sectors, original);
    }

    #[test]
    fn remove_tree_rolls_back_every_mutation_write_before_and_after_and_fails_closed() {
        let base = remove_tree_fixture();
        let original = base.sectors.clone();
        let mut lookup_disk = base.clone();
        let lookup_volume = Volume::mount(&mut lookup_disk).unwrap();
        let target = lookup_volume
            .resolve_path(&mut lookup_disk, "Tree😀")
            .unwrap();
        let long_name_offset = usize::from(target.directory_offset) - 32;
        let short_name_offset = usize::from(target.directory_offset);
        let mut successful = FaultDisk::new(base.clone());
        let volume = Volume::mount(&mut successful).unwrap();
        volume.remove_tree(&mut successful, "Tree😀").unwrap();
        let write_count = successful.writes;
        assert!(write_count >= 15 && write_count < 64);

        for after in [false, true] {
            for failure in 1..=write_count {
                let mut fault = FaultDisk::new(base.clone());
                if after {
                    fault.fail_after(&[failure]);
                } else {
                    fault.fail_before(&[failure]);
                }
                let volume = Volume::mount(&mut fault).unwrap();
                assert!(
                    volume.remove_tree(&mut fault, "Tree😀").is_err(),
                    "write {failure} should fail (after={after})"
                );
                assert_eq!(
                    fault.inner.sectors, original,
                    "remove-tree rollback failed for write {failure} (after={after})"
                );
                assert!(volume
                    .stat_path(&mut fault, "Tree😀/子目录/NOTE.TXT")
                    .is_ok());
            }
        }

        let mut fault = FaultDisk::new(base);
        fault.fail_after(&[2]);
        fault.fail_before(&(3..=63).collect::<Vec<_>>());
        let volume = Volume::mount(&mut fault).unwrap();
        assert_eq!(
            volume.remove_tree(&mut fault, "Tree😀"),
            Err(Error::PartialCopy)
        );
        assert_eq!(
            volume.stat_path(&mut fault, "Tree😀"),
            Err(Error::FileNotFound),
            "the root name must stay hidden when rollback cannot be verified"
        );
        let root = fault.inner.sectors[&(DATA_START + ROOT_CLUSTER - 2)];
        assert_eq!(
            root[long_name_offset], 0xe5,
            "the tree's VFAT name remains hidden"
        );
        assert_eq!(
            root[short_name_offset], 0xe5,
            "the tree's short alias remains hidden"
        );
    }

    fn rename_fixture() -> SparseDisk {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        let volume = Volume::mount(&mut disk).unwrap();
        volume.create_directories(&mut disk, "SRC/CHILD").unwrap();
        volume.create_directories(&mut disk, "DST").unwrap();
        volume
            .create_file(&mut disk, "SRC/Long Source 😀.TXT")
            .unwrap();
        assert_eq!(
            volume.write_file_at(&mut disk, "SRC/Long Source 😀.TXT", 0, b"long-source-data"),
            Ok(16)
        );
        volume.create_file(&mut disk, "SRC/SHORT.TXT").unwrap();
        assert_eq!(
            volume.write_file_at(&mut disk, "SRC/SHORT.TXT", 0, b"short-source"),
            Ok(12)
        );
        volume.create_file(&mut disk, "SRC/Long Name.txt").unwrap();
        assert_eq!(
            volume.write_file_at(&mut disk, "SRC/Long Name.txt", 0, b"alias-source"),
            Ok(12)
        );
        volume.create_file(&mut disk, "DST/TAKEN.BIN").unwrap();
        volume.create_file(&mut disk, "DST/LONGNA~1.TXT").unwrap();
        volume.create_file(&mut disk, "SRC/CHILD/KEEP.TXT").unwrap();
        assert_eq!(
            volume.write_file_at(&mut disk, "SRC/CHILD/KEEP.TXT", 0, b"directory-data"),
            Ok(14)
        );
        disk
    }

    fn rename_full_directory_fixture() -> SparseDisk {
        let mut disk = rename_fixture();
        let volume = Volume::mount(&mut disk).unwrap();
        assert_eq!(volume.sectors_per_cluster, 1);
        volume
            .create_file(&mut disk, "DST/Long Source.txt")
            .unwrap();
        for path in [
            "DST/FILL00.TXT",
            "DST/FILL01.TXT",
            "DST/FILL02.TXT",
            "DST/FILL03.TXT",
            "DST/FILL04.TXT",
            "DST/FILL05.TXT",
            "DST/FILL06.TXT",
            "DST/FILL07.TXT",
            "DST/FILL08.TXT",
        ] {
            volume.create_file(&mut disk, path).unwrap();
        }
        let directory = volume.resolve_path(&mut disk, "DST").unwrap();
        let lba = DATA_START + directory.start_cluster - 2;
        let sector = disk.sectors[&lba];
        assert!(
            (0..SECTOR_SIZE)
                .step_by(32)
                .all(|offset| sector[offset] != 0 && sector[offset] != 0xe5),
            "the full-directory fixture must occupy all 16 directory slots"
        );
        disk
    }

    #[test]
    fn rename_moves_lfn_and_83_files_without_replacing_or_changing_data_clusters() {
        let mut disk = rename_fixture();
        let volume = Volume::mount(&mut disk).unwrap();
        let fat_start = RESERVED;
        let fat_end = RESERVED + FAT_COUNT * FAT_SECTORS;
        let fat_before = disk
            .sectors
            .iter()
            .filter(|(lba, _)| **lba >= fat_start && **lba < fat_end)
            .map(|(lba, sector)| (*lba, *sector))
            .collect::<Vec<_>>();
        let long_cluster = volume
            .resolve_path(&mut disk, "SRC/Long Source 😀.TXT")
            .unwrap()
            .start_cluster;
        let short_cluster = volume
            .resolve_path(&mut disk, "SRC/SHORT.TXT")
            .unwrap()
            .start_cluster;
        let long_data = disk.sectors[&(DATA_START + long_cluster - 2)];
        let short_data = disk.sectors[&(DATA_START + short_cluster - 2)];

        volume
            .rename_path(&mut disk, "SRC/Long Source 😀.TXT", "DST/MOVED.BIN")
            .unwrap();
        assert_eq!(
            volume.stat_path(&mut disk, "SRC/Long Source 😀.TXT"),
            Err(Error::FileNotFound)
        );
        let moved_long = volume.resolve_path(&mut disk, "DST/MOVED.BIN").unwrap();
        assert_eq!(moved_long.start_cluster, long_cluster);
        let mut long_readback = [0u8; 16];
        assert_eq!(
            volume.read_file_at(&mut disk, "DST/MOVED.BIN", 0, &mut long_readback),
            Ok(16)
        );
        assert_eq!(&long_readback, b"long-source-data");

        volume
            .rename_path(&mut disk, "SRC/SHORT.TXT", "DST/新名字😀.TXT")
            .unwrap();
        assert_eq!(
            volume.stat_path(&mut disk, "SRC/SHORT.TXT"),
            Err(Error::FileNotFound)
        );
        let moved_short = volume.resolve_path(&mut disk, "DST/新名字😀.TXT").unwrap();
        assert_eq!(moved_short.start_cluster, short_cluster);
        let mut short_readback = [0u8; 12];
        assert_eq!(
            volume.read_file_at(&mut disk, "DST/新名字😀.TXT", 0, &mut short_readback),
            Ok(12)
        );
        assert_eq!(&short_readback, b"short-source");

        assert_eq!(
            volume.rename_path(&mut disk, "SRC/Long Name.txt", "DST/TAKEN.BIN"),
            Err(Error::FileExists),
            "an existing destination must never be replaced"
        );
        assert!(volume.stat_path(&mut disk, "SRC/Long Name.txt").is_ok());
        volume
            .rename_path(&mut disk, "SRC/Long Name.txt", "DST/Long Name.txt")
            .unwrap();
        assert!(volume.stat_path(&mut disk, "DST/LONGNA~1.TXT").is_ok());
        assert!(volume.stat_path(&mut disk, "DST/LONGNA~2.TXT").is_ok());
        assert_eq!(
            volume
                .resolve_path(&mut disk, "DST/LONGNA~2.TXT")
                .unwrap()
                .short_name,
            *b"LONGNA~2TXT",
            "the generated short alias must skip an occupied ~1 alias"
        );

        let mut alias_readback = [0u8; 12];
        assert_eq!(
            volume.read_file_at(&mut disk, "DST/Long Name.txt", 0, &mut alias_readback),
            Ok(12)
        );
        assert_eq!(&alias_readback, b"alias-source");
        volume
            .rename_path(&mut disk, "DST/Long Name.txt", "DST/LONG NAME.TXT")
            .unwrap();
        let recased = volume.resolve_path(&mut disk, "DST/LONG NAME.TXT").unwrap();
        let mut state = LfnState::EMPTY;
        let lfn_offset = usize::from(recased.directory_offset) - 32;
        state.push(&disk.sectors[&recased.directory_lba][lfn_offset..lfn_offset + 32]);
        let (stored_name, stored_length) = state.decode(&recased.short_name).unwrap();
        assert_eq!(&stored_name[..stored_length], b"LONG NAME.TXT");
        let fat_after = disk
            .sectors
            .iter()
            .filter(|(lba, _)| **lba >= fat_start && **lba < fat_end)
            .map(|(lba, sector)| (*lba, *sector))
            .collect::<Vec<_>>();
        assert_eq!(
            fat_after, fat_before,
            "rename must not alter FAT allocations"
        );
        assert_eq!(disk.sectors[&(DATA_START + long_cluster - 2)], long_data);
        assert_eq!(disk.sectors[&(DATA_START + short_cluster - 2)], short_data);
    }

    #[test]
    fn rename_reuses_full_parent_source_slots_and_rolls_back_faults() {
        let base = rename_full_directory_fixture();
        let original = base.sectors.clone();
        let cases = [
            ("DST/TAKEN.BIN", "DST/RENAMED.BIN"),
            ("DST/Long Source.txt", "DST/New Name.txt"),
        ];
        for (old_path, new_path) in cases {
            let mut successful = FaultDisk::new(base.clone());
            let volume = Volume::mount(&mut successful).unwrap();
            volume
                .rename_path(&mut successful, old_path, new_path)
                .unwrap();
            assert_eq!(
                volume.stat_path(&mut successful, old_path),
                Err(Error::FileNotFound)
            );
            assert!(volume.stat_path(&mut successful, new_path).is_ok());
            for path in [
                "DST/FILL00.TXT",
                "DST/FILL01.TXT",
                "DST/FILL02.TXT",
                "DST/FILL03.TXT",
                "DST/FILL04.TXT",
                "DST/FILL05.TXT",
                "DST/FILL06.TXT",
                "DST/FILL07.TXT",
                "DST/FILL08.TXT",
            ] {
                assert!(volume.stat_path(&mut successful, path).is_ok());
            }
            let write_count = successful.writes;
            assert!(write_count > 0 && write_count < 16);

            for after in [false, true] {
                for failure in 1..=write_count {
                    let mut fault = FaultDisk::new(base.clone());
                    if after {
                        fault.fail_after(&[failure]);
                    } else {
                        fault.fail_before(&[failure]);
                    }
                    let volume = Volume::mount(&mut fault).unwrap();
                    assert!(
                        volume.rename_path(&mut fault, old_path, new_path).is_err(),
                        "write {failure} should fail (after={after}) for {old_path}"
                    );
                    assert_eq!(fault.inner.sectors, original);
                    assert!(volume.stat_path(&mut fault, old_path).is_ok());
                    assert_eq!(
                        volume.stat_path(&mut fault, new_path),
                        Err(Error::FileNotFound)
                    );
                }
            }
        }

        let mut fault = FaultDisk::new(base);
        fault.fail_after(&[1]);
        fault.fail_before(&[2]);
        let volume = Volume::mount(&mut fault).unwrap();
        assert_eq!(
            volume.rename_path(&mut fault, "DST/TAKEN.BIN", "DST/RENAMED.BIN"),
            Err(Error::PartialCopy)
        );
        assert_eq!(
            volume.stat_path(&mut fault, "DST/TAKEN.BIN"),
            Err(Error::FileNotFound)
        );
        assert_eq!(
            volume.stat_path(&mut fault, "DST/RENAMED.BIN"),
            Err(Error::FileNotFound)
        );
    }

    #[test]
    fn rename_moves_directories_updates_dotdot_and_rejects_cycles_root_and_dots() {
        let mut disk = rename_fixture();
        let volume = Volume::mount(&mut disk).unwrap();
        let source = volume.resolve_path(&mut disk, "SRC/CHILD").unwrap();
        let destination_parent = volume.resolve_path(&mut disk, "DST").unwrap();
        volume
            .rename_path(&mut disk, "SRC/CHILD", "DST/Child Moved😀")
            .unwrap();
        assert_eq!(
            volume.stat_path(&mut disk, "SRC/CHILD"),
            Err(Error::FileNotFound)
        );
        let moved = volume.resolve_path(&mut disk, "DST/Child Moved😀").unwrap();
        assert_eq!(moved.start_cluster, source.start_cluster);
        let mut moved_lfn = LfnState::EMPTY;
        let moved_lfn_offset = usize::from(moved.directory_offset) - 32;
        moved_lfn
            .push(&disk.sectors[&moved.directory_lba][moved_lfn_offset..moved_lfn_offset + 32]);
        let (stored_moved_name, stored_moved_length) = moved_lfn.decode(&moved.short_name).unwrap();
        assert_eq!(
            &stored_moved_name[..stored_moved_length],
            "Child Moved😀".as_bytes(),
            "rename must preserve the requested LFN display case"
        );
        let dotdot_lba = DATA_START + source.start_cluster - 2;
        let dotdot = disk.sectors[&dotdot_lba];
        let dotdot_cluster =
            (u32::from(read_u16(&dotdot, 52)) << 16) | u32::from(read_u16(&dotdot, 58));
        assert_eq!(dotdot_cluster, destination_parent.start_cluster);
        let mut payload = [0u8; 14];
        assert_eq!(
            volume.read_file_at(&mut disk, "DST/Child Moved😀/KEEP.TXT", 0, &mut payload,),
            Ok(14)
        );
        assert_eq!(&payload, b"directory-data");
        let cwd = "DST/Child Moved😀";
        let (old_bytes, old_length) = super::super::normalize_path("KEEP.TXT", cwd).unwrap();
        let (new_bytes, new_length) =
            super::super::normalize_path("../Child Moved😀/MOVED.BIN", cwd).unwrap();
        let old_relative = core::str::from_utf8(&old_bytes[..old_length]).unwrap();
        let new_relative = core::str::from_utf8(&new_bytes[..new_length]).unwrap();
        assert_eq!(old_relative, "DST/Child Moved😀/KEEP.TXT");
        assert_eq!(new_relative, "DST/Child Moved😀/MOVED.BIN");
        volume
            .rename_path(&mut disk, old_relative, new_relative)
            .unwrap();
        assert_eq!(
            volume.stat_path(&mut disk, "DST/Child Moved😀/KEEP.TXT"),
            Err(Error::FileNotFound)
        );
        assert!(volume
            .stat_path(&mut disk, "DST/Child Moved😀/MOVED.BIN")
            .is_ok());

        volume
            .create_directories(&mut disk, "DST/Child Moved😀/SUB")
            .unwrap();
        assert_eq!(
            volume.rename_path(&mut disk, "DST", "DST/Child Moved😀/SUB/NESTED",),
            Err(Error::DirectoryCycle)
        );
        assert_eq!(
            volume.rename_path(&mut disk, "", "DST/ROOT"),
            Err(Error::InvalidPath)
        );
        assert_eq!(
            volume.rename_path(&mut disk, "DST/Child Moved😀/..", "DST/ROOT"),
            Err(Error::InvalidPath)
        );
        assert!(volume.stat_path(&mut disk, "DST").is_ok());
    }

    #[test]
    fn rename_rejects_malformed_parent_and_cross_linked_directory_before_writes() {
        let mut malformed = rename_fixture();
        let volume = Volume::mount(&mut malformed).unwrap();
        let destination = volume.resolve_path(&mut malformed, "DST").unwrap();
        let destination_lba = DATA_START + destination.start_cluster - 2;
        let mut sector = malformed.sectors[&destination_lba];
        sector[64..96].copy_from_slice(&lfn_entry("orphan.txt", b"ORPHAN~1TXT"));
        malformed.sectors.insert(destination_lba, sector);
        let original = malformed.sectors.clone();
        assert_eq!(
            volume.rename_path(&mut malformed, "SRC/Long Source 😀.TXT", "DST/New Name.txt",),
            Err(Error::UnsupportedOperation),
            "an unterminated LFN in the final parent must fail closed"
        );
        assert_eq!(malformed.sectors, original);

        let mut cross_linked = rename_fixture();
        let volume = Volume::mount(&mut cross_linked).unwrap();
        volume.create_directories(&mut cross_linked, "DUP").unwrap();
        let source = volume.resolve_path(&mut cross_linked, "SRC/CHILD").unwrap();
        let duplicate = volume.resolve_path(&mut cross_linked, "DUP").unwrap();
        let mut root = cross_linked.sectors[&duplicate.directory_lba];
        let offset = usize::from(duplicate.directory_offset);
        root[offset + 20..offset + 22]
            .copy_from_slice(&((source.start_cluster >> 16) as u16).to_le_bytes());
        root[offset + 26..offset + 28]
            .copy_from_slice(&(source.start_cluster as u16).to_le_bytes());
        cross_linked.sectors.insert(duplicate.directory_lba, root);
        let original = cross_linked.sectors.clone();
        assert_eq!(
            volume.rename_path(&mut cross_linked, "SRC/CHILD", "DST/MOVED"),
            Err(Error::CrossLinked),
            "a directory cluster referenced by another root entry must be rejected"
        );
        assert_eq!(cross_linked.sectors, original);
    }

    #[test]
    fn rename_rolls_back_every_directory_and_dotdot_write_and_hides_names_if_unverified() {
        let base = rename_fixture();
        let original = base.sectors.clone();
        let mut successful = FaultDisk::new(base.clone());
        let volume = Volume::mount(&mut successful).unwrap();
        volume
            .rename_path(&mut successful, "SRC/CHILD", "DST/Child Moved😀")
            .unwrap();
        let write_count = successful.writes;
        assert!(write_count >= 4 && write_count < 16);

        for after in [false, true] {
            for failure in 1..=write_count {
                let mut fault = FaultDisk::new(base.clone());
                if after {
                    fault.fail_after(&[failure]);
                } else {
                    fault.fail_before(&[failure]);
                }
                let volume = Volume::mount(&mut fault).unwrap();
                assert!(
                    volume
                        .rename_path(&mut fault, "SRC/CHILD", "DST/Child Moved😀")
                        .is_err(),
                    "write {failure} should fail (after={after})"
                );
                assert_eq!(
                    fault.inner.sectors, original,
                    "rename rollback failed for write {failure} (after={after})"
                );
                assert!(volume.stat_path(&mut fault, "SRC/CHILD/KEEP.TXT").is_ok());
                assert_eq!(
                    volume.stat_path(&mut fault, "DST/Child Moved😀"),
                    Err(Error::FileNotFound)
                );
            }
        }

        let mut fault = FaultDisk::new(base);
        fault.fail_after(&[2]);
        fault.fail_before(&[3]);
        let volume = Volume::mount(&mut fault).unwrap();
        assert_eq!(
            volume.rename_path(&mut fault, "SRC/CHILD", "DST/Child Moved😀"),
            Err(Error::PartialCopy)
        );
        assert_eq!(
            volume.stat_path(&mut fault, "SRC/CHILD"),
            Err(Error::FileNotFound),
            "the old name remains hidden when rollback cannot be verified"
        );
        assert_eq!(
            volume.stat_path(&mut fault, "DST/Child Moved😀"),
            Err(Error::FileNotFound),
            "the new name remains hidden when rollback cannot be verified"
        );
        assert!(volume.stat_path(&mut fault, "SRC/CHILD/KEEP.TXT").is_err());
    }

    #[test]
    fn read_only_mount_rejects_non_fat32_volumes_explicitly() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        let mut boot = disk.sectors[&0];
        boot[17..19].copy_from_slice(&512u16.to_le_bytes());
        disk.sectors.insert(0, boot);
        assert_eq!(Volume::mount(&mut disk), Err(Error::NotFat32));
    }
}
