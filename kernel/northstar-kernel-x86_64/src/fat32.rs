//! Bounded, read-only FAT32 reader with VFAT UTF-16 path lookup.
//!
//! This backend is intentionally separate from the FAT16 writer. It accepts only
//! 512-byte sectors, one superfloppy or one unambiguous FAT32 primary partition,
//! mirrored FATs (or a single FAT), and bounded UTF-8 paths/directories/files.

use super::{
    append_long_entry, append_unicode_long_entry, directory_entry, long_path, read_u16, read_u32,
    short_name, unicode_case_eq, visible_directory_entry, DirectoryEntry, DirectoryPage, Error,
    LfnState, LongDirectoryEntry, LongPathComponent, SectorDevice, UnicodeLongDirectoryEntry,
    MAX_DIRECTORY_ENTRIES, MAX_FILE_BYTES, MAX_FILE_CLUSTERS, SECTOR_SIZE,
};

const FAT32_MIN_CLUSTERS: u32 = 65_525;
const FAT32_EOC_MIN: u32 = 0x0fff_fff8;
const FAT32_BAD_CLUSTER: u32 = 0x0fff_fff7;
const FAT32_RESERVED_MIN: u32 = 0x0fff_fff0;
const FAT32_ENTRY_MASK: u32 = 0x0fff_ffff;
const LBA28_SECTOR_LIMIT: u32 = 1 << 28;
const MBR_PARTITION_TABLE_OFFSET: usize = 446;
const MBR_PARTITION_ENTRY_SIZE: usize = 16;
const MAX_DIRECTORY_CLUSTERS: usize = MAX_DIRECTORY_ENTRIES / (SECTOR_SIZE / 32);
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
}

/// A validated FAT32 volume. It exposes read-only operations only.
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
                Ok(volume) => return Ok(volume),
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
        Self::mount_from_boot(
            device_sectors,
            partition.start_lba,
            partition.sector_count,
            &boot,
        )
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
                });
                let _ = (lba, offset);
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

    #[derive(Default)]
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
        nested[..32].copy_from_slice(&dir_entry(b"CHILD   TXT", 0x20, NESTED_FILE_CLUSTER, 4));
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
    fn read_only_mount_rejects_non_fat32_volumes_explicitly() {
        let mut disk = format_disk(0, TOTAL_SECTORS);
        let mut boot = disk.sectors[&0];
        boot[17..19].copy_from_slice(&512u16.to_le_bytes());
        disk.sectors.insert(0, boot);
        assert_eq!(Volume::mount(&mut disk), Err(Error::NotFat32));
    }
}
