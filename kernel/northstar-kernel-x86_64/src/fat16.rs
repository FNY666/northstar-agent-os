//! A bounded read-only FAT16 superfloppy reader.
//!
//! This intentionally supports only 512-byte sectors, a fixed root directory,
//! and ASCII 8.3 names. It does not parse MBR partitions, subdirectories, LFN,
//! or write any volume data. All calculations are checked against both the
//! BPB-declared volume and the block device's reported capacity.

pub const SECTOR_SIZE: usize = 512;
pub const MAX_FILE_BYTES: usize = 120 * SECTOR_SIZE;
const FAT16_MIN_CLUSTERS: u32 = 4_085;
const FAT16_MAX_CLUSTERS: u32 = 65_524;
const MAX_ROOT_ENTRIES: u16 = 4_096;
const MAX_FILE_CLUSTERS: usize = MAX_FILE_BYTES / SECTOR_SIZE;
const LBA28_SECTOR_LIMIT: u32 = 1 << 28;
const FAT16_EOC_MIN: u16 = 0xfff8;
const FAT16_BAD_CLUSTER: u16 = 0xfff7;
const FAT16_RESERVED_MIN: u16 = 0xfff0;

pub trait SectorDevice {
    type Error;

    fn sector_count(&self) -> u32;
    fn read_sector(&mut self, lba: u32, sector: &mut [u8; SECTOR_SIZE]) -> Result<(), Self::Error>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    Device(E),
    DeviceTooSmall,
    BadBootSector,
    UnsupportedSectorSize,
    InvalidGeometry,
    UnsupportedPartitionedVolume,
    NotFat16,
    VolumeOutOfRange,
    InvalidPath,
    FileNotFound,
    IsDirectory,
    EmptyFile,
    FileTooLarge,
    RootDirectoryTooLarge,
    InvalidStartCluster,
    InvalidFatTable,
    FreeCluster,
    ReservedCluster,
    BadCluster,
    ChainTooShort,
    ClusterOutOfRange,
    ClusterLoop,
}

impl<E> Error<E> {
    #[allow(dead_code)]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Device(_) => "DeviceRead",
            Self::DeviceTooSmall => "DeviceTooSmall",
            Self::BadBootSector => "BadBootSector",
            Self::UnsupportedSectorSize => "UnsupportedSectorSize",
            Self::InvalidGeometry => "InvalidGeometry",
            Self::UnsupportedPartitionedVolume => "UnsupportedPartitionedVolume",
            Self::NotFat16 => "NotFat16",
            Self::VolumeOutOfRange => "VolumeOutOfRange",
            Self::InvalidPath => "InvalidPath",
            Self::FileNotFound => "FileNotFound",
            Self::IsDirectory => "IsDirectory",
            Self::EmptyFile => "EmptyFile",
            Self::FileTooLarge => "FileTooLarge",
            Self::RootDirectoryTooLarge => "RootDirectoryTooLarge",
            Self::InvalidStartCluster => "InvalidStartCluster",
            Self::InvalidFatTable => "InvalidFatTable",
            Self::FreeCluster => "FreeCluster",
            Self::ReservedCluster => "ReservedCluster",
            Self::BadCluster => "BadCluster",
            Self::ChainTooShort => "ChainTooShort",
            Self::ClusterOutOfRange => "ClusterOutOfRange",
            Self::ClusterLoop => "ClusterLoop",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Volume {
    device_sectors: u32,
    total_sectors: u32,
    sectors_per_cluster: u32,
    sectors_per_fat: u32,
    root_entries: u16,
    fat_start: u32,
    root_start: u32,
    root_dir_sectors: u32,
    data_start: u32,
    cluster_count: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct File {
    start_cluster: u16,
    size: u32,
}

impl File {
    pub const fn len(self) -> usize {
        self.size as usize
    }

    pub const fn is_empty(self) -> bool {
        self.size == 0
    }
}

struct ClusterChain {
    clusters: [u16; MAX_FILE_CLUSTERS],
    count: usize,
}

impl ClusterChain {
    const EMPTY: Self = Self {
        clusters: [0; MAX_FILE_CLUSTERS],
        count: 0,
    };
}

impl Volume {
    pub fn mount<D: SectorDevice>(device: &mut D) -> Result<Self, Error<D::Error>> {
        let device_sectors = device.sector_count();
        if device_sectors == 0 {
            return Err(Error::DeviceTooSmall);
        }
        let mut boot = [0u8; SECTOR_SIZE];
        device.read_sector(0, &mut boot).map_err(Error::Device)?;
        if boot[510] != 0x55 || boot[511] != 0xaa {
            return Err(Error::BadBootSector);
        }

        let bytes_per_sector = read_u16(&boot, 11);
        if bytes_per_sector as usize != SECTOR_SIZE {
            return Err(Error::UnsupportedSectorSize);
        }
        let sectors_per_cluster = u32::from(boot[13]);
        if sectors_per_cluster == 0
            || !sectors_per_cluster.is_power_of_two()
            || sectors_per_cluster > 128
        {
            return Err(Error::InvalidGeometry);
        }

        let reserved_sectors = u32::from(read_u16(&boot, 14));
        let fat_count = u32::from(boot[16]);
        let root_entries = read_u16(&boot, 17);
        let total16 = u32::from(read_u16(&boot, 19));
        let sectors_per_fat = u32::from(read_u16(&boot, 22));
        let hidden_sectors = read_u32(&boot, 28);
        let total32 = read_u32(&boot, 32);

        if hidden_sectors != 0 {
            return Err(Error::UnsupportedPartitionedVolume);
        }
        if reserved_sectors == 0
            || !(1..=2).contains(&fat_count)
            || root_entries == 0
            || root_entries > MAX_ROOT_ENTRIES
            || sectors_per_fat == 0
            || (total16 != 0 && total32 != 0)
        {
            return Err(Error::InvalidGeometry);
        }
        let total_sectors = if total16 != 0 { total16 } else { total32 };
        if total_sectors == 0 || total_sectors > LBA28_SECTOR_LIMIT {
            return Err(Error::InvalidGeometry);
        }
        if total_sectors > device_sectors {
            return Err(Error::VolumeOutOfRange);
        }

        let root_bytes = u32::from(root_entries)
            .checked_mul(32)
            .ok_or(Error::InvalidGeometry)?;
        let root_dir_sectors = root_bytes
            .checked_add(SECTOR_SIZE as u32 - 1)
            .ok_or(Error::InvalidGeometry)?
            / SECTOR_SIZE as u32;
        let fat_area_sectors = fat_count
            .checked_mul(sectors_per_fat)
            .ok_or(Error::InvalidGeometry)?;
        let root_start = reserved_sectors
            .checked_add(fat_area_sectors)
            .ok_or(Error::InvalidGeometry)?;
        let data_start = root_start
            .checked_add(root_dir_sectors)
            .ok_or(Error::InvalidGeometry)?;
        if data_start >= total_sectors {
            return Err(Error::InvalidGeometry);
        }
        let data_sectors = total_sectors - data_start;
        let cluster_count = data_sectors / sectors_per_cluster;
        if !(FAT16_MIN_CLUSTERS..=FAT16_MAX_CLUSTERS).contains(&cluster_count) {
            return Err(Error::NotFat16);
        }
        let fat_bytes = sectors_per_fat
            .checked_mul(SECTOR_SIZE as u32)
            .ok_or(Error::InvalidGeometry)?;
        let fat_entries = fat_bytes / 2;
        if fat_entries < cluster_count.checked_add(2).ok_or(Error::InvalidGeometry)? {
            return Err(Error::InvalidFatTable);
        }
        let volume = Self {
            device_sectors,
            total_sectors,
            sectors_per_cluster,
            sectors_per_fat,
            root_entries,
            fat_start: reserved_sectors,
            root_start,
            root_dir_sectors,
            data_start,
            cluster_count,
        };
        // Ensure the final metadata sector is inside both the volume and disk.
        volume.check_lba(device_sectors, data_start - 1)?;
        Ok(volume)
    }

    /// Read an ASCII 8.3 file from the fixed root directory into caller storage.
    /// The output is not modified until the complete FAT chain is validated.
    pub fn read_file<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
        output: &mut [u8],
    ) -> Result<usize, Error<D::Error>> {
        let short_name = short_name(path)?;
        let (start_cluster, file_size) = self.find_root_file(device, &short_name)?;
        if file_size == 0 {
            return Err(Error::EmptyFile);
        }
        let file_len = usize::try_from(file_size).map_err(|_| Error::FileTooLarge)?;
        if file_len > output.len() || file_len > MAX_FILE_BYTES {
            return Err(Error::FileTooLarge);
        }
        if start_cluster < 2 || u32::from(start_cluster) > self.cluster_count + 1 {
            return Err(Error::InvalidStartCluster);
        }

        let cluster_bytes = self
            .sectors_per_cluster
            .checked_mul(SECTOR_SIZE as u32)
            .ok_or(Error::InvalidGeometry)?;
        let needed_clusters_u32 = file_size
            .checked_add(cluster_bytes - 1)
            .ok_or(Error::FileTooLarge)?
            / cluster_bytes;
        let needed_clusters =
            usize::try_from(needed_clusters_u32).map_err(|_| Error::FileTooLarge)?;
        if needed_clusters == 0 || needed_clusters > MAX_FILE_CLUSTERS {
            return Err(Error::FileTooLarge);
        }

        let mut chain = [0u16; MAX_FILE_CLUSTERS];
        let max_cluster = self.cluster_count + 1;
        let mut current = start_cluster;
        for index in 0..needed_clusters {
            let current_u32 = u32::from(current);
            if current < 2 || current_u32 > max_cluster {
                return Err(Error::ClusterOutOfRange);
            }
            if chain[..index].contains(&current) {
                return Err(Error::ClusterLoop);
            }
            chain[index] = current;
            let next = self.fat_entry(device, current)?;
            if index + 1 < needed_clusters {
                self.validate_next_cluster(next, max_cluster, &chain[..=index])?;
                current = next;
            } else {
                self.validate_final_cluster(next, max_cluster, &chain[..=index])?;
            }
        }

        let mut remaining = file_len;
        let mut written = 0usize;
        let mut sector = [0u8; SECTOR_SIZE];
        for &cluster in &chain[..needed_clusters] {
            let cluster_index = u32::from(cluster) - 2;
            let cluster_lba = self
                .data_start
                .checked_add(
                    cluster_index
                        .checked_mul(self.sectors_per_cluster)
                        .ok_or(Error::InvalidGeometry)?,
                )
                .ok_or(Error::InvalidGeometry)?;
            for sector_in_cluster in 0..self.sectors_per_cluster {
                if remaining == 0 {
                    break;
                }
                let lba = cluster_lba
                    .checked_add(sector_in_cluster)
                    .ok_or(Error::InvalidGeometry)?;
                self.read_checked(device, lba, &mut sector)?;
                let amount = core::cmp::min(remaining, SECTOR_SIZE);
                output[written..written + amount].copy_from_slice(&sector[..amount]);
                written += amount;
                remaining -= amount;
            }
            if remaining == 0 {
                break;
            }
        }
        if remaining != 0 {
            return Err(Error::ChainTooShort);
        }
        Ok(written)
    }

    /// Open and validate a fixed-root 8.3 file, including its complete FAT chain.
    pub fn open_file<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<File, Error<D::Error>> {
        let short_name = short_name(path)?;
        let (start_cluster, size) = self.find_root_file(device, &short_name)?;
        let file = File {
            start_cluster,
            size,
        };
        let _ = self.validate_file_chain(device, file)?;
        Ok(file)
    }

    /// Read a checked byte range from an already opened file.
    ///
    /// The complete cluster chain is checked before any output bytes are changed.
    pub fn read_file_at<D: SectorDevice>(
        &self,
        device: &mut D,
        file: File,
        offset: usize,
        output: &mut [u8],
    ) -> Result<usize, Error<D::Error>> {
        let chain = self.validate_file_chain(device, file)?;
        let file_len = file.len();
        if offset >= file_len || output.is_empty() {
            return Ok(0);
        }

        let amount = core::cmp::min(output.len(), file_len - offset);
        let cluster_bytes = self
            .sectors_per_cluster
            .checked_mul(SECTOR_SIZE as u32)
            .ok_or(Error::InvalidGeometry)? as usize;
        let mut written = 0usize;
        let mut sector = [0u8; SECTOR_SIZE];
        for (cluster_index, &cluster) in chain.clusters[..chain.count].iter().enumerate() {
            let cluster_start = cluster_index
                .checked_mul(cluster_bytes)
                .ok_or(Error::InvalidGeometry)?;
            let cluster_end = cluster_start
                .checked_add(cluster_bytes)
                .ok_or(Error::InvalidGeometry)?;
            if cluster_end <= offset || cluster_start >= offset + amount {
                continue;
            }
            let data_cluster_index = u32::from(cluster) - 2;
            let cluster_lba = self
                .data_start
                .checked_add(
                    data_cluster_index
                        .checked_mul(self.sectors_per_cluster)
                        .ok_or(Error::InvalidGeometry)?,
                )
                .ok_or(Error::InvalidGeometry)?;
            for sector_index in 0..self.sectors_per_cluster as usize {
                let sector_start = cluster_start
                    .checked_add(sector_index * SECTOR_SIZE)
                    .ok_or(Error::InvalidGeometry)?;
                let sector_end = sector_start
                    .checked_add(SECTOR_SIZE)
                    .ok_or(Error::InvalidGeometry)?;
                if sector_end <= offset || sector_start >= offset + amount {
                    continue;
                }
                let source_start = offset.saturating_sub(sector_start);
                let source_end = core::cmp::min(SECTOR_SIZE, offset + amount - sector_start);
                let lba = cluster_lba
                    .checked_add(sector_index as u32)
                    .ok_or(Error::InvalidGeometry)?;
                self.read_checked(device, lba, &mut sector)?;
                let copied = source_end - source_start;
                output[written..written + copied]
                    .copy_from_slice(&sector[source_start..source_end]);
                written += copied;
            }
        }
        if written != amount {
            return Err(Error::ChainTooShort);
        }
        Ok(written)
    }

    /// Copy regular-file short names from the fixed root directory into a bounded output.
    /// Directories, volume labels, deleted entries, and long-name records are skipped.
    pub fn list_root_files<D: SectorDevice>(
        &self,
        device: &mut D,
        output: &mut [[u8; 11]],
    ) -> Result<usize, Error<D::Error>> {
        let mut sector = [0u8; SECTOR_SIZE];
        let mut scanned = 0u16;
        let mut count = 0usize;
        for sector_index in 0..self.root_dir_sectors {
            let lba = self
                .root_start
                .checked_add(sector_index)
                .ok_or(Error::InvalidGeometry)?;
            self.read_checked(device, lba, &mut sector)?;
            for entry in sector.chunks_exact(32) {
                if scanned == self.root_entries || entry[0] == 0 {
                    return Ok(count);
                }
                scanned += 1;
                if entry[0] == 0xe5 || entry[11] == 0x0f || entry[11] & 0x18 != 0 {
                    continue;
                }
                if count == output.len() {
                    return Err(Error::RootDirectoryTooLarge);
                }
                output[count].copy_from_slice(&entry[..11]);
                count += 1;
            }
        }
        Ok(count)
    }

    fn validate_file_chain<D: SectorDevice>(
        &self,
        device: &mut D,
        file: File,
    ) -> Result<ClusterChain, Error<D::Error>> {
        let file_len = file.len();
        if file_len > MAX_FILE_BYTES {
            return Err(Error::FileTooLarge);
        }
        if file_len == 0 {
            return Ok(ClusterChain::EMPTY);
        }
        if file.start_cluster < 2 || u32::from(file.start_cluster) > self.cluster_count + 1 {
            return Err(Error::InvalidStartCluster);
        }

        let cluster_bytes = self
            .sectors_per_cluster
            .checked_mul(SECTOR_SIZE as u32)
            .ok_or(Error::InvalidGeometry)?;
        let needed_clusters_u32 = file
            .size
            .checked_add(cluster_bytes - 1)
            .ok_or(Error::FileTooLarge)?
            / cluster_bytes;
        let needed_clusters =
            usize::try_from(needed_clusters_u32).map_err(|_| Error::FileTooLarge)?;
        if needed_clusters == 0 || needed_clusters > MAX_FILE_CLUSTERS {
            return Err(Error::FileTooLarge);
        }

        let mut chain = ClusterChain::EMPTY;
        let max_cluster = self.cluster_count + 1;
        let mut current = file.start_cluster;
        for index in 0..needed_clusters {
            let current_u32 = u32::from(current);
            if current < 2 || current_u32 > max_cluster {
                return Err(Error::ClusterOutOfRange);
            }
            if chain.clusters[..index].contains(&current) {
                return Err(Error::ClusterLoop);
            }
            chain.clusters[index] = current;
            chain.count = index + 1;
            let next = self.fat_entry(device, current)?;
            if index + 1 < needed_clusters {
                self.validate_next_cluster(next, max_cluster, &chain.clusters[..=index])?;
                current = next;
            } else {
                self.validate_final_cluster(next, max_cluster, &chain.clusters[..=index])?;
            }
        }
        Ok(chain)
    }

    fn find_root_file<D: SectorDevice>(
        &self,
        device: &mut D,
        wanted: &[u8; 11],
    ) -> Result<(u16, u32), Error<D::Error>> {
        let mut sector = [0u8; SECTOR_SIZE];
        let mut scanned = 0u16;
        for sector_index in 0..self.root_dir_sectors {
            let lba = self
                .root_start
                .checked_add(sector_index)
                .ok_or(Error::InvalidGeometry)?;
            self.read_checked(device, lba, &mut sector)?;
            for entry in sector.chunks_exact(32) {
                if scanned == self.root_entries {
                    return Err(Error::FileNotFound);
                }
                scanned += 1;
                if entry[0] == 0 {
                    return Err(Error::FileNotFound);
                }
                if entry[0] == 0xe5 || entry[11] == 0x0f || entry[11] & 0x08 != 0 {
                    continue;
                }
                if &entry[..11] != wanted {
                    continue;
                }
                if entry[11] & 0x10 != 0 {
                    return Err(Error::IsDirectory);
                }
                let start_cluster = read_u16(entry, 26);
                let file_size = read_u32(entry, 28);
                return Ok((start_cluster, file_size));
            }
        }
        Err(Error::FileNotFound)
    }

    fn fat_entry<D: SectorDevice>(
        &self,
        device: &mut D,
        cluster: u16,
    ) -> Result<u16, Error<D::Error>> {
        let byte_offset = u32::from(cluster)
            .checked_mul(2)
            .ok_or(Error::InvalidFatTable)?;
        let sector_index = byte_offset / SECTOR_SIZE as u32;
        if sector_index >= self.sectors_per_fat {
            return Err(Error::InvalidFatTable);
        }
        let lba = self
            .fat_start
            .checked_add(sector_index)
            .ok_or(Error::InvalidGeometry)?;
        let mut sector = [0u8; SECTOR_SIZE];
        self.read_checked(device, lba, &mut sector)?;
        let offset = (byte_offset % SECTOR_SIZE as u32) as usize;
        Ok(read_u16(&sector, offset))
    }

    fn validate_next_cluster<E>(
        &self,
        next: u16,
        max_cluster: u32,
        previous: &[u16],
    ) -> Result<(), Error<E>> {
        match next {
            0 | 1 => Err(Error::FreeCluster),
            FAT16_BAD_CLUSTER => Err(Error::BadCluster),
            FAT16_RESERVED_MIN..=0xfff6 => Err(Error::ReservedCluster),
            FAT16_EOC_MIN..=u16::MAX => Err(Error::ChainTooShort),
            _ if next < 2 || u32::from(next) > max_cluster => Err(Error::ClusterOutOfRange),
            _ if previous.contains(&next) => Err(Error::ClusterLoop),
            _ => Ok(()),
        }
    }

    fn validate_final_cluster<E>(
        &self,
        next: u16,
        max_cluster: u32,
        previous: &[u16],
    ) -> Result<(), Error<E>> {
        match next {
            0 | 1 => Err(Error::FreeCluster),
            FAT16_BAD_CLUSTER => Err(Error::BadCluster),
            FAT16_RESERVED_MIN..=0xfff6 => Err(Error::ReservedCluster),
            FAT16_EOC_MIN..=u16::MAX => Ok(()),
            _ if next < 2 || u32::from(next) > max_cluster => Err(Error::ClusterOutOfRange),
            _ if previous.contains(&next) => Err(Error::ClusterLoop),
            // Extra allocated clusters after the file's declared size are
            // legal; do not traverse them because they contain no file bytes.
            _ => Ok(()),
        }
    }

    fn read_checked<D: SectorDevice>(
        &self,
        device: &mut D,
        lba: u32,
        sector: &mut [u8; SECTOR_SIZE],
    ) -> Result<(), Error<D::Error>> {
        self.check_lba(device.sector_count(), lba)?;
        device.read_sector(lba, sector).map_err(Error::Device)
    }

    fn check_lba<E>(&self, device_sectors: u32, lba: u32) -> Result<(), Error<E>> {
        if lba >= self.total_sectors || lba >= self.device_sectors || lba >= device_sectors {
            return Err(Error::VolumeOutOfRange);
        }
        if lba >= LBA28_SECTOR_LIMIT {
            return Err(Error::VolumeOutOfRange);
        }
        Ok(())
    }
}

fn short_name<E>(path: &str) -> Result<[u8; 11], Error<E>> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.iter().any(|byte| !byte.is_ascii()) {
        return Err(Error::InvalidPath);
    }
    let mut result = [b' '; 11];
    let mut dot = None;
    let mut base_len = 0usize;
    let mut ext_len = 0usize;
    for &byte in bytes {
        if byte == b'.' {
            if dot.is_some() {
                return Err(Error::InvalidPath);
            }
            dot = Some(base_len);
            continue;
        }
        if !is_short_name_character(byte) {
            return Err(Error::InvalidPath);
        }
        if dot.is_some() {
            if ext_len == 3 {
                return Err(Error::InvalidPath);
            }
            result[8 + ext_len] = byte.to_ascii_uppercase();
            ext_len += 1;
        } else {
            if base_len == 8 {
                return Err(Error::InvalidPath);
            }
            result[base_len] = byte.to_ascii_uppercase();
            base_len += 1;
        }
    }
    if base_len == 0 || dot.is_some_and(|_| ext_len == 0) {
        return Err(Error::InvalidPath);
    }
    Ok(result)
}

fn is_short_name_character(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}
