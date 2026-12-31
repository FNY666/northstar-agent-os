//! A bounded FAT16 superfloppy reader and fixed-root file writer.
//!
//! This intentionally supports only 512-byte sectors, a fixed root directory,
//! and ASCII names with FAT16 long-name entries plus compatible 8.3 aliases.
//! It does not parse MBR partitions or update volume data outside regular files
//! and directories supported by the fixed-root/subdirectory implementation.
//! All calculations are checked against both the BPB-declared volume and the
//! block device's reported capacity.

pub const SECTOR_SIZE: usize = 512;
pub const MAX_FILE_BYTES: usize = 120 * SECTOR_SIZE;
pub const MAX_WRITE_BYTES: usize = 4 * 1024;
pub const MAX_TRANSFER_SECTORS: usize = MAX_WRITE_BYTES / SECTOR_SIZE;
const FAT16_MIN_CLUSTERS: u32 = 4_085;
const FAT16_MAX_CLUSTERS: u32 = 65_524;
const MAX_ROOT_ENTRIES: u16 = 4_096;
const MAX_FILE_CLUSTERS: usize = MAX_FILE_BYTES / SECTOR_SIZE;
const LBA28_SECTOR_LIMIT: u32 = 1 << 28;
const FAT16_EOC_MIN: u16 = 0xfff8;
const FAT16_BAD_CLUSTER: u16 = 0xfff7;
const FAT16_RESERVED_MIN: u16 = 0xfff0;
const MAX_PATH_COMPONENTS: usize = 16;
const MAX_LFN_BYTES: usize = 255;
const MAX_LFN_ENTRIES: usize = 20;

pub trait SectorDevice {
    type Error;

    fn sector_count(&self) -> u32;
    fn read_sector(&mut self, lba: u32, sector: &mut [u8; SECTOR_SIZE]) -> Result<(), Self::Error>;
    fn write_sector(&mut self, lba: u32, sector: &[u8; SECTOR_SIZE]) -> Result<(), Self::Error>;

    /// An invalid range can only originate in a caller contract violation.
    fn invalid_transfer_error(&mut self) -> Self::Error;

    /// A bounded sequential transfer. Default devices retain scalar commands.
    fn read_sectors(&mut self, lba: u32, sectors: &mut [u8]) -> Result<(), Self::Error> {
        let Some(count) = valid_sector_transfer(lba, self.sector_count(), sectors.len()) else {
            return Err(self.invalid_transfer_error());
        };
        for index in 0..count {
            let offset = index * SECTOR_SIZE;
            let sector: &mut [u8; SECTOR_SIZE] =
                <&mut [u8; SECTOR_SIZE]>::try_from(&mut sectors[offset..offset + SECTOR_SIZE])
                    .expect("validated sector-sized transfer");
            self.read_sector(lba + index as u32, sector)?;
        }
        Ok(())
    }

    fn write_sectors(&mut self, lba: u32, sectors: &[u8]) -> Result<(), Self::Error> {
        self.write_sectors_deferred(lba, sectors)?;
        self.flush()
    }

    /// Default preserves the original per-write durability contract. A device
    /// supporting batched commits can defer only until `flush` succeeds.
    fn write_sector_deferred(
        &mut self,
        lba: u32,
        sector: &[u8; SECTOR_SIZE],
    ) -> Result<(), Self::Error> {
        self.write_sector(lba, sector)
    }

    fn write_sectors_deferred(&mut self, lba: u32, sectors: &[u8]) -> Result<(), Self::Error> {
        let Some(count) = valid_sector_transfer(lba, self.sector_count(), sectors.len()) else {
            return Err(self.invalid_transfer_error());
        };
        for index in 0..count {
            let offset = index * SECTOR_SIZE;
            let sector: &[u8; SECTOR_SIZE] = sectors[offset..offset + SECTOR_SIZE]
                .try_into()
                .expect("validated sector-sized transfer");
            self.write_sector_deferred(lba + index as u32, sector)?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

pub(crate) fn valid_sector_transfer(lba: u32, capacity: u32, bytes: usize) -> Option<usize> {
    if !bytes.is_multiple_of(SECTOR_SIZE) {
        return None;
    }
    let count = bytes / SECTOR_SIZE;
    let end = lba.checked_add(u32::try_from(count).ok()?)?;
    if !(1..=MAX_TRANSFER_SECTORS).contains(&count)
        || lba >= capacity
        || end > capacity
        || end > LBA28_SECTOR_LIMIT
    {
        None
    } else {
        Some(count)
    }
}

#[derive(Clone, Copy)]
struct CacheEntry {
    valid: bool,
    dirty: bool,
    lba: u32,
    sector: [u8; SECTOR_SIZE],
}

impl CacheEntry {
    const EMPTY: Self = Self {
        valid: false,
        dirty: false,
        lba: 0,
        sector: [0; SECTOR_SIZE],
    };
}

/// A bounded, caller-owned cache. Never retain dirty entries after an error.
/// Eight slots cover both FAT copies, the root directory and boot sector in
/// the default 120-cluster file fixture. They also cover chains crossing a
/// FAT-sector boundary without changing the on-disk format.
pub struct SectorCache {
    entries: [CacheEntry; 8],
    next: usize,
}

impl SectorCache {
    pub const fn new() -> Self {
        Self {
            entries: [CacheEntry::EMPTY; 8],
            next: 0,
        }
    }

    pub fn clear(&mut self) {
        self.entries = [CacheEntry::EMPTY; 8];
        self.next = 0;
    }

    fn copy(&self, lba: u32) -> Option<[u8; SECTOR_SIZE]> {
        self.entries
            .iter()
            .find(|entry| entry.valid && entry.lba == lba)
            .map(|entry| entry.sector)
    }

    fn insert(&mut self, lba: u32, sector: [u8; SECTOR_SIZE]) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.valid && entry.lba == lba)
        {
            entry.sector = sector;
            return;
        }
        self.entries[self.next] = CacheEntry {
            valid: true,
            dirty: false,
            lba,
            sector,
        };
        self.next = (self.next + 1) % self.entries.len();
    }

    fn stage(&mut self, lba: u32, sector: [u8; SECTOR_SIZE]) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.valid && entry.lba == lba)
        {
            entry.sector = sector;
            entry.dirty = true;
            return;
        }
        self.entries[self.next] = CacheEntry {
            valid: true,
            dirty: true,
            lba,
            sector,
        };
        self.next = (self.next + 1) % self.entries.len();
    }
}

/// Borrow a bounded cache alongside the mounted read-only geometry.
/// The caller serializes filesystem operations; no cache is shared across CPUs.
pub struct CachedVolume<'a> {
    volume: Volume,
    cache: &'a mut SectorCache,
}

impl SectorCache {
    fn read<D: SectorDevice>(
        &mut self,
        volume: &Volume,
        device: &mut D,
        lba: u32,
        sector: &mut [u8; SECTOR_SIZE],
    ) -> Result<(), Error<D::Error>> {
        volume.check_lba(device.sector_count(), lba)?;
        if lba >= volume.data_start {
            return device.read_sector(lba, sector).map_err(Error::Device);
        }
        if let Some(cached) = self.copy(lba) {
            *sector = cached;
            return Ok(());
        }
        device.read_sector(lba, sector).map_err(Error::Device)?;
        self.insert(lba, *sector);
        Ok(())
    }
}

impl CachedVolume<'_> {
    pub fn clear_cache(&mut self) {
        self.cache.clear();
    }

    pub fn read_file<D: SectorDevice>(
        &mut self,
        device: &mut D,
        path: &str,
        output: &mut [u8],
    ) -> Result<usize, Error<D::Error>> {
        self.volume.read_file_io(device, self.cache, path, output)
    }

    pub fn open_file<D: SectorDevice>(
        &mut self,
        device: &mut D,
        path: &str,
    ) -> Result<File, Error<D::Error>> {
        self.volume.open_file_io(device, self.cache, path)
    }

    /// Rename a file or directory in one parent directory without touching its FAT chain.
    pub fn rename_file<D: SectorDevice>(
        &mut self,
        device: &mut D,
        old_path: &str,
        new_path: &str,
    ) -> Result<([u8; 11], u32, u16), Error<D::Error>> {
        self.volume
            .rename_file_io(device, self.cache, old_path, new_path)
    }

    /// Delete a regular file in the fixed root directory and release its FAT chain.
    pub fn delete_file<D: SectorDevice>(
        &mut self,
        device: &mut D,
        path: &str,
        metadata_scratch: &mut [u8],
    ) -> Result<(u32, u16), Error<D::Error>> {
        if metadata_scratch.len() < SECTOR_SIZE
            || metadata_scratch.len() > MAX_WRITE_BYTES
            || !metadata_scratch.len().is_multiple_of(SECTOR_SIZE)
        {
            return Err(Error::WriteTooLarge);
        }
        self.volume
            .delete_file_io(device, self.cache, path, Some(metadata_scratch))
    }

    pub fn create_directory<D: SectorDevice>(
        &mut self,
        device: &mut D,
        path: &str,
        metadata_scratch: &mut [u8],
    ) -> Result<u16, Error<D::Error>> {
        if metadata_scratch.len() < SECTOR_SIZE
            || metadata_scratch.len() > MAX_WRITE_BYTES
            || !metadata_scratch.len().is_multiple_of(SECTOR_SIZE)
        {
            return Err(Error::WriteTooLarge);
        }
        self.volume.create_directory_io(
            device,
            self.cache,
            path,
            Some(metadata_scratch),
        )
    }

    #[cfg(northstar_fat16_user_abi_test)]
    pub fn verify_directory<D: SectorDevice>(
        &mut self,
        device: &mut D,
        path: &str,
    ) -> Result<(u16, bool, bool), Error<D::Error>> {
        self.volume.verify_directory_io(device, self.cache, path)
    }

    pub fn create_file<D: SectorDevice>(
        &mut self,
        device: &mut D,
        path: &str,
    ) -> Result<File, Error<D::Error>> {
        self.volume.create_file_io(device, self.cache, path)
    }

    pub fn read_file_at<D: SectorDevice>(
        &mut self,
        device: &mut D,
        file: File,
        offset: usize,
        output: &mut [u8],
    ) -> Result<usize, Error<D::Error>> {
        self.volume
            .read_file_at_io(device, self.cache, file, offset, output)
    }

    pub fn write_file_at<D: SectorDevice>(
        &mut self,
        device: &mut D,
        file: &mut File,
        offset: usize,
        input: &[u8],
    ) -> Result<usize, Error<D::Error>> {
        self.volume
            .write_file_at_io(device, self.cache, file, offset, input, None)
    }

    /// Use caller-owned scratch for bounded contiguous FAT metadata commands.
    /// The scratch must not alias `input`; a short buffer splits larger runs.
    pub fn write_file_at_with_scratch<D: SectorDevice>(
        &mut self,
        device: &mut D,
        file: &mut File,
        offset: usize,
        input: &[u8],
        metadata_scratch: &mut [u8],
    ) -> Result<usize, Error<D::Error>> {
        if metadata_scratch.len() < SECTOR_SIZE
            || metadata_scratch.len() > MAX_WRITE_BYTES
            || !metadata_scratch.len().is_multiple_of(SECTOR_SIZE)
        {
            return Err(Error::WriteTooLarge);
        }
        self.volume.write_file_at_io(
            device,
            self.cache,
            file,
            offset,
            input,
            Some(metadata_scratch),
        )
    }

    /// Shorten a regular file and release clusters beyond the new end.
    /// Extending files remains unsupported; callers must use append writes.
    pub fn truncate_file<D: SectorDevice>(
        &mut self,
        device: &mut D,
        file: &mut File,
        new_size: usize,
    ) -> Result<(), Error<D::Error>> {
        self.volume
            .truncate_file_io(device, self.cache, file, new_size, None)
    }

    /// Use caller-owned scratch for bounded FAT metadata writes.
    pub fn truncate_file_with_scratch<D: SectorDevice>(
        &mut self,
        device: &mut D,
        file: &mut File,
        new_size: usize,
        metadata_scratch: &mut [u8],
    ) -> Result<(), Error<D::Error>> {
        if metadata_scratch.len() < SECTOR_SIZE
            || metadata_scratch.len() > MAX_WRITE_BYTES
            || !metadata_scratch.len().is_multiple_of(SECTOR_SIZE)
        {
            return Err(Error::WriteTooLarge);
        }
        self.volume.truncate_file_io(
            device,
            self.cache,
            file,
            new_size,
            Some(metadata_scratch),
        )
    }

    pub fn list_root_files<D: SectorDevice>(
        &mut self,
        device: &mut D,
        output: &mut [[u8; 11]],
    ) -> Result<usize, Error<D::Error>> {
        self.volume.list_root_files_io(device, self.cache, output)
    }

    pub fn list_root_long_names<D: SectorDevice>(
        &mut self,
        device: &mut D,
        output: &mut [LongName],
    ) -> Result<usize, Error<D::Error>> {
        self.volume.list_long_names_io(device, self.cache, None, output)
    }

    pub fn list_directory_long_names<D: SectorDevice>(
        &mut self,
        device: &mut D,
        path: &str,
        output: &mut [LongName],
    ) -> Result<usize, Error<D::Error>> {
        let parts = Volume::path_parts(path)?;
        let parent = self.volume.resolve_parent_directory_io(device, self.cache, &parts)?;
        let cluster = self.volume.find_directory_cluster_io(
            device,
            self.cache,
            parent,
            &parts.leaf(),
        )?;
        self.volume.list_long_names_io(device, self.cache, Some(cluster), output)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    Device(E),
    DeviceWrite(E),
    DeviceTooSmall,
    BadBootSector,
    UnsupportedSectorSize,
    InvalidGeometry,
    UnsupportedPartitionedVolume,
    NotFat16,
    VolumeOutOfRange,
    InvalidPath,
    FileNotFound,
    FileExists,
    ReadOnly,
    NoSpace,
    IsDirectory,
    EmptyFile,
    FileTooLarge,
    WriteTooLarge,
    RootDirectoryTooLarge,
    InvalidStartCluster,
    InvalidFatTable,
    FreeCluster,
    ReservedCluster,
    BadCluster,
    ChainTooShort,
    ClusterOutOfRange,
    ClusterLoop,
    RootDirectoryFull,
    UnsupportedOperation,
}

impl<E> Error<E> {
    #[allow(dead_code)]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Device(_) => "DeviceRead",
            Self::DeviceWrite(_) => "DeviceWrite",
            Self::DeviceTooSmall => "DeviceTooSmall",
            Self::BadBootSector => "BadBootSector",
            Self::UnsupportedSectorSize => "UnsupportedSectorSize",
            Self::InvalidGeometry => "InvalidGeometry",
            Self::UnsupportedPartitionedVolume => "UnsupportedPartitionedVolume",
            Self::NotFat16 => "NotFat16",
            Self::VolumeOutOfRange => "VolumeOutOfRange",
            Self::InvalidPath => "InvalidPath",
            Self::FileNotFound => "FileNotFound",
            Self::FileExists => "FileExists",
            Self::ReadOnly => "ReadOnly",
            Self::NoSpace => "NoSpace",
            Self::IsDirectory => "IsDirectory",
            Self::EmptyFile => "EmptyFile",
            Self::FileTooLarge => "FileTooLarge",
            Self::WriteTooLarge => "WriteTooLarge",
            Self::RootDirectoryTooLarge => "RootDirectoryTooLarge",
            Self::InvalidStartCluster => "InvalidStartCluster",
            Self::InvalidFatTable => "InvalidFatTable",
            Self::FreeCluster => "FreeCluster",
            Self::ReservedCluster => "ReservedCluster",
            Self::BadCluster => "BadCluster",
            Self::ChainTooShort => "ChainTooShort",
            Self::ClusterOutOfRange => "ClusterOutOfRange",
            Self::ClusterLoop => "ClusterLoop",
            Self::RootDirectoryFull => "RootDirectoryFull",
            Self::UnsupportedOperation => "UnsupportedOperation",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Volume {
    device_sectors: u32,
    total_sectors: u32,
    sectors_per_cluster: u32,
    sectors_per_fat: u32,
    fat_count: u32,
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
    directory_lba: u32,
    directory_offset: u16,
    short_name: [u8; 11],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LongName {
    bytes: [u8; MAX_LFN_BYTES],
    len: u8,
}

#[derive(Clone, Copy)]
struct LfnSource {
    start_cluster: u16,
    size: u32,
    directory_lba: u32,
    directory_offset: u16,
    attributes: u8,
    long_name: [u8; MAX_LFN_BYTES],
    long_name_len: u8,
    lfn_slots: [(u32, u16); MAX_LFN_ENTRIES],
    lfn_count: u8,
}

impl LongName {
    pub const fn empty() -> Self {
        Self { bytes: [0; MAX_LFN_BYTES], len: 0 }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

impl File {
    pub const fn start_cluster(self) -> u16 {
        self.start_cluster
    }

    pub const fn len(self) -> usize {
        self.size as usize
    }

    pub const fn is_empty(self) -> bool {
        self.size == 0
    }

    pub(crate) const fn directory_lba(self) -> u32 {
        self.directory_lba
    }

    pub(crate) const fn directory_offset(self) -> u16 {
        self.directory_offset
    }

    pub(crate) fn set_short_name(&mut self, short_name: [u8; 11]) {
        self.short_name = short_name;
    }
}

struct ClusterChain {
    clusters: [u16; MAX_FILE_CLUSTERS],
    count: usize,
}

struct PathParts {
    components: [[u8; 11]; MAX_PATH_COMPONENTS],
    count: usize,
}

impl PathParts {
    fn leaf(&self) -> [u8; 11] {
        self.components[self.count - 1]
    }
}

impl ClusterChain {
    const EMPTY: Self = Self {
        clusters: [0; MAX_FILE_CLUSTERS],
        count: 0,
    };
}

impl Volume {
    fn mount_io<D: SectorDevice>(
        device: &mut D,
        cache: &mut SectorCache,
    ) -> Result<Self, Error<D::Error>> {
        let device_sectors = device.sector_count();
        if device_sectors == 0 {
            return Err(Error::DeviceTooSmall);
        }
        let mut boot = [0u8; SECTOR_SIZE];
        if let Some(cached) = cache.copy(0) {
            boot = cached;
        } else {
            device.read_sector(0, &mut boot).map_err(Error::Device)?;
            cache.insert(0, boot);
        }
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
            fat_count,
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

    pub fn mount<D: SectorDevice>(device: &mut D) -> Result<Self, Error<D::Error>> {
        Self::mount_io(device, &mut SectorCache::new())
    }

    pub fn mount_cached<'a, D: SectorDevice>(
        device: &mut D,
        cache: &'a mut SectorCache,
    ) -> Result<CachedVolume<'a>, Error<D::Error>> {
        let volume = Self::mount_io(device, cache)?;
        Ok(CachedVolume { volume, cache })
    }

    /// Read an ASCII 8.3 file from the fixed root directory into caller storage.
    /// The output is not modified until the complete FAT chain is validated.
    pub fn read_file<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
        output: &mut [u8],
    ) -> Result<usize, Error<D::Error>> {
        self.read_file_io(device, &mut SectorCache::new(), path, output)
    }

    fn read_file_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        path: &str,
        output: &mut [u8],
    ) -> Result<usize, Error<D::Error>> {
        let (start_cluster, file_size, _, _) = self.find_file_path_io(device, cache, path)?;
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
            let next = self.fat_entry_io(device, cache, current)?;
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
        let mut run_lba = 0u32;
        let mut run_start = 0usize;
        let mut run_count = 0usize;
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
                let amount = core::cmp::min(remaining, SECTOR_SIZE);
                if amount == SECTOR_SIZE {
                    if run_count != 0
                        && (run_lba.checked_add(run_count as u32) != Some(lba)
                            || run_count == MAX_TRANSFER_SECTORS)
                    {
                        self.read_data_sectors_checked(
                            device,
                            run_lba,
                            &mut output[run_start..run_start + run_count * SECTOR_SIZE],
                        )?;
                        run_count = 0;
                    }
                    if run_count == 0 {
                        run_lba = lba;
                        run_start = written;
                    }
                    run_count += 1;
                    written += amount;
                    remaining -= amount;
                    continue;
                }
                if run_count != 0 {
                    self.read_data_sectors_checked(
                        device,
                        run_lba,
                        &mut output[run_start..run_start + run_count * SECTOR_SIZE],
                    )?;
                    run_count = 0;
                }
                cache.read(self, device, lba, &mut sector)?;
                output[written..written + amount].copy_from_slice(&sector[..amount]);
                written += amount;
                remaining -= amount;
            }
            if remaining == 0 {
                break;
            }
        }
        if run_count != 0 {
            self.read_data_sectors_checked(
                device,
                run_lba,
                &mut output[run_start..run_start + run_count * SECTOR_SIZE],
            )?;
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
        self.open_file_io(device, &mut SectorCache::new(), path)
    }

    fn open_file_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        path: &str,
    ) -> Result<File, Error<D::Error>> {
        let short_name = Self::path_parts(path)?.leaf();
        let (start_cluster, size, directory_lba, directory_offset) =
            self.find_file_path_io(device, cache, path)?;
        let file = File {
            start_cluster,
            size,
            directory_lba,
            directory_offset,
            short_name,
        };
        let _ = self.validate_file_chain_io(device, cache, file)?;
        Ok(file)
    }

    #[inline(never)]
    fn rename_file_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        old_path: &str,
        new_path: &str,
    ) -> Result<([u8; 11], u32, u16), Error<D::Error>> {
        let old_parts = Self::path_parts(old_path)?;
        let new_parts = Self::path_parts(new_path)?;
        let old_name = old_parts.leaf();
        let new_name = new_parts.leaf();
        if old_parts.count == new_parts.count
            && old_parts.components[..old_parts.count] == new_parts.components[..new_parts.count]
        {
            return Err(Error::FileExists);
        }
        let old_directory = self.resolve_parent_directory_io(device, cache, &old_parts)?;
        let new_directory = self.resolve_parent_directory_io(device, cache, &new_parts)?;
        if old_directory != new_directory {
            let source = self.find_lfn_source_io(device, cache, old_directory, &old_name)?;
            if source.attributes & 0x10 != 0 {
                return self.move_directory_across_directories_io(
                    device,
                    cache,
                    old_name,
                    new_name,
                    old_directory,
                    new_directory,
                    old_path,
                    new_path,
                );
            }
            return self.move_file_across_directories_io(
                device,
                cache,
                old_name,
                new_name,
                old_directory,
                new_directory,
                old_path,
                new_path,
            );
        }
        self.rename_within_directory_io(
            device,
            cache,
            old_name,
            new_name,
            old_directory,
            old_path,
            new_path,
        )
    }

    #[inline(never)]
    fn rename_within_directory_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        old_name: [u8; 11],
        new_name: [u8; 11],
        directory: Option<u16>,
        old_path: &str,
        new_path: &str,
    ) -> Result<([u8; 11], u32, u16), Error<D::Error>> {
        let old_long_name = long_name_component::<D::Error>(old_path)?;
        let new_long_name = long_name_component::<D::Error>(new_path)?;
        let source = self.find_lfn_source_io(device, cache, directory, &old_name)?;
        if !old_long_name.is_empty()
            && (source.long_name_len as usize != old_long_name.len()
                || source.long_name[..old_long_name.len()] != *old_long_name)
        {
            return Err(Error::FileNotFound);
        }
        match self.find_directory_entry_io(device, cache, directory, &new_name) {
            Ok(_) => return Err(Error::FileExists),
            Err(Error::FileNotFound) => {}
            Err(error) => return Err(error),
        }
        for &(lfn_lba, lfn_offset) in &source.lfn_slots[..source.lfn_count as usize] {
            let mut deleted_lfn = [0u8; SECTOR_SIZE];
            cache.read(self, device, lfn_lba, &mut deleted_lfn)?;
            deleted_lfn[usize::from(lfn_offset)] = 0xe5;
            self.write_checked_io(device, cache, lfn_lba, &deleted_lfn)?;
        }
        let mut deleted_short = [0u8; SECTOR_SIZE];
        cache.read(self, device, source.directory_lba, &mut deleted_short)?;
        deleted_short[usize::from(source.directory_offset)] = 0xe5;
        self.write_checked_io(device, cache, source.directory_lba, &deleted_short)?;

        let new_lfn_count = lfn_entry_count(new_long_name);
        let (slots, slot_count) = self.find_directory_slots_io(
            device,
            cache,
            directory,
            new_lfn_count + 1,
        )?;
        let (new_lba, new_offset) = slots[new_lfn_count];
        if new_lfn_count != 0 {
            self.write_lfn_entries_io(
                device,
                cache,
                new_name,
                new_long_name,
                &slots[..slot_count - 1],
            )?;
        }
        let mut destination = [0u8; SECTOR_SIZE];
        cache.read(self, device, new_lba, &mut destination)?;
        let new_at = usize::from(new_offset);
        if new_at > SECTOR_SIZE - 32
            || !new_at.is_multiple_of(32)
            || (destination[new_at] != 0 && destination[new_at] != 0xe5)
        {
            return Err(Error::FileExists);
        }
        let mut moved_entry = [0u8; 32];
        moved_entry[..11].copy_from_slice(&new_name);
        moved_entry[11] = source.attributes;
        moved_entry[26..28].copy_from_slice(&source.start_cluster.to_le_bytes());
        moved_entry[28..32].copy_from_slice(&source.size.to_le_bytes());
        destination[new_at..new_at + 32].copy_from_slice(&moved_entry);
        self.write_checked_io(device, cache, new_lba, &destination)?;
        Ok((new_name, new_lba, new_offset))
    }

    #[inline(never)]
    fn move_directory_across_directories_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        old_name: [u8; 11],
        new_name: [u8; 11],
        old_directory: Option<u16>,
        new_directory: Option<u16>,
        old_path: &str,
        new_path: &str,
    ) -> Result<([u8; 11], u32, u16), Error<D::Error>> {
        let old_long_name = long_name_component::<D::Error>(old_path)?;
        let new_long_name = long_name_component::<D::Error>(new_path)?;
        let source = self.find_lfn_source_io(device, cache, old_directory, &old_name)?;
        if source.attributes & 0x10 == 0 || source.start_cluster < 2 {
            return Err(Error::UnsupportedOperation);
        }
        if !old_long_name.is_empty()
            && (source.long_name_len as usize != old_long_name.len()
                || source.long_name[..old_long_name.len()] != *old_long_name)
        {
            return Err(Error::FileNotFound);
        }
        if self.directory_contains_cluster_io(device, cache, new_directory, source.start_cluster)? {
            return Err(Error::UnsupportedOperation);
        }
        match self.find_directory_entry_io(device, cache, new_directory, &new_name) {
            Ok(_) => return Err(Error::FileExists),
            Err(Error::FileNotFound) => {}
            Err(error) => return Err(error),
        }
        let new_lfn_count = lfn_entry_count(new_long_name);
        let (slots, slot_count) = self.find_directory_slots_io(
            device,
            cache,
            new_directory,
            new_lfn_count + 1,
        )?;
        let (new_lba, new_offset) = slots[new_lfn_count];
        if new_lfn_count != 0 {
            self.write_lfn_entries_io(
                device,
                cache,
                new_name,
                new_long_name,
                &slots[..slot_count - 1],
            )?;
        }
        let mut destination = [0u8; SECTOR_SIZE];
        cache.read(self, device, new_lba, &mut destination)?;
        let new_at = usize::from(new_offset);
        if new_at > SECTOR_SIZE - 32
            || !new_at.is_multiple_of(32)
            || (destination[new_at] != 0 && destination[new_at] != 0xe5)
        {
            return Err(Error::FileExists);
        }
        let mut moved_entry = [0u8; 32];
        moved_entry[..11].copy_from_slice(&new_name);
        moved_entry[11] = source.attributes;
        moved_entry[26..28].copy_from_slice(&source.start_cluster.to_le_bytes());
        destination[new_at..new_at + 32].copy_from_slice(&moved_entry);
        self.write_checked_io(device, cache, new_lba, &destination)?;
        self.update_directory_parent_io(device, cache, source.start_cluster, new_directory)?;

        for &(lfn_lba, lfn_offset) in &source.lfn_slots[..source.lfn_count as usize] {
            let mut deleted_lfn = [0u8; SECTOR_SIZE];
            cache.read(self, device, lfn_lba, &mut deleted_lfn)?;
            deleted_lfn[usize::from(lfn_offset)] = 0xe5;
            self.write_checked_io(device, cache, lfn_lba, &deleted_lfn)?;
        }
        let mut deleted_short = [0u8; SECTOR_SIZE];
        cache.read(self, device, source.directory_lba, &mut deleted_short)?;
        deleted_short[usize::from(source.directory_offset)] = 0xe5;
        self.write_checked_io(device, cache, source.directory_lba, &deleted_short)?;
        Ok((new_name, new_lba, new_offset))
    }

    #[inline(never)]
    fn move_file_across_directories_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        old_name: [u8; 11],
        new_name: [u8; 11],
        old_directory: Option<u16>,
        new_directory: Option<u16>,
        old_path: &str,
        new_path: &str,
    ) -> Result<([u8; 11], u32, u16), Error<D::Error>> {
        let old_long_name = long_name_component::<D::Error>(old_path)?;
        let new_long_name = long_name_component::<D::Error>(new_path)?;
        let source = self.find_lfn_source_io(device, cache, old_directory, &old_name)?;
        if source.attributes & 0x10 != 0 {
            return Err(Error::UnsupportedOperation);
        }
        if !old_long_name.is_empty()
            && (source.long_name_len as usize != old_long_name.len()
                || source.long_name[..old_long_name.len()] != *old_long_name)
        {
            return Err(Error::FileNotFound);
        }
        match self.find_directory_entry_io(device, cache, new_directory, &new_name) {
            Ok(_) => return Err(Error::FileExists),
            Err(Error::FileNotFound) => {}
            Err(error) => return Err(error),
        }
        let new_lfn_count = lfn_entry_count(new_long_name);
        let (slots, slot_count) = self.find_directory_slots_io(
            device,
            cache,
            new_directory,
            new_lfn_count + 1,
        )?;
        let (new_lba, new_offset) = slots[new_lfn_count];
        if new_lfn_count != 0 {
            self.write_lfn_entries_io(
                device,
                cache,
                new_name,
                new_long_name,
                &slots[..slot_count - 1],
            )?;
        }
        let mut destination = [0u8; SECTOR_SIZE];
        cache.read(self, device, new_lba, &mut destination)?;
        let new_at = usize::from(new_offset);
        if new_at > SECTOR_SIZE - 32
            || !new_at.is_multiple_of(32)
            || (destination[new_at] != 0 && destination[new_at] != 0xe5)
        {
            return Err(Error::FileExists);
        }
        let mut moved_entry = [0u8; 32];
        moved_entry[..11].copy_from_slice(&new_name);
        moved_entry[11] = source.attributes;
        moved_entry[26..28].copy_from_slice(&source.start_cluster.to_le_bytes());
        moved_entry[28..32].copy_from_slice(&source.size.to_le_bytes());
        destination[new_at..new_at + 32].copy_from_slice(&moved_entry);
        self.write_checked_io(device, cache, new_lba, &destination)?;

        for &(lfn_lba, lfn_offset) in &source.lfn_slots[..source.lfn_count as usize] {
            let mut deleted_lfn = [0u8; SECTOR_SIZE];
            cache.read(self, device, lfn_lba, &mut deleted_lfn)?;
            deleted_lfn[usize::from(lfn_offset)] = 0xe5;
            self.write_checked_io(device, cache, lfn_lba, &deleted_lfn)?;
        }
        let mut deleted_short = [0u8; SECTOR_SIZE];
        cache.read(self, device, source.directory_lba, &mut deleted_short)?;
        deleted_short[usize::from(source.directory_offset)] = 0xe5;
        self.write_checked_io(device, cache, source.directory_lba, &deleted_short)?;
        Ok((new_name, new_lba, new_offset))
    }

    #[inline(never)]
    fn delete_file_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        path: &str,
        mut metadata_scratch: Option<&mut [u8]>,
    ) -> Result<(u32, u16), Error<D::Error>> {
        let parts = Self::path_parts(path)?;
        let name = parts.leaf();
        let directory_cluster = self.resolve_parent_directory_io(device, cache, &parts)?;
        let (start_cluster, size, directory_lba, directory_offset, attributes) =
            self.find_directory_entry_io(device, cache, directory_cluster, &name)?;
        if attributes & 0x10 != 0 {
            return self.delete_empty_directory_io(
                device,
                cache,
                start_cluster,
                directory_lba,
                directory_offset,
                metadata_scratch,
            );
        }
        let file = File {
            start_cluster,
            size,
            directory_lba,
            directory_offset,
            short_name: name,
        };
        self.validate_file_record_io(device, cache, file)?;
        let chain = self.validate_file_chain_io(device, cache, file)?;
        let mut old_fat = [0u16; MAX_FILE_CLUSTERS];
        for (index, &cluster) in chain.clusters[..chain.count].iter().enumerate() {
            old_fat[index] = self.fat_entry_io(device, cache, cluster)?;
            self.set_fat_entry_io(device, cache, cluster, 0)?;
        }
        if let Err(error) = self.commit_fat_batch_io(
            device,
            cache,
            metadata_scratch.as_deref_mut(),
        ) {
            cache.clear();
            self.restore_fat_chain_io(
                device,
                cache,
                &chain.clusters[..chain.count],
                &old_fat[..chain.count],
                metadata_scratch.as_deref_mut(),
            );
            return Err(error);
        }

        let mut directory = [0u8; SECTOR_SIZE];
        cache.clear();
        if let Err(error) = cache.read(self, device, directory_lba, &mut directory) {
            cache.clear();
            self.restore_fat_chain_io(
                device,
                cache,
                &chain.clusters[..chain.count],
                &old_fat[..chain.count],
                metadata_scratch.as_deref_mut(),
            );
            return Err(error);
        }
        let offset = usize::from(directory_offset);
        if offset > SECTOR_SIZE - 32 || !offset.is_multiple_of(32) {
            return Err(Error::InvalidGeometry);
        }
        let mut deleted = directory;
        deleted[offset] = 0xe5;
        mark_lfn_prefix(&mut deleted, offset);
        if let Err(error) = self.write_checked_io(device, cache, directory_lba, &deleted) {
            cache.clear();
            self.restore_fat_chain_io(
                device,
                cache,
                &chain.clusters[..chain.count],
                &old_fat[..chain.count],
                metadata_scratch,
            );
            return Err(error);
        }
        Ok((directory_lba, directory_offset))
    }

    #[inline(never)]
    fn delete_empty_directory_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        start_cluster: u16,
        directory_lba: u32,
        directory_offset: u16,
        mut metadata_scratch: Option<&mut [u8]>,
    ) -> Result<(u32, u16), Error<D::Error>> {
        let chain = self.directory_chain_io(device, cache, start_cluster)?;
        let mut sector = [0u8; SECTOR_SIZE];
        for &cluster in &chain.clusters[..chain.count] {
            for sector_index in 0..self.sectors_per_cluster {
                let lba = self.cluster_sector_lba(cluster, sector_index)?;
                cache.read(self, device, lba, &mut sector)?;
                for entry in sector.chunks_exact(32) {
                    if entry[0] == 0 {
                        break;
                    }
                    if entry[0] == 0xe5 || entry[11] == 0x0f || entry[11] & 0x08 != 0 {
                        continue;
                    }
                    if entry[..11] != *b".          " && entry[..11] != *b"..         " {
                        return Err(Error::IsDirectory);
                    }
                }
            }
        }

        let mut old_fat = [0u16; MAX_FILE_CLUSTERS];
        for (index, &cluster) in chain.clusters[..chain.count].iter().enumerate() {
            old_fat[index] = self.fat_entry_io(device, cache, cluster)?;
            self.set_fat_entry_io(device, cache, cluster, 0)?;
        }
        if let Err(error) = self.commit_fat_batch_io(
            device,
            cache,
            metadata_scratch.as_deref_mut(),
        ) {
            cache.clear();
            self.restore_fat_chain_io(
                device,
                cache,
                &chain.clusters[..chain.count],
                &old_fat[..chain.count],
                metadata_scratch.as_deref_mut(),
            );
            return Err(error);
        }

        cache.clear();
        let mut parent = [0u8; SECTOR_SIZE];
        if let Err(error) = cache.read(self, device, directory_lba, &mut parent) {
            cache.clear();
            self.restore_fat_chain_io(
                device,
                cache,
                &chain.clusters[..chain.count],
                &old_fat[..chain.count],
                metadata_scratch.as_deref_mut(),
            );
            return Err(error);
        }
        let offset = usize::from(directory_offset);
        if offset > SECTOR_SIZE - 32 || !offset.is_multiple_of(32) {
            return Err(Error::InvalidGeometry);
        }
        parent[offset] = 0xe5;
        mark_lfn_prefix(&mut parent, offset);
        if let Err(error) = self.write_checked_io(device, cache, directory_lba, &parent) {
            cache.clear();
            self.restore_fat_chain_io(
                device,
                cache,
                &chain.clusters[..chain.count],
                &old_fat[..chain.count],
                metadata_scratch,
            );
            return Err(error);
        }
        Ok((directory_lba, directory_offset))
    }

    #[inline(never)]
    fn restore_fat_chain_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        clusters: &[u16],
        values: &[u16],
        metadata_scratch: Option<&mut [u8]>,
    ) {
        for (&cluster, &value) in clusters.iter().zip(values.iter()) {
            if self.set_fat_entry_io(device, cache, cluster, value).is_err() {
                return;
            }
        }
        let _ = self.commit_fat_batch_io(device, cache, metadata_scratch);
        cache.clear();
    }

    /// Create a regular file in the fixed root directory; existing names are rejected.
    pub fn create_file<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<File, Error<D::Error>> {
        self.create_file_io(device, &mut SectorCache::new(), path)
    }

    pub fn delete_file<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
        metadata_scratch: Option<&mut [u8]>,
    ) -> Result<(u32, u16), Error<D::Error>> {
        self.delete_file_io(device, &mut SectorCache::new(), path, metadata_scratch)
    }

    fn create_file_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        path: &str,
    ) -> Result<File, Error<D::Error>> {
        let parts = Self::path_parts(path)?;
        let short_name = parts.leaf();
        let directory_cluster = self.resolve_parent_directory_io(device, cache, &parts)?;
        match self.find_directory_file_io(device, cache, directory_cluster, &short_name) {
            Ok(_) => return Err(Error::FileExists),
            Err(Error::IsDirectory) => return Err(Error::IsDirectory),
            Err(Error::FileNotFound) => {}
            Err(error) => return Err(error),
        }
        let long_name = long_name_component(path)?;
        let lfn_count = lfn_entry_count(long_name);
        let (slots, slot_count) = self.find_directory_slots_io(
            device,
            cache,
            directory_cluster,
            lfn_count + 1,
        )?;
        self.write_new_file_entries(
            device,
            cache,
            short_name,
            long_name,
            &slots[..slot_count],
        )
    }

    fn write_new_file_entries<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        short_name: [u8; 11],
        long_name: &[u8],
        slots: &[(u32, u16)],
    ) -> Result<File, Error<D::Error>> {
        let lfn_count = lfn_entry_count(long_name);
        if slots.len() != lfn_count + 1 {
            return Err(Error::InvalidGeometry);
        }
        let checksum = lfn_checksum(short_name);
        for (index, &(lba, offset)) in slots.iter().enumerate() {
            let mut sector = [0u8; SECTOR_SIZE];
            cache.read(self, device, lba, &mut sector)?;
            let offset = usize::from(offset);
            if offset > SECTOR_SIZE - 32 || !offset.is_multiple_of(32) {
                return Err(Error::InvalidGeometry);
            }
            let entry = &mut sector[offset..offset + 32];
            if entry[0] != 0 && entry[0] != 0xe5 {
                return Err(Error::FileExists);
            }
            entry.fill(0);
            if index < lfn_count {
                fill_lfn_entry(
                    entry,
                    long_name,
                    lfn_count - index,
                    lfn_count,
                    checksum,
                );
            } else {
                entry[..11].copy_from_slice(&short_name);
                entry[11] = 0x20;
            }
            self.write_checked_io(device, cache, lba, &sector)?;
        }
        let (directory_lba, directory_offset) = slots[lfn_count];
        Ok(File {
            start_cluster: 0,
            size: 0,
            directory_lba,
            directory_offset,
            short_name,
        })
    }

    #[inline(never)]
    fn write_lfn_entries_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        short_name: [u8; 11],
        long_name: &[u8],
        slots: &[(u32, u16)],
    ) -> Result<(), Error<D::Error>> {
        let lfn_count = lfn_entry_count(long_name);
        if slots.len() != lfn_count {
            return Err(Error::InvalidGeometry);
        }
        let checksum = lfn_checksum(short_name);
        for (index, &(lba, offset)) in slots.iter().enumerate() {
            let mut sector = [0u8; SECTOR_SIZE];
            cache.read(self, device, lba, &mut sector)?;
            let offset = usize::from(offset);
            if offset > SECTOR_SIZE - 32 || !offset.is_multiple_of(32) {
                return Err(Error::InvalidGeometry);
            }
            let entry = &mut sector[offset..offset + 32];
            entry.fill(0);
            fill_lfn_entry(
                entry,
                long_name,
                lfn_count - index,
                lfn_count,
                checksum,
            );
            self.write_checked_io(device, cache, lba, &sector)?;
        }
        Ok(())
    }

    /// Create a subdirectory entry in the fixed root directory.
    /// The new directory occupies one cluster and contains `.` and `..`.
    pub fn create_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
        mut metadata_scratch: Option<&mut [u8]>,
    ) -> Result<u16, Error<D::Error>> {
        self.create_directory_io(
            device,
            &mut SectorCache::new(),
            path,
            metadata_scratch.as_deref_mut(),
        )
    }

    #[inline(never)]
    fn create_directory_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        path: &str,
        mut metadata_scratch: Option<&mut [u8]>,
    ) -> Result<u16, Error<D::Error>> {
        let parts = Self::path_parts(path)?;
        let short_name = parts.leaf();
        let parent_cluster = self.resolve_parent_directory_io(device, cache, &parts)?;
        match self.find_directory_file_io(device, cache, parent_cluster, &short_name) {
            Ok(_) | Err(Error::IsDirectory) => return Err(Error::FileExists),
            Err(Error::FileNotFound) => {}
            Err(error) => return Err(error),
        }
        let long_name = long_name_component(path)?;
        let lfn_count = lfn_entry_count(long_name);
        let (slots, slot_count) = self.find_directory_slots_io(
            device,
            cache,
            parent_cluster,
            lfn_count + 1,
        )?;
        let (directory_lba, directory_offset) = slots[lfn_count];
        let free = self.find_free_clusters_io(device, cache, 1)?;
        let cluster = free[0];
        if let Err(error) = self.commit_fat_append_io(
            device, cache, &free[..1], None, None, metadata_scratch.as_deref_mut(),
        ) { return Err(error); }

        let mut initialized = [0u8; SECTOR_SIZE];
        initialized[..11].copy_from_slice(b".          ");
        initialized[11] = 0x10;
        initialized[26..28].copy_from_slice(&cluster.to_le_bytes());
        initialized[32..43].copy_from_slice(b"..         ");
        initialized[43] = 0x10;
        let mut dotdot = [0u8; SECTOR_SIZE];
        dotdot[..64].copy_from_slice(&initialized[..64]);
        dotdot[58..60].copy_from_slice(&parent_cluster.unwrap_or(0).to_le_bytes());
        let first_lba = self.cluster_sector_lba(cluster, 0)?;
        let write_result = (|| {
            self.write_checked_io(device, cache, first_lba, &dotdot)?;
            for sector_index in 1..self.sectors_per_cluster {
                let lba = self.cluster_sector_lba(cluster, sector_index)?;
                self.write_checked_io(device, cache, lba, &[0u8; SECTOR_SIZE])?;
            }
            let mut parent = [0u8; SECTOR_SIZE];
            cache.read(self, device, directory_lba, &mut parent)?;
            let offset = usize::from(directory_offset);
            if offset > SECTOR_SIZE - 32 || !offset.is_multiple_of(32) { return Err(Error::InvalidGeometry); }
            let entry = &mut parent[offset..offset + 32];
            if entry[0] != 0 && entry[0] != 0xe5 { return Err(Error::FileExists); }
            entry.fill(0);
            entry[..11].copy_from_slice(&short_name);
            entry[11] = 0x10;
            entry[26..28].copy_from_slice(&cluster.to_le_bytes());
            self.write_checked_io(device, cache, directory_lba, &parent)?;
            self.write_lfn_entries_io(
                device,
                cache,
                short_name,
                long_name,
                &slots[..slot_count - 1],
            )
        })();
        if let Err(error) = write_result {
            self.rollback_fat_append_io(device, cache, &free[..1], None, metadata_scratch);
            return Err(error);
        }
        Ok(cluster)
    }

    #[cfg(northstar_fat16_user_abi_test)]
    #[inline(never)]
    fn verify_directory_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        path: &str,
    ) -> Result<(u16, bool, bool), Error<D::Error>> {
        let wanted = short_name(path)?;
        let mut sector = [0u8; SECTOR_SIZE];
        let mut scanned = 0u16;
        for sector_index in 0..self.root_dir_sectors {
            let lba = self.root_start.checked_add(sector_index).ok_or(Error::InvalidGeometry)?;
            cache.read(self, device, lba, &mut sector)?;
            for entry in sector.chunks_exact(32) {
                if scanned == self.root_entries { break; }
                scanned += 1;
                if entry[0] == 0 { return Err(Error::FileNotFound); }
                if entry[0] == 0xe5 || entry[11] == 0x0f || entry[11] & 0x08 != 0 || entry[..11] != wanted { continue; }
                if entry[11] & 0x10 == 0 { return Err(Error::UnsupportedOperation); }
                let cluster = read_u16(entry, 26);
                if cluster < 2 || self.fat_entry_io(device, cache, cluster)? < FAT16_EOC_MIN { return Err(Error::ClusterLoop); }
                let lba = self.cluster_sector_lba(cluster, 0)?;
                cache.read(self, device, lba, &mut sector)?;
                let dot = &sector[..32];
                let dotdot = &sector[32..64];
                let dot_ok = dot[..11] == *b".          " && dot[11] & 0x10 != 0 && read_u16(dot, 26) == cluster && read_u32(dot, 28) == 0;
                let dotdot_ok = dotdot[..11] == *b"..         " && dotdot[11] & 0x10 != 0 && read_u16(dotdot, 26) == 0 && read_u32(dotdot, 28) == 0;
                return Ok((cluster, dot_ok, dotdot_ok));
            }
        }
        Err(Error::FileNotFound)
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
        self.read_file_at_io(device, &mut SectorCache::new(), file, offset, output)
    }

    fn read_file_at_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        file: File,
        offset: usize,
        output: &mut [u8],
    ) -> Result<usize, Error<D::Error>> {
        let chain = self.validate_file_chain_io(device, cache, file)?;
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
        let mut run_lba = 0u32;
        let mut run_start = 0usize;
        let mut run_count = 0usize;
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
                let copied = source_end - source_start;
                if source_start == 0 && copied == SECTOR_SIZE {
                    if run_count != 0
                        && (run_lba.checked_add(run_count as u32) != Some(lba)
                            || written != run_start + run_count * SECTOR_SIZE
                            || run_count == MAX_TRANSFER_SECTORS)
                    {
                        self.read_data_sectors_checked(
                            device,
                            run_lba,
                            &mut output[run_start..run_start + run_count * SECTOR_SIZE],
                        )?;
                        run_count = 0;
                    }
                    if run_count == 0 {
                        run_lba = lba;
                        run_start = written;
                    }
                    run_count += 1;
                    written += SECTOR_SIZE;
                    continue;
                }
                if run_count != 0 {
                    self.read_data_sectors_checked(
                        device,
                        run_lba,
                        &mut output[run_start..run_start + run_count * SECTOR_SIZE],
                    )?;
                    run_count = 0;
                }
                cache.read(self, device, lba, &mut sector)?;
                output[written..written + copied]
                    .copy_from_slice(&sector[source_start..source_end]);
                written += copied;
            }
        }
        if run_count != 0 {
            self.read_data_sectors_checked(
                device,
                run_lba,
                &mut output[run_start..run_start + run_count * SECTOR_SIZE],
            )?;
        }
        if written != amount {
            return Err(Error::ChainTooShort);
        }
        Ok(written)
    }

    /// Append a bounded byte range and publish its size only after data and FAT writes succeed.
    pub fn write_file_at<D: SectorDevice>(
        &self,
        device: &mut D,
        file: &mut File,
        offset: usize,
        input: &[u8],
    ) -> Result<usize, Error<D::Error>> {
        self.write_file_at_io(device, &mut SectorCache::new(), file, offset, input, None)
    }

    fn write_file_at_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        file: &mut File,
        offset: usize,
        input: &[u8],
        mut metadata_scratch: Option<&mut [u8]>,
    ) -> Result<usize, Error<D::Error>> {
        if input.len() > MAX_WRITE_BYTES {
            return Err(Error::WriteTooLarge);
        }
        if offset != file.len() {
            return Err(Error::UnsupportedOperation);
        }
        if input.is_empty() {
            return Ok(0);
        }
        let new_size = offset.checked_add(input.len()).ok_or(Error::FileTooLarge)?;
        if new_size > MAX_FILE_BYTES {
            return Err(Error::FileTooLarge);
        }
        self.validate_file_record_io(device, cache, *file)?;
        let chain = self.validate_file_chain_io(device, cache, *file)?;
        let cluster_bytes = usize::try_from(
            self.sectors_per_cluster
                .checked_mul(SECTOR_SIZE as u32)
                .ok_or(Error::InvalidGeometry)?,
        )
        .map_err(|_| Error::InvalidGeometry)?;
        let needed_clusters = new_size
            .checked_add(cluster_bytes - 1)
            .ok_or(Error::FileTooLarge)?
            / cluster_bytes;
        if chain.count > needed_clusters {
            return Err(Error::UnsupportedOperation);
        }
        let tail_metadata = if chain.count != 0 {
            let tail = chain.clusters[chain.count - 1];
            let value = self.fat_entry_io(device, cache, tail)?;
            if value < FAT16_EOC_MIN {
                return Err(Error::UnsupportedOperation);
            }
            Some((tail, value))
        } else {
            None
        };
        let additional_count = needed_clusters - chain.count;
        let additional = self.find_free_clusters_io(device, cache, additional_count)?;
        let mut clusters = [0u16; MAX_FILE_CLUSTERS];
        clusters[..chain.count].copy_from_slice(&chain.clusters[..chain.count]);
        clusters[chain.count..needed_clusters].copy_from_slice(&additional[..additional_count]);

        let rollback_tail = if additional_count != 0 {
            tail_metadata
        } else {
            None
        };

        let mut directory = [0u8; SECTOR_SIZE];
        cache.read(self, device, file.directory_lba, &mut directory)?;
        let entry_offset = usize::from(file.directory_offset);
        if entry_offset > SECTOR_SIZE - 32 || !entry_offset.is_multiple_of(32) {
            return Err(Error::InvalidGeometry);
        }
        let current_entry = &directory[entry_offset..entry_offset + 32];
        if current_entry[0] == 0
            || current_entry[0] == 0xe5
            || current_entry[11] & 0x19 != 0
            || current_entry[..11] != file.short_name
            || read_u16(current_entry, 26) != file.start_cluster
            || read_u32(current_entry, 28) != file.size
        {
            return Err(Error::UnsupportedOperation);
        }

        self.write_file_data(device, &clusters[..needed_clusters], offset, input)?;

        self.commit_fat_append_io(
            device,
            cache,
            &additional[..additional_count],
            if chain.count == 0 {
                None
            } else {
                Some(chain.clusters[chain.count - 1])
            },
            rollback_tail,
            metadata_scratch.as_deref_mut(),
        )?;

        let mut directory_update = directory;
        let entry = &mut directory_update[entry_offset..entry_offset + 32];
        let start_cluster = if file.start_cluster == 0 && additional_count != 0 {
            additional[0]
        } else {
            file.start_cluster
        };
        entry[26..28].copy_from_slice(&start_cluster.to_le_bytes());
        entry[28..32].copy_from_slice(&(new_size as u32).to_le_bytes());
        if let Err(error) =
            self.write_checked_io(device, cache, file.directory_lba, &directory_update)
        {
            cache.clear();
            let mut directory_restored = self
                .write_checked_io(device, cache, file.directory_lba, &directory)
                .is_ok();
            if !directory_restored {
                let mut observed = [0u8; SECTOR_SIZE];
                cache.clear();
                directory_restored = cache
                    .read(self, device, file.directory_lba, &mut observed)
                    .is_ok()
                    && observed == directory;
            }
            if directory_restored {
                self.rollback_fat_append_io(
                    device,
                    cache,
                    &additional[..additional_count],
                    rollback_tail,
                    metadata_scratch,
                );
            }
            return Err(error);
        }
        file.start_cluster = start_cluster;
        file.size = new_size as u32;
        Ok(input.len())
    }

    fn truncate_file_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        file: &mut File,
        new_size: usize,
        mut metadata_scratch: Option<&mut [u8]>,
    ) -> Result<(), Error<D::Error>> {
        if new_size > file.len() {
            return self.extend_file_io(device, cache, file, new_size, metadata_scratch);
        }
        self.validate_file_record_io(device, cache, *file)?;
        let chain = self.validate_file_chain_io(device, cache, *file)?;
        let cluster_bytes = usize::try_from(
            self.sectors_per_cluster
                .checked_mul(SECTOR_SIZE as u32)
                .ok_or(Error::InvalidGeometry)?,
        )
        .map_err(|_| Error::InvalidGeometry)?;
        let keep_count = new_size
            .checked_add(cluster_bytes - 1)
            .ok_or(Error::FileTooLarge)?
            / cluster_bytes;
        if keep_count > chain.count {
            return Err(Error::UnsupportedOperation);
        }

        let mut directory = [0u8; SECTOR_SIZE];
        cache.read(self, device, file.directory_lba, &mut directory)?;
        let entry_offset = usize::from(file.directory_offset);
        if entry_offset > SECTOR_SIZE - 32 || !entry_offset.is_multiple_of(32) {
            return Err(Error::InvalidGeometry);
        }
        let current_entry = &directory[entry_offset..entry_offset + 32];
        if current_entry[0] == 0
            || current_entry[0] == 0xe5
            || current_entry[11] & 0x19 != 0
            || current_entry[..11] != file.short_name
            || read_u16(current_entry, 26) != file.start_cluster
            || read_u32(current_entry, 28) != file.size
        {
            return Err(Error::UnsupportedOperation);
        }

        let mut old_fat = [0u16; MAX_FILE_CLUSTERS];
        for (index, &cluster) in chain.clusters[..chain.count].iter().enumerate() {
            old_fat[index] = self.fat_entry_io(device, cache, cluster)?;
        }
        if keep_count > 0 {
            self.set_fat_entry_io(
                device,
                cache,
                chain.clusters[keep_count - 1],
                FAT16_EOC_MIN,
            )?;
        }
        for &cluster in &chain.clusters[keep_count..chain.count] {
            self.set_fat_entry_io(device, cache, cluster, 0)?;
        }
        if let Err(error) = self.commit_fat_batch_io(device, cache, metadata_scratch.as_deref_mut()) {
            cache.clear();
            for (index, &cluster) in chain.clusters[..chain.count].iter().enumerate() {
                let _ = self.set_fat_entry_io(device, cache, cluster, old_fat[index]);
            }
            let _ = self.commit_fat_batch_io(device, cache, metadata_scratch.as_deref_mut());
            return Err(error);
        }

        let mut directory_update = directory;
        let entry = &mut directory_update[entry_offset..entry_offset + 32];
        let start_cluster = if keep_count == 0 { 0 } else { chain.clusters[0] };
        entry[26..28].copy_from_slice(&start_cluster.to_le_bytes());
        entry[28..32].copy_from_slice(&(new_size as u32).to_le_bytes());
        if let Err(error) = self.write_checked_io(device, cache, file.directory_lba, &directory_update) {
            cache.clear();
            for (index, &cluster) in chain.clusters[..chain.count].iter().enumerate() {
                let _ = self.set_fat_entry_io(device, cache, cluster, old_fat[index]);
            }
            let _ = self.commit_fat_batch_io(device, cache, metadata_scratch.as_deref_mut());
            return Err(error);
        }
        file.start_cluster = start_cluster;
        file.size = new_size as u32;
        Ok(())
    }

    #[inline(never)]
    fn extend_file_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        file: &mut File,
        new_size: usize,
        mut metadata_scratch: Option<&mut [u8]>,
    ) -> Result<(), Error<D::Error>> {
        self.validate_file_record_io(device, cache, *file)?;
        let chain = self.validate_file_chain_io(device, cache, *file)?;
        let cluster_bytes = usize::try_from(
            self.sectors_per_cluster
                .checked_mul(SECTOR_SIZE as u32)
                .ok_or(Error::InvalidGeometry)?,
        )
        .map_err(|_| Error::InvalidGeometry)?;
        let needed_clusters = new_size
            .checked_add(cluster_bytes - 1)
            .ok_or(Error::FileTooLarge)?
            / cluster_bytes;
        if needed_clusters <= chain.count || needed_clusters > MAX_FILE_CLUSTERS {
            return Err(Error::UnsupportedOperation);
        }
        let additional_count = needed_clusters - chain.count;
        let additional = self.find_free_clusters_io(device, cache, additional_count)?;
        let mut clusters = [0u16; MAX_FILE_CLUSTERS];
        clusters[..chain.count].copy_from_slice(&chain.clusters[..chain.count]);
        clusters[chain.count..needed_clusters].copy_from_slice(&additional[..additional_count]);
        let old_tail = if chain.count == 0 {
            None
        } else {
            let tail = chain.clusters[chain.count - 1];
            let value = self.fat_entry_io(device, cache, tail)?;
            if value < FAT16_EOC_MIN {
                return Err(Error::UnsupportedOperation);
            }
            Some((tail, value))
        };

        self.write_zero_file_data(
            device,
            &clusters[..needed_clusters],
            file.len(),
            new_size - file.len(),
        )?;
        self.commit_fat_append_io(
            device,
            cache,
            &additional[..additional_count],
            old_tail.map(|(tail, _)| tail),
            old_tail,
            metadata_scratch.as_deref_mut(),
        )?;

        let mut directory = [0u8; SECTOR_SIZE];
        cache.read(self, device, file.directory_lba, &mut directory)?;
        let entry_offset = usize::from(file.directory_offset);
        if entry_offset > SECTOR_SIZE - 32 || !entry_offset.is_multiple_of(32) {
            self.rollback_fat_append_io(
                device,
                cache,
                &additional[..additional_count],
                old_tail,
                metadata_scratch.as_deref_mut(),
            );
            return Err(Error::InvalidGeometry);
        }
        let current_entry = &directory[entry_offset..entry_offset + 32];
        if current_entry[0] == 0
            || current_entry[0] == 0xe5
            || current_entry[11] & 0x19 != 0
            || current_entry[..11] != file.short_name
            || read_u16(current_entry, 26) != file.start_cluster
            || read_u32(current_entry, 28) != file.size
        {
            self.rollback_fat_append_io(
                device,
                cache,
                &additional[..additional_count],
                old_tail,
                metadata_scratch.as_deref_mut(),
            );
            return Err(Error::UnsupportedOperation);
        }

        let mut directory_update = directory;
        let entry = &mut directory_update[entry_offset..entry_offset + 32];
        let start_cluster = if file.start_cluster == 0 {
            additional[0]
        } else {
            file.start_cluster
        };
        entry[26..28].copy_from_slice(&start_cluster.to_le_bytes());
        entry[28..32].copy_from_slice(&(new_size as u32).to_le_bytes());
        if let Err(error) = self.write_checked_io(device, cache, file.directory_lba, &directory_update)
        {
            cache.clear();
            let _ = self.write_checked_io(device, cache, file.directory_lba, &directory);
            self.rollback_fat_append_io(
                device,
                cache,
                &additional[..additional_count],
                old_tail,
                metadata_scratch.as_deref_mut(),
            );
            return Err(error);
        }
        file.start_cluster = start_cluster;
        file.size = new_size as u32;
        Ok(())
    }

    #[inline(never)]
    fn write_zero_file_data<D: SectorDevice>(
        &self,
        device: &mut D,
        clusters: &[u16],
        offset: usize,
        length: usize,
    ) -> Result<(), Error<D::Error>> {
        let cluster_bytes = usize::try_from(
            self.sectors_per_cluster
                .checked_mul(SECTOR_SIZE as u32)
                .ok_or(Error::InvalidGeometry)?,
        )
        .map_err(|_| Error::InvalidGeometry)?;
        let mut written = 0usize;
        let zero_sector = [0u8; SECTOR_SIZE];
        while written < length {
            let position = offset.checked_add(written).ok_or(Error::FileTooLarge)?;
            let start = position % SECTOR_SIZE;
            if start != 0 {
                let lba = self.file_position_lba(clusters, cluster_bytes, position)?;
                let mut sector = [0u8; SECTOR_SIZE];
                self.read_checked(device, lba, &mut sector)?;
                let amount = core::cmp::min(length - written, SECTOR_SIZE - start);
                sector[start..start + amount].fill(0);
                self.write_data_sectors_deferred_checked(device, lba, &sector)?;
                written += amount;
            } else if length - written >= SECTOR_SIZE {
                let lba = self.file_position_lba(clusters, cluster_bytes, position)?;
                self.write_data_sectors_deferred_checked(device, lba, &zero_sector)?;
                written += SECTOR_SIZE;
            } else {
                let lba = self.file_position_lba(clusters, cluster_bytes, position)?;
                let mut sector = [0u8; SECTOR_SIZE];
                self.read_checked(device, lba, &mut sector)?;
                sector[..length - written].fill(0);
                self.write_data_sectors_deferred_checked(device, lba, &sector)?;
                written = length;
            }
        }
        device.flush().map_err(Error::DeviceWrite)
    }

    fn validate_file_record<D: SectorDevice>(
        &self,
        device: &mut D,
        file: File,
    ) -> Result<(), Error<D::Error>> {
        self.validate_file_record_io(device, &mut SectorCache::new(), file)
    }

    fn validate_file_record_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        file: File,
    ) -> Result<(), Error<D::Error>> {
        let in_root = file.directory_lba >= self.root_start
            && file.directory_lba < self.root_start + self.root_dir_sectors;
        let in_data = file.directory_lba >= self.data_start
            && file.directory_lba < self.total_sectors;
        if (!in_root && !in_data)
            || usize::from(file.directory_offset) > SECTOR_SIZE - 32
            || !usize::from(file.directory_offset).is_multiple_of(32)
        {
            return Err(Error::UnsupportedOperation);
        }
        let mut sector = [0u8; SECTOR_SIZE];
        cache.read(self, device, file.directory_lba, &mut sector)?;
        let offset = usize::from(file.directory_offset);
        let entry = &sector[offset..offset + 32];
        if entry[0] == 0
            || entry[0] == 0xe5
            || entry[11] & 0x19 != 0
            || entry[..11] != file.short_name
            || read_u16(entry, 26) != file.start_cluster
            || read_u32(entry, 28) != file.size
        {
            return Err(if entry[11] & 0x01 != 0 {
                Error::ReadOnly
            } else {
                Error::UnsupportedOperation
            });
        }
        Ok(())
    }

    fn write_file_data<D: SectorDevice>(
        &self,
        device: &mut D,
        clusters: &[u16],
        offset: usize,
        input: &[u8],
    ) -> Result<(), Error<D::Error>> {
        let cluster_bytes = usize::try_from(
            self.sectors_per_cluster
                .checked_mul(SECTOR_SIZE as u32)
                .ok_or(Error::InvalidGeometry)?,
        )
        .map_err(|_| Error::InvalidGeometry)?;
        let mut consumed = 0usize;
        let first_amount = core::cmp::min(input.len(), SECTOR_SIZE - offset % SECTOR_SIZE);
        if first_amount != SECTOR_SIZE {
            let lba = self.file_position_lba(clusters, cluster_bytes, offset)?;
            let mut sector = [0u8; SECTOR_SIZE];
            self.read_checked(device, lba, &mut sector)?;
            let start = offset % SECTOR_SIZE;
            sector[start..start + first_amount].copy_from_slice(&input[..first_amount]);
            self.write_data_sectors_deferred_checked(device, lba, &sector)?;
            consumed = first_amount;
        }
        let full_end = consumed
            .checked_add((input.len() - consumed) / SECTOR_SIZE * SECTOR_SIZE)
            .ok_or(Error::FileTooLarge)?;
        while consumed < full_end {
            let file_position = offset.checked_add(consumed).ok_or(Error::FileTooLarge)?;
            let lba = self.file_position_lba(clusters, cluster_bytes, file_position)?;
            let mut run_end = consumed + SECTOR_SIZE;
            while run_end < full_end && run_end - consumed < MAX_WRITE_BYTES {
                let next_position = offset.checked_add(run_end).ok_or(Error::FileTooLarge)?;
                let next_lba = self.file_position_lba(clusters, cluster_bytes, next_position)?;
                if next_lba
                    != lba
                        .checked_add(((run_end - consumed) / SECTOR_SIZE) as u32)
                        .ok_or(Error::InvalidGeometry)?
                {
                    break;
                }
                run_end += SECTOR_SIZE;
            }
            self.write_data_sectors_deferred_checked(device, lba, &input[consumed..run_end])?;
            consumed = run_end;
        }
        if consumed < input.len() {
            let file_position = offset.checked_add(consumed).ok_or(Error::FileTooLarge)?;
            let lba = self.file_position_lba(clusters, cluster_bytes, file_position)?;
            let mut sector = [0u8; SECTOR_SIZE];
            self.read_checked(device, lba, &mut sector)?;
            let amount = input.len() - consumed;
            sector[..amount].copy_from_slice(&input[consumed..]);
            self.write_data_sectors_deferred_checked(device, lba, &sector)?;
        }
        device.flush().map_err(Error::DeviceWrite)
    }

    fn file_position_lba<E>(
        &self,
        clusters: &[u16],
        cluster_bytes: usize,
        file_position: usize,
    ) -> Result<u32, Error<E>> {
        let cluster_index = file_position / cluster_bytes;
        let offset_in_cluster = file_position % cluster_bytes;
        let sector_index = offset_in_cluster / SECTOR_SIZE;
        let cluster = *clusters.get(cluster_index).ok_or(Error::NoSpace)?;
        self.cluster_sector_lba(cluster, sector_index as u32)
    }

    fn read_data_sectors_checked<D: SectorDevice>(
        &self,
        device: &mut D,
        lba: u32,
        sectors: &mut [u8],
    ) -> Result<(), Error<D::Error>> {
        self.check_sector_transfer(device.sector_count(), lba, sectors.len())?;
        device.read_sectors(lba, sectors).map_err(Error::Device)
    }

    fn write_data_sectors_deferred_checked<D: SectorDevice>(
        &self,
        device: &mut D,
        lba: u32,
        sectors: &[u8],
    ) -> Result<(), Error<D::Error>> {
        self.check_sector_transfer(device.sector_count(), lba, sectors.len())?;
        device
            .write_sectors_deferred(lba, sectors)
            .map_err(Error::DeviceWrite)
    }

    fn check_sector_transfer<E>(
        &self,
        device_sectors: u32,
        lba: u32,
        bytes: usize,
    ) -> Result<(), Error<E>> {
        let count = u32::try_from(bytes / SECTOR_SIZE).map_err(|_| Error::VolumeOutOfRange)?;
        let end = lba.checked_add(count).ok_or(Error::VolumeOutOfRange)?;
        if valid_sector_transfer(lba, self.total_sectors, bytes).is_none()
            || valid_sector_transfer(lba, self.device_sectors, bytes).is_none()
            || valid_sector_transfer(lba, device_sectors, bytes).is_none()
            || end > LBA28_SECTOR_LIMIT
        {
            return Err(Error::VolumeOutOfRange);
        }
        Ok(())
    }

    fn cluster_sector_lba<E>(&self, cluster: u16, sector_index: u32) -> Result<u32, Error<E>> {
        if cluster < 2 || u32::from(cluster) > self.cluster_count + 1 {
            return Err(Error::ClusterOutOfRange);
        }
        if sector_index >= self.sectors_per_cluster {
            return Err(Error::InvalidGeometry);
        }
        let cluster_lba = self
            .data_start
            .checked_add(
                (u32::from(cluster) - 2)
                    .checked_mul(self.sectors_per_cluster)
                    .ok_or(Error::InvalidGeometry)?,
            )
            .ok_or(Error::InvalidGeometry)?;
        cluster_lba
            .checked_add(sector_index)
            .ok_or(Error::InvalidGeometry)
    }

    fn find_free_clusters<D: SectorDevice>(
        &self,
        device: &mut D,
        needed: usize,
    ) -> Result<[u16; MAX_FILE_CLUSTERS], Error<D::Error>> {
        self.find_free_clusters_io(device, &mut SectorCache::new(), needed)
    }

    fn find_free_clusters_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        needed: usize,
    ) -> Result<[u16; MAX_FILE_CLUSTERS], Error<D::Error>> {
        let mut free = [0u16; MAX_FILE_CLUSTERS];
        if needed > free.len() {
            return Err(Error::FileTooLarge);
        }
        if needed == 0 {
            return Ok(free);
        }
        let mut found = 0usize;
        let mut copies = [[0u8; SECTOR_SIZE]; 2];
        for sector_index in 0..self.sectors_per_fat {
            for (copy, sector) in copies[..self.fat_count as usize].iter_mut().enumerate() {
                let lba = self
                    .fat_start
                    .checked_add(
                        (copy as u32)
                            .checked_mul(self.sectors_per_fat)
                            .ok_or(Error::InvalidGeometry)?,
                    )
                    .and_then(|start| start.checked_add(sector_index))
                    .ok_or(Error::InvalidGeometry)?;
                cache.read(self, device, lba, sector)?;
            }
            let first_cluster = sector_index * (SECTOR_SIZE as u32 / 2);
            for index in 0..SECTOR_SIZE / 2 {
                let cluster = first_cluster + index as u32;
                if cluster < 2 || cluster > self.cluster_count + 1 {
                    continue;
                }
                let offset = index * 2;
                let is_free =
                    (0..self.fat_count as usize).all(|copy| read_u16(&copies[copy], offset) == 0);
                if is_free {
                    free[found] = cluster as u16;
                    found += 1;
                    if found == needed {
                        return Ok(free);
                    }
                }
            }
        }
        Err(Error::NoSpace)
    }

    fn commit_fat_append_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        new_clusters: &[u16],
        old_tail_cluster: Option<u16>,
        old_tail: Option<(u16, u16)>,
        mut scratch: Option<&mut [u8]>,
    ) -> Result<(), Error<D::Error>> {
        let staged = (|| {
            for (index, &cluster) in new_clusters.iter().enumerate() {
                let next = new_clusters.get(index + 1).copied().unwrap_or(u16::MAX);
                self.set_fat_entry_io(device, cache, cluster, next)?;
            }
            if let (Some(tail), Some(&first)) = (old_tail_cluster, new_clusters.first()) {
                self.set_fat_entry_io(device, cache, tail, first)?;
            }
            self.commit_fat_batch_io(device, cache, scratch.as_deref_mut())
        })();
        if let Err(error) = staged {
            cache.clear();
            self.rollback_fat_append_io(device, cache, new_clusters, old_tail, scratch);
            return Err(error);
        }
        Ok(())
    }

    #[inline(never)]
    fn rollback_fat_append_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        new_clusters: &[u16],
        old_tail: Option<(u16, u16)>,
        mut scratch: Option<&mut [u8]>,
    ) {
        cache.clear();
        // Restore the old tail durably before freeing any cluster reachable
        // from an on-disk copy. A persistent restore failure keeps them held.
        let tail_restored = match old_tail {
            Some((tail, value)) => (|| {
                self.set_fat_entry_io(device, cache, tail, value)?;
                self.commit_fat_batch_io(device, cache, scratch.as_deref_mut())
            })()
            .is_ok(),
            None => true,
        };
        cache.clear();
        if tail_restored {
            let _ = (|| {
                for &cluster in new_clusters.iter().rev() {
                    self.set_fat_entry_io(device, cache, cluster, 0)?;
                }
                self.commit_fat_batch_io(device, cache, scratch)
            })();
            cache.clear();
        }
    }

    #[inline(never)]
    fn set_fat_entry_all<D: SectorDevice>(
        &self,
        device: &mut D,
        cluster: u16,
        value: u16,
    ) -> Result<(), Error<D::Error>> {
        self.set_fat_entry_io(device, &mut SectorCache::new(), cluster, value)
    }

    fn set_fat_entry_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        cluster: u16,
        value: u16,
    ) -> Result<(), Error<D::Error>> {
        let byte_offset = u32::from(cluster)
            .checked_mul(2)
            .ok_or(Error::InvalidFatTable)?;
        let sector_index = byte_offset / SECTOR_SIZE as u32;
        if sector_index >= self.sectors_per_fat {
            return Err(Error::InvalidFatTable);
        }
        let offset = (byte_offset % SECTOR_SIZE as u32) as usize;
        for copy in 0..self.fat_count {
            let lba = self
                .fat_start
                .checked_add(
                    copy.checked_mul(self.sectors_per_fat)
                        .ok_or(Error::InvalidGeometry)?,
                )
                .and_then(|start| start.checked_add(sector_index))
                .ok_or(Error::InvalidGeometry)?;
            let mut sector = [0u8; SECTOR_SIZE];
            cache.read(self, device, lba, &mut sector)?;
            sector[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
            cache.stage(lba, sector);
        }
        Ok(())
    }

    fn commit_fat_batch_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        scratch: Option<&mut [u8]>,
    ) -> Result<(), Error<D::Error>> {
        // Copy scratch may alias neither a cache slot nor caller input. Split
        // larger dirty sets by physical LBA, not by allocation-chain order.
        let mut scratch = scratch;
        for copy in 0..self.fat_count {
            let start = self
                .fat_start
                .checked_add(
                    copy.checked_mul(self.sectors_per_fat)
                        .ok_or(Error::InvalidGeometry)?,
                )
                .ok_or(Error::InvalidGeometry)?;
            let end = start
                .checked_add(self.sectors_per_fat)
                .ok_or(Error::InvalidGeometry)?;
            let mut dirty = [0usize; 8];
            let mut dirty_count = 0;
            for (index, entry) in cache.entries.iter().enumerate() {
                if entry.valid && entry.dirty && entry.lba >= start && entry.lba < end {
                    dirty[dirty_count] = index;
                    dirty_count += 1;
                }
            }
            dirty[..dirty_count].sort_unstable_by_key(|&index| cache.entries[index].lba);
            if let Some(buffer) = scratch.as_deref_mut() {
                let capacity = buffer.len() / SECTOR_SIZE;
                let mut first = 0;
                while first < dirty_count {
                    let lba = cache.entries[dirty[first]].lba;
                    let mut count = 1;
                    while first + count < dirty_count
                        && count < capacity
                        && cache.entries[dirty[first + count]].lba == lba + count as u32
                    {
                        count += 1;
                    }
                    for (offset, &index) in dirty[first..first + count].iter().enumerate() {
                        let at = offset * SECTOR_SIZE;
                        buffer[at..at + SECTOR_SIZE]
                            .copy_from_slice(&cache.entries[index].sector);
                    }
                    self.write_data_sectors_deferred_checked(
                        device,
                        lba,
                        &buffer[..count * SECTOR_SIZE],
                    )?;
                    first += count;
                }
            } else {
                for &index in &dirty[..dirty_count] {
                    let entry = cache.entries[index];
                    self.write_deferred_checked(device, entry.lba, &entry.sector)?;
                }
            }
        }
        device.flush().map_err(Error::DeviceWrite)?;
        for entry in &mut cache.entries {
            entry.dirty = false;
        }
        Ok(())
    }

    /// Copy regular-file short names from the fixed root directory into a bounded output.
    /// Directories, volume labels, deleted entries, and long-name records are skipped.
    pub fn list_root_files<D: SectorDevice>(
        &self,
        device: &mut D,
        output: &mut [[u8; 11]],
    ) -> Result<usize, Error<D::Error>> {
        self.list_root_files_io(device, &mut SectorCache::new(), output)
    }

    pub fn list_root_long_names<D: SectorDevice>(
        &self,
        device: &mut D,
        output: &mut [LongName],
    ) -> Result<usize, Error<D::Error>> {
        self.list_long_names_io(device, &mut SectorCache::new(), None, output)
    }

    pub fn list_directory_long_names<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
        output: &mut [LongName],
    ) -> Result<usize, Error<D::Error>> {
        let parts = Self::path_parts(path)?;
        let mut cache = SectorCache::new();
        let parent = self.resolve_parent_directory_io(device, &mut cache, &parts)?;
        let cluster = self.find_directory_cluster_io(device, &mut cache, parent, &parts.leaf())?;
        self.list_long_names_io(device, &mut cache, Some(cluster), output)
    }

    fn list_root_files_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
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
            cache.read(self, device, lba, &mut sector)?;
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

    fn list_long_names_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        directory_cluster: Option<u16>,
        output: &mut [LongName],
    ) -> Result<usize, Error<D::Error>> {
        let mut sector = [0u8; SECTOR_SIZE];
        let mut pending = [0u8; MAX_LFN_BYTES];
        let mut pending_len = 0usize;
        let mut pending_valid = false;
        let mut pending_checksum = 0u8;
        let mut count = 0usize;
        let mut scanned = 0u32;
        let (sector_count, entry_limit, chain) = if let Some(cluster) = directory_cluster {
            let chain = self.directory_chain_io(device, cache, cluster)?;
            (chain.count * self.sectors_per_cluster as usize, u32::MAX, Some(chain))
        } else {
            (self.root_dir_sectors as usize, u32::from(self.root_entries), None)
        };
        for sector_index in 0..sector_count {
            let lba = if let Some(chain) = &chain {
                self.cluster_sector_lba(
                    chain.clusters[sector_index / self.sectors_per_cluster as usize],
                    (sector_index % self.sectors_per_cluster as usize) as u32,
                )?
            } else {
                self.root_start.checked_add(sector_index as u32).ok_or(Error::InvalidGeometry)?
            };
            cache.read(self, device, lba, &mut sector)?;
            for entry in sector.chunks_exact(32) {
                if scanned == entry_limit || entry[0] == 0 {
                    return Ok(count);
                }
                scanned += 1;
                if entry[0] == 0xe5 {
                    pending_len = 0;
                    pending_valid = false;
                    continue;
                }
                if entry[11] == 0x0f {
                    let ordinal = usize::from(entry[0] & 0x1f);
                    if ordinal == 0 || ordinal > MAX_LFN_ENTRIES {
                        pending_valid = false;
                        continue;
                    }
                    if entry[0] & 0x40 != 0 {
                        pending = [0; MAX_LFN_BYTES];
                        pending_len = 0;
                        pending_valid = true;
                        pending_checksum = entry[13];
                    }
                    if !pending_valid {
                        continue;
                    }
                    let start = (ordinal - 1) * 13;
                    for index in 0..13 {
                        let offset = if index < 5 { 1 + index * 2 } else if index < 11 { 14 + (index - 5) * 2 } else { 28 + (index - 11) * 2 };
                        let unit = read_u16(entry, offset);
                        if unit == 0 {
                            pending_len = core::cmp::max(pending_len, start + index);
                            break;
                        }
                        if unit == 0xffff || unit > 0x7f || start + index >= MAX_LFN_BYTES {
                            pending_valid = false;
                            break;
                        }
                        pending[start + index] = unit as u8;
                        pending_len = core::cmp::max(pending_len, start + index + 1);
                    }
                    continue;
                }
                if entry[11] & 0x18 != 0 {
                    pending_valid = false;
                    continue;
                }
                if count == output.len() {
                    return Err(Error::RootDirectoryTooLarge);
                }
                let short = entry[..11].try_into().map_err(|_| Error::InvalidGeometry)?;
                if pending_valid && pending_checksum == lfn_checksum(short) && pending_len != 0 {
                    output[count] = LongName { bytes: pending, len: pending_len as u8 };
                } else {
                    let mut bytes = [0u8; MAX_LFN_BYTES];
                    let len = short_name_display(short, &mut bytes);
                    output[count] = LongName { bytes, len: len as u8 };
                }
                count += 1;
                pending_len = 0;
                pending_valid = false;
            }
        }
        Ok(count)
    }

    fn validate_file_chain<D: SectorDevice>(
        &self,
        device: &mut D,
        file: File,
    ) -> Result<ClusterChain, Error<D::Error>> {
        self.validate_file_chain_io(device, &mut SectorCache::new(), file)
    }

    fn validate_file_chain_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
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
            let next = self.fat_entry_io(device, cache, current)?;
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
    ) -> Result<(u16, u32, u32, u16), Error<D::Error>> {
        self.find_root_file_io(device, &mut SectorCache::new(), wanted)
    }

    fn find_root_file_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        wanted: &[u8; 11],
    ) -> Result<(u16, u32, u32, u16), Error<D::Error>> {
        self.find_directory_file_io(device, cache, None, wanted)
    }

    #[inline(never)]
    fn directory_chain_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        start_cluster: u16,
    ) -> Result<ClusterChain, Error<D::Error>> {
        let mut chain = ClusterChain::EMPTY;
        let max_cluster = self.cluster_count + 1;
        let mut current = start_cluster;
        loop {
            if current < 2 || u32::from(current) > max_cluster {
                return Err(Error::ClusterOutOfRange);
            }
            if chain.clusters[..chain.count].contains(&current) {
                return Err(Error::ClusterLoop);
            }
            if chain.count == chain.clusters.len() {
                return Err(Error::FileTooLarge);
            }
            chain.clusters[chain.count] = current;
            chain.count += 1;
            let next = self.fat_entry_io(device, cache, current)?;
            if next >= FAT16_EOC_MIN {
                return Ok(chain);
            }
            self.validate_next_cluster(next, max_cluster, &chain.clusters[..chain.count])?;
            current = next;
        }
    }

    #[inline(never)]
    fn directory_parent_cluster_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        cluster: u16,
    ) -> Result<Option<u16>, Error<D::Error>> {
        if cluster < 2 {
            return Err(Error::InvalidStartCluster);
        }
        let lba = self.cluster_sector_lba(cluster, 0)?;
        let mut sector = [0u8; SECTOR_SIZE];
        cache.read(self, device, lba, &mut sector)?;
        let dot = &sector[..32];
        let dotdot = &sector[32..64];
        if dot[..11] != *b".          "
            || dot[11] & 0x10 == 0
            || read_u16(dot, 26) != cluster
            || dotdot[..11] != *b"..         "
            || dotdot[11] & 0x10 == 0
        {
            return Err(Error::UnsupportedOperation);
        }
        let parent = read_u16(dotdot, 26);
        if parent == 0 {
            Ok(None)
        } else if parent < 2 {
            Err(Error::InvalidStartCluster)
        } else {
            Ok(Some(parent))
        }
    }

    #[inline(never)]
    fn directory_contains_cluster_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        mut directory: Option<u16>,
        wanted: u16,
    ) -> Result<bool, Error<D::Error>> {
        let mut seen = [0u16; MAX_FILE_CLUSTERS];
        let mut count = 0usize;
        while let Some(cluster) = directory {
            if cluster == wanted {
                return Ok(true);
            }
            if count == seen.len() || seen[..count].contains(&cluster) {
                return Err(Error::ClusterLoop);
            }
            seen[count] = cluster;
            count += 1;
            directory = self.directory_parent_cluster_io(device, cache, cluster)?;
        }
        Ok(false)
    }

    #[inline(never)]
    fn update_directory_parent_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        cluster: u16,
        parent: Option<u16>,
    ) -> Result<(), Error<D::Error>> {
        let lba = self.cluster_sector_lba(cluster, 0)?;
        let mut sector = [0u8; SECTOR_SIZE];
        cache.read(self, device, lba, &mut sector)?;
        let dot = &sector[..32];
        let dotdot = &sector[32..64];
        if dot[..11] != *b".          "
            || dot[11] & 0x10 == 0
            || read_u16(dot, 26) != cluster
            || dotdot[..11] != *b"..         "
            || dotdot[11] & 0x10 == 0
        {
            return Err(Error::UnsupportedOperation);
        }
        sector[58..60].copy_from_slice(&parent.unwrap_or(0).to_le_bytes());
        self.write_checked_io(device, cache, lba, &sector)
    }

    #[inline(never)]
    fn find_lfn_source_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        directory_cluster: Option<u16>,
        wanted: &[u8; 11],
    ) -> Result<LfnSource, Error<D::Error>> {
        let mut sector = [0u8; SECTOR_SIZE];
        let mut pending = [0u8; MAX_LFN_BYTES];
        let mut pending_slots = [(0u32, 0u16); MAX_LFN_ENTRIES];
        let mut pending_len = 0usize;
        let mut pending_count = 0usize;
        let mut pending_checksum = 0u8;
        let mut pending_valid = false;
        let mut scanned = 0u32;
        let (sector_count, entry_limit, chain) = if let Some(cluster) = directory_cluster {
            let chain = self.directory_chain_io(device, cache, cluster)?;
            (chain.count * self.sectors_per_cluster as usize, u32::MAX, Some(chain))
        } else {
            (self.root_dir_sectors as usize, u32::from(self.root_entries), None)
        };
        for sector_index in 0..sector_count {
            let lba = if let Some(chain) = &chain {
                self.cluster_sector_lba(
                    chain.clusters[sector_index / self.sectors_per_cluster as usize],
                    (sector_index % self.sectors_per_cluster as usize) as u32,
                )?
            } else {
                self.root_start.checked_add(sector_index as u32).ok_or(Error::InvalidGeometry)?
            };
            cache.read(self, device, lba, &mut sector)?;
            for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                if scanned == entry_limit || entry[0] == 0 {
                    return Err(Error::FileNotFound);
                }
                scanned += 1;
                let offset = (entry_index * 32) as u16;
                if entry[0] == 0xe5 {
                    pending = [0; MAX_LFN_BYTES];
                    pending_slots = [(0, 0); MAX_LFN_ENTRIES];
                    pending_len = 0;
                    pending_count = 0;
                    pending_valid = false;
                    continue;
                }
                if entry[11] == 0x0f {
                    let ordinal = usize::from(entry[0] & 0x1f);
                    if ordinal == 0 || ordinal > MAX_LFN_ENTRIES {
                        pending_valid = false;
                        continue;
                    }
                    if entry[0] & 0x40 != 0 {
                        pending = [0; MAX_LFN_BYTES];
                        pending_slots = [(0, 0); MAX_LFN_ENTRIES];
                        pending_len = 0;
                        pending_count = ordinal;
                        pending_checksum = entry[13];
                        pending_valid = true;
                    }
                    if !pending_valid || ordinal > pending_count {
                        continue;
                    }
                    pending_slots[ordinal - 1] = (lba, offset);
                    let start = (ordinal - 1) * 13;
                    for index in 0..13 {
                        let field_offset = if index < 5 {
                            1 + index * 2
                        } else if index < 11 {
                            14 + (index - 5) * 2
                        } else {
                            28 + (index - 11) * 2
                        };
                        let unit = read_u16(entry, field_offset);
                        if unit == 0 {
                            pending_len = core::cmp::max(pending_len, start + index);
                            break;
                        }
                        if unit == 0xffff || unit > 0x7f || start + index >= MAX_LFN_BYTES {
                            pending_valid = false;
                            break;
                        }
                        pending[start + index] = unit as u8;
                        pending_len = core::cmp::max(pending_len, start + index + 1);
                    }
                    continue;
                }
                if entry[11] & 0x08 != 0 {
                    pending_valid = false;
                    continue;
                }
                if &entry[..11] != wanted {
                    pending = [0; MAX_LFN_BYTES];
                    pending_slots = [(0, 0); MAX_LFN_ENTRIES];
                    pending_len = 0;
                    pending_count = 0;
                    pending_valid = false;
                    continue;
                }
                let has_lfn = pending_valid
                    && pending_count != 0
                    && pending_len != 0
                    && pending_checksum == lfn_checksum(*wanted);
                let mut long_name = [0u8; MAX_LFN_BYTES];
                let (long_name_len, lfn_count, lfn_slots) = if has_lfn {
                    long_name[..pending_len].copy_from_slice(&pending[..pending_len]);
                    (pending_len as u8, pending_count as u8, pending_slots)
                } else {
                    (0, 0, [(0, 0); MAX_LFN_ENTRIES])
                };
                return Ok(LfnSource {
                    start_cluster: read_u16(entry, 26),
                    size: read_u32(entry, 28),
                    directory_lba: lba,
                    directory_offset: offset,
                    attributes: entry[11],
                    long_name,
                    long_name_len,
                    lfn_slots,
                    lfn_count,
                });
            }
        }
        Err(Error::FileNotFound)
    }

    #[inline(never)]
    fn find_directory_entry_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        directory_cluster: Option<u16>,
        wanted: &[u8; 11],
    ) -> Result<(u16, u32, u32, u16, u8), Error<D::Error>> {
        let mut sector = [0u8; SECTOR_SIZE];
        let mut scanned = 0u32;
        let (sector_count, entry_limit, chain) = if let Some(cluster) = directory_cluster {
            let chain = self.directory_chain_io(device, cache, cluster)?;
            (chain.count * self.sectors_per_cluster as usize, u32::MAX, Some(chain))
        } else {
            (self.root_dir_sectors as usize, u32::from(self.root_entries), None)
        };
        for sector_index in 0..sector_count {
            let lba = if let Some(chain) = &chain {
                self.cluster_sector_lba(
                    chain.clusters[sector_index / self.sectors_per_cluster as usize],
                    (sector_index % self.sectors_per_cluster as usize) as u32,
                )?
            } else {
                self.root_start
                    .checked_add(sector_index as u32)
                    .ok_or(Error::InvalidGeometry)?
            };
            cache.read(self, device, lba, &mut sector)?;
            for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                if scanned == entry_limit {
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
                return Ok((
                    read_u16(entry, 26),
                    read_u32(entry, 28),
                    lba,
                    (entry_index * 32) as u16,
                    entry[11],
                ));
            }
        }
        Err(Error::FileNotFound)
    }

    #[inline(never)]
    fn find_directory_file_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        directory_cluster: Option<u16>,
        wanted: &[u8; 11],
    ) -> Result<(u16, u32, u32, u16), Error<D::Error>> {
        let (start_cluster, size, directory_lba, directory_offset, attributes) =
            self.find_directory_entry_io(device, cache, directory_cluster, wanted)?;
        if attributes & 0x10 != 0 {
            return Err(Error::IsDirectory);
        }
        Ok((start_cluster, size, directory_lba, directory_offset))
    }

    #[inline(never)]
    fn find_directory_slot_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        directory_cluster: Option<u16>,
    ) -> Result<(u32, u16), Error<D::Error>> {
        let mut sector = [0u8; SECTOR_SIZE];
        let mut scanned = 0u32;
        let mut reusable = None;
        let (sector_count, entry_limit, chain) = if let Some(cluster) = directory_cluster {
            let chain = self.directory_chain_io(device, cache, cluster)?;
            (chain.count * self.sectors_per_cluster as usize, u32::MAX, Some(chain))
        } else {
            (self.root_dir_sectors as usize, u32::from(self.root_entries), None)
        };
        for sector_index in 0..sector_count {
            let lba = if let Some(chain) = &chain {
                self.cluster_sector_lba(
                    chain.clusters[sector_index / self.sectors_per_cluster as usize],
                    (sector_index % self.sectors_per_cluster as usize) as u32,
                )?
            } else {
                self.root_start
                    .checked_add(sector_index as u32)
                    .ok_or(Error::InvalidGeometry)?
            };
            cache.read(self, device, lba, &mut sector)?;
            for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                if scanned == entry_limit {
                    return reusable.ok_or(Error::RootDirectoryFull);
                }
                if entry[0] == 0 {
                    return Ok(reusable.unwrap_or((lba, (entry_index * 32) as u16)));
                }
                scanned += 1;
                if entry[0] == 0xe5 {
                    reusable.get_or_insert((lba, (entry_index * 32) as u16));
                }
            }
        }
        reusable.ok_or(Error::RootDirectoryFull)
    }

    #[inline(never)]
    fn find_directory_slots_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        directory_cluster: Option<u16>,
        needed: usize,
    ) -> Result<([(u32, u16); MAX_LFN_ENTRIES + 1], usize), Error<D::Error>> {
        if needed == 0 || needed > MAX_LFN_ENTRIES + 1 {
            return Err(Error::FileTooLarge);
        }
        let mut slots = [(0, 0); MAX_LFN_ENTRIES + 1];
        let mut run = 0usize;
        let mut sector = [0u8; SECTOR_SIZE];
        let mut scanned = 0u32;
        let (sector_count, entry_limit, chain) = if let Some(cluster) = directory_cluster {
            let chain = self.directory_chain_io(device, cache, cluster)?;
            (chain.count * self.sectors_per_cluster as usize, u32::MAX, Some(chain))
        } else {
            (self.root_dir_sectors as usize, u32::from(self.root_entries), None)
        };
        for sector_index in 0..sector_count {
            let lba = if let Some(chain) = &chain {
                self.cluster_sector_lba(
                    chain.clusters[sector_index / self.sectors_per_cluster as usize],
                    (sector_index % self.sectors_per_cluster as usize) as u32,
                )?
            } else {
                self.root_start
                    .checked_add(sector_index as u32)
                    .ok_or(Error::InvalidGeometry)?
            };
            cache.read(self, device, lba, &mut sector)?;
            for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                if scanned == entry_limit {
                    return Err(Error::RootDirectoryFull);
                }
                scanned += 1;
                if entry[0] == 0 || entry[0] == 0xe5 {
                    if run == 0 {
                        slots = [(0, 0); MAX_LFN_ENTRIES + 1];
                    }
                    slots[run] = (lba, (entry_index * 32) as u16);
                    run += 1;
                    if run == needed {
                        return Ok((slots, run));
                    }
                } else {
                    run = 0;
                }
            }
        }
        Err(if directory_cluster.is_some() {
            Error::FileTooLarge
        } else {
            Error::RootDirectoryFull
        })
    }

    fn path_parts<E>(path: &str) -> Result<PathParts, Error<E>> {
        let mut parsed = PathParts {
            components: [[0; 11]; MAX_PATH_COMPONENTS],
            count: 0,
        };
        for component in path.split('/') {
            if component.is_empty() || component == "." || component == ".." || parsed.count == MAX_PATH_COMPONENTS {
                return Err(Error::InvalidPath);
            }
            parsed.components[parsed.count] = short_name(component)?;
            parsed.count += 1;
        }
        if parsed.count == 0 {
            return Err(Error::InvalidPath);
        }
        Ok(parsed)
    }

    #[inline(never)]
    fn resolve_parent_directory_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        parts: &PathParts,
    ) -> Result<Option<u16>, Error<D::Error>> {
        let mut directory_cluster = None;
        for component in &parts.components[..parts.count - 1] {
            directory_cluster = Some(self.find_directory_cluster_io(
                device,
                cache,
                directory_cluster,
                component,
            )?);
        }
        Ok(directory_cluster)
    }

    fn find_directory_cluster_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        directory_cluster: Option<u16>,
        wanted: &[u8; 11],
    ) -> Result<u16, Error<D::Error>> {
        let mut sector = [0u8; SECTOR_SIZE];
        let mut scanned = 0u16;
        let (sector_count, entry_limit, chain) = if let Some(cluster) = directory_cluster {
            let chain = self.directory_chain_io(device, cache, cluster)?;
            (chain.count * self.sectors_per_cluster as usize, u32::MAX, Some(chain))
        } else {
            (self.root_dir_sectors as usize, u32::from(self.root_entries), None)
        };
        for sector_index in 0..sector_count {
            let lba = if let Some(chain) = &chain {
                self.cluster_sector_lba(
                    chain.clusters[sector_index / self.sectors_per_cluster as usize],
                    (sector_index % self.sectors_per_cluster as usize) as u32,
                )?
            } else {
                self.root_start
                    .checked_add(sector_index as u32)
                    .ok_or(Error::InvalidGeometry)?
            };
            cache.read(self, device, lba, &mut sector)?;
            for entry in sector.chunks_exact(32) {
                if u32::from(scanned) == entry_limit || entry[0] == 0 {
                    return Err(Error::FileNotFound);
                }
                scanned += 1;
                if entry[0] == 0xe5 || entry[11] == 0x0f || entry[11] & 0x08 != 0 || entry[..11] != *wanted { continue; }
                if entry[11] & 0x10 == 0 { return Err(Error::FileNotFound); }
                let cluster = read_u16(entry, 26);
                if cluster < 2 { return Err(Error::InvalidStartCluster); }
                return Ok(cluster);
            }
        }
        Err(Error::FileNotFound)
    }

    fn find_file_path_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        path: &str,
    ) -> Result<(u16, u32, u32, u16), Error<D::Error>> {
        let parts = Self::path_parts(path)?;
        let directory_cluster = self.resolve_parent_directory_io(device, cache, &parts)?;
        self.find_directory_file_io(device, cache, directory_cluster, &parts.leaf())
    }

    fn fat_entry<D: SectorDevice>(
        &self,
        device: &mut D,
        cluster: u16,
    ) -> Result<u16, Error<D::Error>> {
        self.fat_entry_io(device, &mut SectorCache::new(), cluster)
    }

    #[cfg(test)]
    pub(crate) fn fat_entry_test<D: SectorDevice>(
        &self,
        device: &mut D,
        cluster: u16,
    ) -> Result<u16, Error<D::Error>> {
        self.fat_entry(device, cluster)
    }

    fn fat_entry_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        cluster: u16,
    ) -> Result<u16, Error<D::Error>> {
        self.fat_entry_copy_io(device, cache, cluster, 0)
    }

    fn fat_entry_copy<D: SectorDevice>(
        &self,
        device: &mut D,
        cluster: u16,
        copy: u32,
    ) -> Result<u16, Error<D::Error>> {
        self.fat_entry_copy_io(device, &mut SectorCache::new(), cluster, copy)
    }

    fn fat_entry_copy_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        cluster: u16,
        copy: u32,
    ) -> Result<u16, Error<D::Error>> {
        if copy >= self.fat_count {
            return Err(Error::InvalidFatTable);
        }
        let byte_offset = u32::from(cluster)
            .checked_mul(2)
            .ok_or(Error::InvalidFatTable)?;
        let sector_index = byte_offset / SECTOR_SIZE as u32;
        if sector_index >= self.sectors_per_fat {
            return Err(Error::InvalidFatTable);
        }
        let lba = self
            .fat_start
            .checked_add(
                copy.checked_mul(self.sectors_per_fat)
                    .ok_or(Error::InvalidGeometry)?,
            )
            .ok_or(Error::InvalidGeometry)?
            .checked_add(sector_index)
            .ok_or(Error::InvalidGeometry)?;
        let mut sector = [0u8; SECTOR_SIZE];
        cache.read(self, device, lba, &mut sector)?;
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

    fn write_checked<D: SectorDevice>(
        &self,
        device: &mut D,
        lba: u32,
        sector: &[u8; SECTOR_SIZE],
    ) -> Result<(), Error<D::Error>> {
        self.check_lba(device.sector_count(), lba)?;
        device.write_sector(lba, sector).map_err(Error::DeviceWrite)
    }

    fn write_checked_io<D: SectorDevice>(
        &self,
        device: &mut D,
        cache: &mut SectorCache,
        lba: u32,
        sector: &[u8; SECTOR_SIZE],
    ) -> Result<(), Error<D::Error>> {
        self.check_lba(device.sector_count(), lba)?;
        let result = device.write_sector(lba, sector).map_err(Error::DeviceWrite);
        if result.is_ok() {
            cache.insert(lba, *sector);
        } else {
            cache.clear();
        }
        result
    }

    fn write_deferred_checked<D: SectorDevice>(
        &self,
        device: &mut D,
        lba: u32,
        sector: &[u8; SECTOR_SIZE],
    ) -> Result<(), Error<D::Error>> {
        self.check_lba(device.sector_count(), lba)?;
        device
            .write_sector_deferred(lba, sector)
            .map_err(Error::DeviceWrite)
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
    if bytes.is_empty()
        || !bytes.is_ascii()
        || bytes.len() > MAX_LFN_BYTES
        || bytes[0] == b'.'
        || bytes[bytes.len() - 1] == b'.'
    {
        return Err(Error::InvalidPath);
    }
    if !fits_short_name(bytes) {
        return Ok(long_name_alias(bytes));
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

fn fits_short_name(bytes: &[u8]) -> bool {
    let mut dot = false;
    let mut base_len = 0usize;
    let mut ext_len = 0usize;
    for &byte in bytes {
        if byte == b'.' {
            if dot {
                return false;
            }
            dot = true;
            continue;
        }
        if !is_short_name_character(byte) {
            return false;
        }
        if dot {
            ext_len += 1;
        } else {
            base_len += 1;
        }
    }
    base_len != 0 && base_len <= 8 && ext_len <= 3 && (!dot || ext_len != 0)
}

fn long_name_alias(bytes: &[u8]) -> [u8; 11] {
    let mut alias = [b' '; 11];
    let mut hash = 0x811c9dc5u32;
    for &byte in bytes {
        hash = (hash ^ u32::from(byte)).wrapping_mul(0x01000193);
    }
    alias[0] = b'L';
    alias[1] = b'F';
    alias[2] = b'N';
    alias[3] = b'~';
    for (index, slot) in (4..8).enumerate() {
        alias[slot] = b"0123456789ABCDEF"[((hash >> (index * 4)) & 0xf) as usize];
    }
    if let Some(dot) = bytes.iter().rposition(|byte| *byte == b'.') {
        let extension = &bytes[dot + 1..];
        for (index, &byte) in extension.iter().take(3).enumerate() {
            alias[8 + index] = byte.to_ascii_uppercase();
        }
    }
    alias
}

fn short_name_display(short: [u8; 11], output: &mut [u8; MAX_LFN_BYTES]) -> usize {
    let base_end = short[..8].iter().position(|byte| *byte == b' ').unwrap_or(8);
    let ext_end = short[8..].iter().position(|byte| *byte == b' ').unwrap_or(3);
    let mut len = 0usize;
    output[..base_end].copy_from_slice(&short[..base_end]);
    len += base_end;
    if ext_end != 0 {
        output[len] = b'.';
        len += 1;
        output[len..len + ext_end].copy_from_slice(&short[8..8 + ext_end]);
        len += ext_end;
    }
    len
}

fn mark_lfn_prefix(sector: &mut [u8; SECTOR_SIZE], short_offset: usize) {
    let mut offset = short_offset;
    while offset >= 32 {
        offset -= 32;
        let entry = &mut sector[offset..offset + 32];
        if entry[11] != 0x0f {
            break;
        }
        entry[0] = 0xe5;
    }
}

fn is_short_name_character(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'~')
}

fn long_name_component<E>(path: &str) -> Result<&[u8], Error<E>> {
    let component = path.rsplit('/').next().ok_or(Error::InvalidPath)?;
    let bytes = component.as_bytes();
    if fits_short_name(bytes) {
        Ok(&[])
    } else if bytes.is_ascii() && !bytes.is_empty() && bytes.len() <= MAX_LFN_BYTES {
        Ok(bytes)
    } else {
        Err(Error::InvalidPath)
    }
}

fn lfn_entry_count(long_name: &[u8]) -> usize {
    long_name.len().div_ceil(13)
}

fn lfn_checksum(short_name: [u8; 11]) -> u8 {
    let mut checksum = 0u8;
    for byte in short_name {
        checksum = ((checksum & 1) << 7)
            .wrapping_add(checksum >> 1)
            .wrapping_add(byte);
    }
    checksum
}

fn fill_lfn_entry(
    entry: &mut [u8],
    long_name: &[u8],
    ordinal: usize,
    total: usize,
    checksum: u8,
) {
    entry.fill(0xff);
    entry[0] = ordinal as u8 | if ordinal == total { 0x40 } else { 0 };
    entry[11] = 0x0f;
    entry[13] = checksum;
    let start = (ordinal - 1) * 13;
    let mut units = [0xffffu16; 13];
    for (index, unit) in units.iter_mut().enumerate() {
        if let Some(&byte) = long_name.get(start + index) {
            *unit = u16::from(byte);
        } else if index == long_name.len().saturating_sub(start) {
            *unit = 0;
        }
    }
    for (index, &unit) in units[..5].iter().enumerate() {
        entry[index * 2 + 1..index * 2 + 3].copy_from_slice(&unit.to_le_bytes());
    }
    for (index, &unit) in units[5..11].iter().enumerate() {
        let offset = 14 + index * 2;
        entry[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
    }
    for (index, &unit) in units[11..].iter().enumerate() {
        let offset = 28 + index * 2;
        entry[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
    }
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
