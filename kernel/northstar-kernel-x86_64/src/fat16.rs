//! A bounded FAT16 reader and file writer for superfloppies and one MBR primary partition.
//!
//! This intentionally supports only 512-byte sectors, bounded UTF-8 API paths and
//! VFAT UTF-16 long names (including surrogate pairs), 8.3 short names, bounded
//! subdirectory traversal, and writes to regular files in existing directories.
//! MBR support is limited to one non-overlapping FAT16 primary partition.
//! All calculations are checked against both the BPB-declared volume and the
//! block device's reported capacity.

#[path = "fat32.rs"]
pub mod fat32;

use core::cell::RefCell;

pub const SECTOR_SIZE: usize = 512;
pub const MAX_FILE_BYTES: usize = 120 * SECTOR_SIZE;
pub const MAX_WRITE_BYTES: usize = 4 * 1024;
pub const MAX_PATH_COMPONENTS: usize = 4;
pub const MAX_LFN_NAME_BYTES: usize = 255;
pub const MAX_LFN_CODE_UNITS: usize = 255;
pub const MAX_LFN_UTF8_BYTES: usize = MAX_LFN_CODE_UNITS * 3;
const MAX_LFN_SLOTS: usize = (MAX_LFN_CODE_UNITS + 12) / 13;
const MAX_LONG_CREATE_SLOTS: usize = MAX_LFN_SLOTS + 1;
const MAX_LONG_CREATE_PATCHES: usize = 4;
pub const MAX_PATH_BYTES: usize =
    MAX_PATH_COMPONENTS * MAX_LFN_UTF8_BYTES + MAX_PATH_COMPONENTS - 1;
const MAX_SHORT_PATH_BYTES: usize = MAX_PATH_COMPONENTS * 12 + MAX_PATH_COMPONENTS - 1;
pub const MAX_PATH_INPUT_BYTES: usize = MAX_PATH_BYTES + 1;
pub const MAX_METADATA_CACHE_SECTORS: usize = 4;
const FAT16_MIN_CLUSTERS: u32 = 4_085;
const FAT16_MAX_CLUSTERS: u32 = 65_524;
const MAX_ROOT_ENTRIES: u16 = 4_096;
const MAX_DIRECTORY_ENTRIES: usize = 4_096;
const MAX_DIRECTORY_CLUSTERS_PER_SCAN: usize = MAX_DIRECTORY_ENTRIES / (SECTOR_SIZE / 32);
const MAX_UNLINK_SCAN_ENTRIES: usize = 4_096;
const MAX_UNLINK_DIRECTORIES: usize = 256;
const MAX_UNLINK_DIRECTORY_CLUSTERS: usize = 512;
const MAX_REMOVE_TREE_ENTRIES: usize = 256;
const MAX_COPY_TREE_ENTRIES: usize = 256;
const MAX_FILE_CLUSTERS: usize = MAX_FILE_BYTES / SECTOR_SIZE;
const MAX_POSITIONED_WRITE_SECTORS: usize = (MAX_WRITE_BYTES + SECTOR_SIZE - 1) / SECTOR_SIZE + 1;
const MAX_SECTORS_PER_DEVICE_BATCH: usize = 256;
const MAX_UNLINK_CHAIN_CLUSTERS: usize = MAX_DIRECTORY_CLUSTERS_PER_SCAN;
const LBA28_SECTOR_LIMIT: u32 = 1 << 28;
const MBR_PARTITION_TABLE_OFFSET: usize = 446;
const MBR_PARTITION_ENTRY_SIZE: usize = 16;
const FAT16_EOC_MIN: u16 = 0xfff8;
const FAT16_BAD_CLUSTER: u16 = 0xfff7;
const FAT16_RESERVED_MIN: u16 = 0xfff0;

pub trait SectorDevice {
    type Error;

    fn sector_count(&self) -> u32;
    fn read_sector(&mut self, lba: u32, sector: &mut [u8; SECTOR_SIZE]) -> Result<(), Self::Error>;

    /// Return success only after this sector is durable on the device.
    fn write_sector(&mut self, lba: u32, sector: &[u8; SECTOR_SIZE]) -> Result<(), Self::Error>;

    /// Make every earlier successful write durable before returning success.
    /// Devices without a volatile write cache may implement this as a no-op.
    fn flush(&mut self) -> Result<(), Self::Error>;

    /// Read a whole-sector byte buffer. Legacy devices inherit the single-sector fallback.
    fn read_sectors(&mut self, lba: u32, buffer: &mut [u8]) -> Result<(), Self::Error> {
        assert_eq!(buffer.len() % SECTOR_SIZE, 0);
        for (index, bytes) in buffer.chunks_exact_mut(SECTOR_SIZE).enumerate() {
            let sector: &mut [u8; SECTOR_SIZE] = bytes.try_into().expect("whole sector chunk");
            let sector_lba = lba
                .checked_add(index as u32)
                .expect("checked FAT16 batch LBA range");
            self.read_sector(sector_lba, sector)?;
        }
        Ok(())
    }

    /// Write all sectors and return success only after each is durable.
    /// Legacy devices inherit the single-sector fallback.
    fn write_sectors(&mut self, lba: u32, buffer: &[u8]) -> Result<(), Self::Error> {
        assert_eq!(buffer.len() % SECTOR_SIZE, 0);
        for (index, bytes) in buffer.chunks_exact(SECTOR_SIZE).enumerate() {
            let sector: &[u8; SECTOR_SIZE] = bytes.try_into().expect("whole sector chunk");
            let sector_lba = lba
                .checked_add(index as u32)
                .expect("checked FAT16 batch LBA range");
            self.write_sector(sector_lba, sector)?;
        }
        Ok(())
    }
}

/// Complete a raw write with the persistence barrier required by the device contract.
pub(crate) fn write_and_flush<E>(
    write: impl FnOnce() -> Result<(), E>,
    flush: impl FnOnce() -> Result<(), E>,
) -> Result<(), E> {
    write()?;
    flush()
}

fn verify_written_sector<D: SectorDevice>(
    device: &mut D,
    lba: u32,
    expected: &[u8; SECTOR_SIZE],
) -> Result<(), Error<D::Error>> {
    let mut observed = [0u8; SECTOR_SIZE];
    device
        .read_sector(lba, &mut observed)
        .map_err(Error::Device)?;
    if observed == *expected {
        Ok(())
    } else {
        Err(Error::WriteVerificationFailed)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    Device(E),
    DeviceWrite(E),
    DeviceFlush(E),
    WriteVerificationFailed,
    DeviceTooSmall,
    BadBootSector,
    UnsupportedSectorSize,
    InvalidGeometry,
    UnsupportedPartitionedVolume,
    NotFat16,
    NotFat32,
    UnsupportedFat32Layout,
    Fat32JournalCorrupt,
    VolumeOutOfRange,
    InvalidPath,
    InvalidOffset,
    FileNotFound,
    FileExists,
    ReadOnly,
    NoSpace,
    IsDirectory,
    EmptyFile,
    FileTooLarge,
    WriteTooLarge,
    RootDirectoryTooLarge,
    DirectoryTooLarge,
    DirectoryOutputTooSmall,
    InvalidStartCluster,
    InvalidFatTable,
    FreeCluster,
    ReservedCluster,
    BadCluster,
    ChainTooShort,
    ClusterOutOfRange,
    ClusterLoop,
    RootDirectoryFull,
    DirectoryFull,
    NotDirectory,
    DirectoryNotEmpty,
    DirectoryCycle,
    UnsupportedOperation,
    CrossLinked,
    Busy,
    PartialCopy,
}

impl<E> Error<E> {
    #[allow(dead_code)]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Device(_) => "DeviceRead",
            Self::DeviceWrite(_) => "DeviceWrite",
            Self::DeviceFlush(_) => "DeviceFlush",
            Self::WriteVerificationFailed => "WriteVerificationFailed",
            Self::DeviceTooSmall => "DeviceTooSmall",
            Self::BadBootSector => "BadBootSector",
            Self::UnsupportedSectorSize => "UnsupportedSectorSize",
            Self::InvalidGeometry => "InvalidGeometry",
            Self::UnsupportedPartitionedVolume => "UnsupportedPartitionedVolume",
            Self::NotFat16 => "NotFat16",
            Self::NotFat32 => "NotFat32",
            Self::UnsupportedFat32Layout => "UnsupportedFat32Layout",
            Self::Fat32JournalCorrupt => "Fat32JournalCorrupt",
            Self::VolumeOutOfRange => "VolumeOutOfRange",
            Self::InvalidPath => "InvalidPath",
            Self::InvalidOffset => "InvalidOffset",
            Self::FileNotFound => "FileNotFound",
            Self::FileExists => "FileExists",
            Self::ReadOnly => "ReadOnly",
            Self::NoSpace => "NoSpace",
            Self::IsDirectory => "IsDirectory",
            Self::EmptyFile => "EmptyFile",
            Self::FileTooLarge => "FileTooLarge",
            Self::WriteTooLarge => "WriteTooLarge",
            Self::RootDirectoryTooLarge => "RootDirectoryTooLarge",
            Self::DirectoryTooLarge => "DirectoryTooLarge",
            Self::DirectoryOutputTooSmall => "DirectoryOutputTooSmall",
            Self::InvalidStartCluster => "InvalidStartCluster",
            Self::InvalidFatTable => "InvalidFatTable",
            Self::FreeCluster => "FreeCluster",
            Self::ReservedCluster => "ReservedCluster",
            Self::BadCluster => "BadCluster",
            Self::ChainTooShort => "ChainTooShort",
            Self::ClusterOutOfRange => "ClusterOutOfRange",
            Self::ClusterLoop => "ClusterLoop",
            Self::RootDirectoryFull => "RootDirectoryFull",
            Self::DirectoryFull => "DirectoryFull",
            Self::NotDirectory => "NotDirectory",
            Self::DirectoryNotEmpty => "DirectoryNotEmpty",
            Self::DirectoryCycle => "DirectoryCycle",
            Self::UnsupportedOperation => "UnsupportedOperation",
            Self::CrossLinked => "CrossLinked",
            Self::Busy => "Busy",
            Self::PartialCopy => "PartialCopy",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MetadataCacheEntry {
    valid: bool,
    lba: u32,
    bytes: [u8; SECTOR_SIZE],
}

impl MetadataCacheEntry {
    const EMPTY: Self = Self {
        valid: false,
        lba: 0,
        bytes: [0; SECTOR_SIZE],
    };
}

#[derive(Debug)]
struct MetadataCache {
    entries: [MetadataCacheEntry; MAX_METADATA_CACHE_SECTORS],
    next_victim: usize,
}

impl MetadataCache {
    const EMPTY: Self = Self {
        entries: [MetadataCacheEntry::EMPTY; MAX_METADATA_CACHE_SECTORS],
        next_victim: 0,
    };

    fn clear(&mut self) {
        self.entries = [MetadataCacheEntry::EMPTY; MAX_METADATA_CACHE_SECTORS];
        self.next_victim = 0;
    }

    fn copy_sector(&self, lba: u32, output: &mut [u8; SECTOR_SIZE]) -> bool {
        let Some(entry) = self
            .entries
            .iter()
            .find(|entry| entry.valid && entry.lba == lba)
        else {
            return false;
        };
        output.copy_from_slice(&entry.bytes);
        true
    }

    fn insert(&mut self, lba: u32, bytes: &[u8; SECTOR_SIZE]) {
        self.entries[self.next_victim] = MetadataCacheEntry {
            valid: true,
            lba,
            bytes: *bytes,
        };
        self.next_victim = (self.next_victim + 1) % MAX_METADATA_CACHE_SECTORS;
    }

    fn invalidate_range(&mut self, first_lba: u32, sector_count: usize) {
        let end_lba = first_lba + sector_count as u32;
        for entry in &mut self.entries {
            if entry.valid && entry.lba >= first_lba && entry.lba < end_lba {
                entry.valid = false;
            }
        }
    }
}

#[derive(Debug)]
pub struct Volume {
    device_sectors: u32,
    volume_start: u32,
    partition_sectors: u32,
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
    metadata_cache: RefCell<MetadataCache>,
}

impl PartialEq for Volume {
    fn eq(&self, other: &Self) -> bool {
        self.device_sectors == other.device_sectors
            && self.volume_start == other.volume_start
            && self.partition_sectors == other.partition_sectors
            && self.total_sectors == other.total_sectors
            && self.sectors_per_cluster == other.sectors_per_cluster
            && self.sectors_per_fat == other.sectors_per_fat
            && self.fat_count == other.fat_count
            && self.root_entries == other.root_entries
            && self.fat_start == other.fat_start
            && self.root_start == other.root_start
            && self.root_dir_sectors == other.root_dir_sectors
            && self.data_start == other.data_start
            && self.cluster_count == other.cluster_count
    }
}

impl Eq for Volume {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PrimaryPartition {
    start_lba: u32,
    sector_count: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct File {
    start_cluster: u16,
    size: u32,
    directory_lba: u32,
    directory_offset: u16,
    short_name: [u8; 11],
    parent_directory: DirectoryLocation,
    write_authorized: bool,
}

/// One visible FAT16 directory entry in the stable 16-byte user ABI layout.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectoryEntry {
    pub name: [u8; 11],
    pub attributes: u8,
    pub size: u32,
}

/// Stable syscall-79 directory record. Its 256-byte name field is retained for ABI
/// compatibility; valid UTF-8 LFNs that fit are returned, otherwise the 8.3 alias is used.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LongDirectoryEntry {
    pub name: [u8; MAX_LFN_NAME_BYTES + 1],
    pub short_name: [u8; 11],
    pub attributes: u8,
    pub size: u32,
    pub has_long_name: u8,
}

/// Full UTF-8 directory record for syscall 80. A VFAT name with 255 BMP code units
/// can require 765 UTF-8 bytes, so this additive ABI has its own larger record.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnicodeLongDirectoryEntry {
    pub name: [u8; MAX_LFN_UTF8_BYTES + 1],
    pub short_name: [u8; 11],
    pub attributes: u8,
    pub size: u32,
    pub has_long_name: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectoryPage {
    pub count: usize,
    pub next_cursor: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpaceInfo {
    pub total_clusters: u32,
    pub free_clusters: u32,
    pub cluster_bytes: u32,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DirectoryLocation {
    Root,
    Cluster(u16),
}

#[derive(Clone, Copy)]
struct DirectorySlot {
    lba: u32,
    offset: u16,
    following: Option<(u32, u16)>,
}

#[derive(Clone, Copy)]
struct DirectoryPosition {
    lba: u32,
    offset: u16,
}

impl DirectoryPosition {
    const EMPTY: Self = Self { lba: 0, offset: 0 };
}

#[derive(Clone, Copy)]
struct DirectoryRun {
    positions: [DirectoryPosition; MAX_LONG_CREATE_SLOTS],
    count: usize,
    following: Option<DirectoryPosition>,
    trailing_free: usize,
}

impl DirectoryRun {
    const EMPTY: Self = Self {
        positions: [DirectoryPosition::EMPTY; MAX_LONG_CREATE_SLOTS],
        count: 0,
        following: None,
        trailing_free: 0,
    };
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

#[derive(Clone, Copy)]
struct DirectoryGrowth {
    clusters: [u16; MAX_LONG_CREATE_SLOTS],
    count: usize,
    old_tail: Option<(u16, u16)>,
}

impl DirectoryGrowth {
    const EMPTY: Self = Self {
        clusters: [0; MAX_LONG_CREATE_SLOTS],
        count: 0,
        old_tail: None,
    };
}

#[derive(Clone, Copy)]
struct LfnState {
    active: bool,
    valid: bool,
    checksum: u8,
    expected_ordinal: u8,
    slot_count: u8,
    units: [u16; 260],
}

impl LfnState {
    const EMPTY: Self = Self {
        active: false,
        valid: false,
        checksum: 0,
        expected_ordinal: 0,
        slot_count: 0,
        units: [0xffff; 260],
    };

    fn reset(&mut self) {
        *self = Self::EMPTY;
    }

    fn push(&mut self, entry: &[u8]) {
        if entry.len() < 32 || entry[11] != 0x0f {
            self.reset();
            return;
        }
        let raw_order = entry[0];
        let ordinal = raw_order & 0x1f;
        if raw_order & 0x40 != 0 {
            self.reset();
            self.active = true;
            self.valid = raw_order & 0xa0 == 0 && (1..=20).contains(&ordinal);
            self.checksum = entry[13];
            self.expected_ordinal = ordinal;
            self.slot_count = ordinal;
        }
        if !self.active {
            return;
        }
        if !self.valid
            || raw_order & 0xa0 != 0
            || ordinal == 0
            || ordinal != self.expected_ordinal
            || entry[12] != 0
            || entry[13] != self.checksum
            || read_u16(entry, 26) != 0
        {
            self.valid = false;
            return;
        }
        let base = usize::from(ordinal - 1) * 13;
        for (index, offset) in LFN_UNIT_OFFSETS.iter().copied().enumerate() {
            self.units[base + index] = read_u16(entry, offset);
        }
        self.expected_ordinal -= 1;
    }

    fn decode(&self, short_name: &[u8]) -> Option<([u8; MAX_LFN_UTF8_BYTES + 1], usize)> {
        if !self.active
            || !self.valid
            || self.expected_ordinal != 0
            || short_name.len() != 11
            || short_name_checksum(short_name) != self.checksum
        {
            return None;
        }
        let mut unit_count = usize::from(self.slot_count) * 13;
        if unit_count > self.units.len() {
            return None;
        }
        if let Some(terminator) = self.units[..unit_count].iter().position(|unit| *unit == 0) {
            if self.units[terminator + 1..unit_count]
                .iter()
                .any(|unit| *unit != 0xffff)
            {
                return None;
            }
            unit_count = terminator;
        } else {
            while unit_count != 0 && self.units[unit_count - 1] == 0xffff {
                unit_count -= 1;
            }
        }
        if unit_count == 0 || unit_count > MAX_LFN_CODE_UNITS {
            return None;
        }
        if self.units[..unit_count].contains(&0xffff) {
            return None;
        }
        let mut output = [0u8; MAX_LFN_UTF8_BYTES + 1];
        let mut written = 0usize;
        for decoded in core::char::decode_utf16(self.units[..unit_count].iter().copied()) {
            let character = decoded.ok()?;
            if !valid_lfn_character(character) {
                return None;
            }
            let mut encoded = [0u8; 4];
            let bytes = character.encode_utf8(&mut encoded).as_bytes();
            let end = written.checked_add(bytes.len())?;
            if end > MAX_LFN_UTF8_BYTES {
                return None;
            }
            output[written..end].copy_from_slice(bytes);
            written = end;
        }
        let name = core::str::from_utf8(&output[..written]).ok()?;
        if name.ends_with([' ', '.']) {
            return None;
        }
        Some((output, written))
    }
}

const LFN_UNIT_OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];

impl File {
    pub const fn len(self) -> usize {
        self.size as usize
    }

    pub const fn same_directory_entry(self, other: Self) -> bool {
        self.directory_lba == other.directory_lba && self.directory_offset == other.directory_offset
    }

    pub const fn is_empty(self) -> bool {
        self.size == 0
    }
}

struct ClusterChain {
    clusters: [u16; MAX_FILE_CLUSTERS],
    count: usize,
}

struct UnlinkChain {
    clusters: [u16; MAX_UNLINK_CHAIN_CLUSTERS],
    old_values: [u16; MAX_UNLINK_CHAIN_CLUSTERS],
    count: usize,
}

struct FileDataSnapshot {
    lbas: [u32; MAX_POSITIONED_WRITE_SECTORS],
    sectors: [u8; SECTOR_SIZE * MAX_POSITIONED_WRITE_SECTORS],
    count: usize,
}

impl FileDataSnapshot {
    const EMPTY: Self = Self {
        lbas: [0; MAX_POSITIONED_WRITE_SECTORS],
        sectors: [0; SECTOR_SIZE * MAX_POSITIONED_WRITE_SECTORS],
        count: 0,
    };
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

        let partition = match select_fat16_primary_partition(&sector_zero, device_sectors)? {
            Some(partition) => partition,
            None => return Err(direct_error),
        };
        let mut partition_boot = [0u8; SECTOR_SIZE];
        device
            .read_sector(partition.start_lba, &mut partition_boot)
            .map_err(Error::Device)?;
        Self::mount_from_boot(
            device_sectors,
            partition.start_lba,
            partition.sector_count,
            &partition_boot,
        )
    }

    fn reset_metadata_cache(&self) {
        self.metadata_cache.borrow_mut().clear();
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

        let bytes_per_sector = read_u16(boot, 11);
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

        let reserved_sectors = u32::from(read_u16(boot, 14));
        let fat_count = u32::from(boot[16]);
        let root_entries = read_u16(boot, 17);
        let total16 = u32::from(read_u16(boot, 19));
        let sectors_per_fat = u32::from(read_u16(boot, 22));
        let hidden_sectors = read_u32(boot, 28);
        let total32 = read_u32(boot, 32);

        if hidden_sectors != volume_start {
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
            volume_start,
            partition_sectors,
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
            metadata_cache: RefCell::new(MetadataCache::EMPTY),
        };
        // Ensure the final metadata sector is inside both the volume and disk.
        volume.check_lba(device_sectors, data_start - 1)?;
        Ok(volume)
    }

    /// Count allocatable data clusters after checking every FAT mirror entry.
    pub fn free_space<D: SectorDevice>(
        &self,
        device: &mut D,
    ) -> Result<SpaceInfo, Error<D::Error>> {
        self.reset_metadata_cache();
        let mut free_clusters = 0u32;
        let mut copies = [[0u8; SECTOR_SIZE]; 2];
        for sector_index in 0..self.sectors_per_fat {
            for copy in 0..self.fat_count as usize {
                let lba = self
                    .fat_start
                    .checked_add(
                        (copy as u32)
                            .checked_mul(self.sectors_per_fat)
                            .ok_or(Error::InvalidGeometry)?,
                    )
                    .and_then(|start| start.checked_add(sector_index))
                    .ok_or(Error::InvalidGeometry)?;
                self.read_checked(device, lba, &mut copies[copy])?;
            }
            let first_cluster = sector_index * (SECTOR_SIZE as u32 / 2);
            for index in 0..SECTOR_SIZE / 2 {
                let cluster = first_cluster + index as u32;
                if cluster < 2 || cluster > self.cluster_count + 1 {
                    continue;
                }
                let offset = index * 2;
                let entry = read_u16(&copies[0], offset);
                if (1..self.fat_count as usize).any(|copy| read_u16(&copies[copy], offset) != entry)
                {
                    return Err(Error::InvalidFatTable);
                }
                if entry == 0 {
                    free_clusters = free_clusters.checked_add(1).ok_or(Error::InvalidGeometry)?;
                }
            }
        }

        let cluster_bytes = self
            .sectors_per_cluster
            .checked_mul(SECTOR_SIZE as u32)
            .ok_or(Error::InvalidGeometry)?;
        let total_bytes = u64::from(self.cluster_count)
            .checked_mul(u64::from(cluster_bytes))
            .ok_or(Error::InvalidGeometry)?;
        let free_bytes = u64::from(free_clusters)
            .checked_mul(u64::from(cluster_bytes))
            .ok_or(Error::InvalidGeometry)?;
        Ok(SpaceInfo {
            total_clusters: self.cluster_count,
            free_clusters,
            cluster_bytes,
            total_bytes,
            free_bytes,
        })
    }

    /// Read an ASCII 8.3 file from the fixed root directory into caller storage.
    /// The output is not modified until the complete FAT chain is validated.
    pub fn read_file<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
        output: &mut [u8],
    ) -> Result<usize, Error<D::Error>> {
        self.reset_metadata_cache();
        let short_name = short_name(path)?;
        let (start_cluster, file_size, _, _) = self.find_root_file(device, &short_name)?;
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

        let full_bytes = file_len / SECTOR_SIZE * SECTOR_SIZE;
        self.read_file_sector_range(
            device,
            &chain[..needed_clusters],
            0,
            &mut output[..full_bytes],
        )?;
        let tail_bytes = file_len - full_bytes;
        if tail_bytes != 0 {
            let lba = self.file_sector_lba(&chain[..needed_clusters], full_bytes / SECTOR_SIZE)?;
            let mut sector = [0u8; SECTOR_SIZE];
            self.read_data_checked(device, lba, &mut sector)?;
            output[full_bytes..file_len].copy_from_slice(&sector[..tail_bytes]);
        }
        Ok(file_len)
    }

    /// Open and validate a bounded ASCII LFN or short-alias path, including its complete file FAT chain.
    pub fn open_file<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<File, Error<D::Error>> {
        self.reset_metadata_cache();
        let (components, component_count) = long_path(path)?;
        let mut directory = DirectoryLocation::Root;
        for (index, component) in components[..component_count].iter().enumerate() {
            let (start_cluster, size, attributes, directory_lba, directory_offset) =
                self.find_entry_for_component(device, directory, component.as_slice())?;
            if index + 1 == component_count {
                if attributes & 0x10 != 0 {
                    return Err(Error::IsDirectory);
                }
                let mut sector = [0u8; SECTOR_SIZE];
                self.read_checked(device, directory_lba, &mut sector)?;
                let offset = usize::from(directory_offset);
                let short_name: [u8; 11] = sector[offset..offset + 11]
                    .try_into()
                    .map_err(|_| Error::InvalidGeometry)?;
                let file = File {
                    start_cluster,
                    size,
                    directory_lba,
                    directory_offset,
                    short_name,
                    parent_directory: directory,
                    write_authorized: false,
                };
                let _ = self.validate_file_chain(device, file)?;
                return Ok(file);
            }
            if attributes & 0x10 == 0 {
                return Err(Error::NotDirectory);
            }
            if start_cluster < 2 || u32::from(start_cluster) > self.cluster_count + 1 {
                return Err(Error::InvalidStartCluster);
            }
            directory = DirectoryLocation::Cluster(start_cluster);
        }
        Err(Error::InvalidPath)
    }

    /// Return metadata for one visible LFN or short-alias path without reading file data.
    /// An empty path reports the FAT16 root directory using a space-padded name.
    pub fn stat_path<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<DirectoryEntry, Error<D::Error>> {
        self.reset_metadata_cache();
        if path.is_empty() {
            return Ok(DirectoryEntry {
                name: [b' '; 11],
                attributes: 0x10,
                size: 0,
            });
        }
        let (components, component_count) = long_path(path)?;
        let mut directory = DirectoryLocation::Root;
        for (index, component) in components[..component_count].iter().enumerate() {
            let (start_cluster, size, attributes, lba, offset) =
                self.find_entry_for_component(device, directory, component.as_slice())?;
            if index + 1 == component_count {
                if attributes & 0x10 != 0
                    && (start_cluster < 2 || u32::from(start_cluster) > self.cluster_count + 1)
                {
                    return Err(Error::InvalidStartCluster);
                }
                let mut sector = [0u8; SECTOR_SIZE];
                self.read_checked(device, lba, &mut sector)?;
                let short_name: [u8; 11] = sector[usize::from(offset)..usize::from(offset) + 11]
                    .try_into()
                    .map_err(|_| Error::InvalidGeometry)?;
                return Ok(DirectoryEntry {
                    name: short_name,
                    attributes,
                    size,
                });
            }
            if attributes & 0x10 == 0 {
                return Err(Error::NotDirectory);
            }
            if start_cluster < 2 || u32::from(start_cluster) > self.cluster_count + 1 {
                return Err(Error::InvalidStartCluster);
            }
            directory = DirectoryLocation::Cluster(start_cluster);
        }
        Err(Error::InvalidPath)
    }

    /// Open an existing writable regular file at its current end for append-only writes.
    /// The complete FAT chain and directory record are revalidated before authorization.
    pub fn open_file_for_append<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<File, Error<D::Error>> {
        self.reset_metadata_cache();
        let mut file = self.open_file(device, path)?;
        file.write_authorized = true;
        self.validate_file_record(device, file)?;
        Ok(file)
    }

    /// List visible short-name entries in a directory path, or the root for an empty path.
    ///
    /// The operation is read-only and bounded to MAX_DIRECTORY_ENTRIES. It skips deleted,
    /// long-name, volume-label, and dot entries; an undersized output is an error, not a
    /// truncated listing.
    pub fn list_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
        output: &mut [DirectoryEntry],
    ) -> Result<usize, Error<D::Error>> {
        self.reset_metadata_cache();
        let directory = self.resolve_directory(device, path)?;
        self.list_directory_entries(device, directory, output)
    }

    /// Read one bounded page from a directory using a visible-entry ordinal cursor.
    ///
    /// Pass `next_cursor` from a successful call into the next call. A zero-entry page marks
    /// the end. Each call begins at the directory start and remains bounded to
    /// `MAX_DIRECTORY_ENTRIES` scanned entries; output may contain a partial directory page
    /// when more visible entries remain.
    pub fn list_directory_page<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
        cursor: usize,
        output: &mut [DirectoryEntry],
    ) -> Result<DirectoryPage, Error<D::Error>> {
        self.reset_metadata_cache();
        if cursor > MAX_DIRECTORY_ENTRIES {
            return Err(Error::DirectoryTooLarge);
        }
        if output.is_empty() {
            return Err(Error::DirectoryOutputTooSmall);
        }
        let directory = self.resolve_directory(device, path)?;
        self.list_directory_entries_from(device, directory, cursor, output, true)
    }

    /// Read an LFN-aware page without changing the stable legacy 16-byte record ABI.
    pub fn list_directory_long_page<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
        cursor: usize,
        output: &mut [LongDirectoryEntry],
    ) -> Result<DirectoryPage, Error<D::Error>> {
        self.reset_metadata_cache();
        if cursor > MAX_DIRECTORY_ENTRIES {
            return Err(Error::DirectoryTooLarge);
        }
        if output.is_empty() {
            return Err(Error::DirectoryOutputTooSmall);
        }
        let directory = self.resolve_directory(device, path)?;
        let mut lfn = LfnState::EMPTY;
        let mut count = 0usize;
        let mut visible_seen = 0usize;
        match directory {
            DirectoryLocation::Root => {
                let mut sector = [0u8; SECTOR_SIZE];
                let mut scanned = 0u16;
                for sector_index in 0..self.root_dir_sectors {
                    let lba = self
                        .root_start
                        .checked_add(sector_index)
                        .ok_or(Error::InvalidGeometry)?;
                    self.read_checked(device, lba, &mut sector)?;
                    for entry in sector.chunks_exact(32) {
                        if scanned == self.root_entries || entry[0] == 0 {
                            return Ok(DirectoryPage {
                                count,
                                next_cursor: visible_seen,
                            });
                        }
                        scanned += 1;
                        if append_long_entry(
                            entry,
                            &mut lfn,
                            cursor,
                            output,
                            &mut count,
                            &mut visible_seen,
                        ) {
                            return Ok(DirectoryPage {
                                count,
                                next_cursor: cursor + count,
                            });
                        }
                    }
                }
            }
            DirectoryLocation::Cluster(start_cluster) => {
                let mut visited = [0u16; MAX_DIRECTORY_CLUSTERS_PER_SCAN];
                let mut visited_count = 0usize;
                let mut scanned = 0usize;
                let mut current = start_cluster;
                loop {
                    if scanned >= MAX_DIRECTORY_ENTRIES {
                        return Err(Error::DirectoryTooLarge);
                    }
                    if current < 2 || u32::from(current) > self.cluster_count + 1 {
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
                    let mut sector = [0u8; SECTOR_SIZE];
                    for sector_index in 0..self.sectors_per_cluster {
                        let lba = self.cluster_sector_lba(current, sector_index)?;
                        self.read_checked(device, lba, &mut sector)?;
                        for entry in sector.chunks_exact(32) {
                            if scanned == MAX_DIRECTORY_ENTRIES {
                                return Err(Error::DirectoryTooLarge);
                            }
                            scanned += 1;
                            if entry[0] == 0 {
                                return Ok(DirectoryPage {
                                    count,
                                    next_cursor: visible_seen,
                                });
                            }
                            if append_long_entry(
                                entry,
                                &mut lfn,
                                cursor,
                                output,
                                &mut count,
                                &mut visible_seen,
                            ) {
                                return Ok(DirectoryPage {
                                    count,
                                    next_cursor: cursor + count,
                                });
                            }
                        }
                    }
                    let next = self.fat_entry(device, current)?;
                    if next >= FAT16_EOC_MIN {
                        break;
                    }
                    self.validate_next_cluster(
                        next,
                        self.cluster_count + 1,
                        &visited[..visited_count],
                    )?;
                    current = next;
                }
            }
        }
        Ok(DirectoryPage {
            count,
            next_cursor: visible_seen,
        })
    }

    /// Read a full UTF-8 LFN page without changing the stable syscall-79 record ABI.
    pub fn list_directory_unicode_page<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
        cursor: usize,
        output: &mut [UnicodeLongDirectoryEntry],
    ) -> Result<DirectoryPage, Error<D::Error>> {
        self.reset_metadata_cache();
        if cursor > MAX_DIRECTORY_ENTRIES {
            return Err(Error::DirectoryTooLarge);
        }
        if output.is_empty() {
            return Err(Error::DirectoryOutputTooSmall);
        }
        let directory = self.resolve_directory(device, path)?;
        let mut lfn = LfnState::EMPTY;
        let mut count = 0usize;
        let mut visible_seen = 0usize;
        match directory {
            DirectoryLocation::Root => {
                let mut sector = [0u8; SECTOR_SIZE];
                let mut scanned = 0u16;
                for sector_index in 0..self.root_dir_sectors {
                    let lba = self
                        .root_start
                        .checked_add(sector_index)
                        .ok_or(Error::InvalidGeometry)?;
                    self.read_checked(device, lba, &mut sector)?;
                    for entry in sector.chunks_exact(32) {
                        if scanned == self.root_entries || entry[0] == 0 {
                            return Ok(DirectoryPage {
                                count,
                                next_cursor: visible_seen,
                            });
                        }
                        scanned += 1;
                        if append_unicode_long_entry(
                            entry,
                            &mut lfn,
                            cursor,
                            output,
                            &mut count,
                            &mut visible_seen,
                        ) {
                            return Ok(DirectoryPage {
                                count,
                                next_cursor: cursor + count,
                            });
                        }
                    }
                }
            }
            DirectoryLocation::Cluster(start_cluster) => {
                let mut visited = [0u16; MAX_DIRECTORY_CLUSTERS_PER_SCAN];
                let mut visited_count = 0usize;
                let mut scanned = 0usize;
                let mut current = start_cluster;
                loop {
                    if scanned >= MAX_DIRECTORY_ENTRIES {
                        return Err(Error::DirectoryTooLarge);
                    }
                    if current < 2 || u32::from(current) > self.cluster_count + 1 {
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
                    let mut sector = [0u8; SECTOR_SIZE];
                    for sector_index in 0..self.sectors_per_cluster {
                        let lba = self.cluster_sector_lba(current, sector_index)?;
                        self.read_checked(device, lba, &mut sector)?;
                        for entry in sector.chunks_exact(32) {
                            if scanned == MAX_DIRECTORY_ENTRIES {
                                return Err(Error::DirectoryTooLarge);
                            }
                            scanned += 1;
                            if entry[0] == 0 {
                                return Ok(DirectoryPage {
                                    count,
                                    next_cursor: visible_seen,
                                });
                            }
                            if append_unicode_long_entry(
                                entry,
                                &mut lfn,
                                cursor,
                                output,
                                &mut count,
                                &mut visible_seen,
                            ) {
                                return Ok(DirectoryPage {
                                    count,
                                    next_cursor: cursor + count,
                                });
                            }
                        }
                    }
                    let next = self.fat_entry(device, current)?;
                    if next >= FAT16_EOC_MIN {
                        break;
                    }
                    self.validate_next_cluster(
                        next,
                        self.cluster_count + 1,
                        &visited[..visited_count],
                    )?;
                    current = next;
                }
            }
        }
        Ok(DirectoryPage {
            count,
            next_cursor: visible_seen,
        })
    }

    fn resolve_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<DirectoryLocation, Error<D::Error>> {
        let (components, component_count) = if path.is_empty() {
            ([LongPathComponent::EMPTY; MAX_PATH_COMPONENTS], 0)
        } else {
            long_path(path)?
        };
        let mut directory = DirectoryLocation::Root;
        for component in &components[..component_count] {
            let (cluster, _, attributes, _, _) =
                self.find_entry_for_component(device, directory, component.as_slice())?;
            if attributes & 0x10 == 0 {
                return Err(Error::NotDirectory);
            }
            if cluster < 2 || u32::from(cluster) > self.cluster_count + 1 {
                return Err(Error::InvalidStartCluster);
            }
            directory = DirectoryLocation::Cluster(cluster);
        }
        Ok(directory)
    }

    fn resolve_components<D: SectorDevice>(
        &self,
        device: &mut D,
        components: &[[u8; 11]],
    ) -> Result<DirectoryLocation, Error<D::Error>> {
        let mut directory = DirectoryLocation::Root;
        for component in components {
            let (start_cluster, _, attributes, _, _) =
                self.find_entry_in_directory(device, directory, component)?;
            if attributes & 0x10 == 0 {
                return Err(Error::NotDirectory);
            }
            if start_cluster < 2 || u32::from(start_cluster) > self.cluster_count + 1 {
                return Err(Error::InvalidStartCluster);
            }
            directory = DirectoryLocation::Cluster(start_cluster);
        }
        Ok(directory)
    }

    fn resolve_path_entry<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<(DirectoryLocation, [u8; 11], u16, u32, u8, u32, u16), Error<D::Error>> {
        if let Ok((components, component_count)) = short_path::<D::Error>(path) {
            let parent = self.resolve_components(device, &components[..component_count - 1])?;
            let short_name = components[component_count - 1];
            let (cluster, size, attributes, lba, offset) =
                self.find_entry_in_directory(device, parent, &short_name)?;
            return Ok((parent, short_name, cluster, size, attributes, lba, offset));
        }
        let (components, component_count) = long_path(path)?;
        let mut parent = DirectoryLocation::Root;
        for component in &components[..component_count - 1] {
            let (cluster, _, attributes, _, _) =
                self.find_entry_for_component(device, parent, component.as_slice())?;
            if attributes & 0x10 == 0 {
                return Err(Error::NotDirectory);
            }
            if cluster < 2 || u32::from(cluster) > self.cluster_count + 1 {
                return Err(Error::InvalidStartCluster);
            }
            parent = DirectoryLocation::Cluster(cluster);
        }
        let (cluster, size, attributes, lba, offset) = self.find_entry_for_component(
            device,
            parent,
            components[component_count - 1].as_slice(),
        )?;
        let mut sector = [0u8; SECTOR_SIZE];
        self.read_checked(device, lba, &mut sector)?;
        let entry_offset = usize::from(offset);
        if entry_offset > SECTOR_SIZE - 32 || entry_offset % 32 != 0 {
            return Err(Error::InvalidGeometry);
        }
        let short_name = sector[entry_offset..entry_offset + 11]
            .try_into()
            .map_err(|_| Error::InvalidGeometry)?;
        Ok((parent, short_name, cluster, size, attributes, lba, offset))
    }

    fn resolve_existing_path_components<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<([[u8; 11]; MAX_PATH_COMPONENTS], usize), Error<D::Error>> {
        if let Ok((components, component_count)) = short_path::<D::Error>(path) {
            return Ok((components, component_count));
        }
        let (components, component_count) = long_path(path)?;
        let mut short_components = [[0u8; 11]; MAX_PATH_COMPONENTS];
        let mut directory = DirectoryLocation::Root;
        for (index, component) in components[..component_count].iter().enumerate() {
            let (cluster, _, attributes, lba, offset) =
                self.find_entry_for_component(device, directory, component.as_slice())?;
            let mut sector = [0u8; SECTOR_SIZE];
            self.read_checked(device, lba, &mut sector)?;
            let entry_offset = usize::from(offset);
            if entry_offset > SECTOR_SIZE - 32 || entry_offset % 32 != 0 {
                return Err(Error::InvalidGeometry);
            }
            short_components[index].copy_from_slice(&sector[entry_offset..entry_offset + 11]);
            if index + 1 < component_count {
                if attributes & 0x10 == 0 {
                    return Err(Error::NotDirectory);
                }
                if cluster < 2 || u32::from(cluster) > self.cluster_count + 1 {
                    return Err(Error::InvalidStartCluster);
                }
                directory = DirectoryLocation::Cluster(cluster);
            }
        }
        Ok((short_components, component_count))
    }

    /// Exclusively create a regular file in the root or an existing subdirectory.
    pub fn create_file<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<File, Error<D::Error>> {
        self.reset_metadata_cache();
        if let Ok((components, component_count)) = short_path::<D::Error>(path) {
            let parent_directory =
                self.resolve_components(device, &components[..component_count - 1])?;
            return self.create_entry_in_directory(
                device,
                parent_directory,
                components[component_count - 1],
            );
        }

        let (components, component_count) = long_path::<D::Error>(path)?;
        let (parent_path, name) = path.rsplit_once('/').unwrap_or(("", path));
        let parent_directory = self.resolve_directory(device, parent_path)?;
        let name_bytes = name.as_bytes();
        match self.find_entry_for_component(
            device,
            parent_directory,
            components[component_count - 1].as_slice(),
        ) {
            Ok((_, _, attributes, _, _)) => {
                return Err(if attributes & 0x10 != 0 {
                    Error::IsDirectory
                } else {
                    Error::FileExists
                });
            }
            Err(Error::FileNotFound) => {}
            Err(error) => return Err(error),
        }

        if let Ok(short_name) = short_name::<D::Error>(name) {
            return self.create_entry_in_directory(device, parent_directory, short_name);
        }
        if component_count == 0 || !valid_lfn_component(name_bytes) {
            return Err(Error::InvalidPath);
        }
        self.create_long_file_entry(device, parent_directory, name_bytes)
    }

    /// Create one short-name directory under the root or an existing directory.
    /// The parent path may be nested, but each call creates only its final component.
    pub fn create_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<(), Error<D::Error>> {
        self.reset_metadata_cache();
        let (components, component_count) = long_path(path)?;
        let (parent_path, name) = path.rsplit_once('/').unwrap_or(("", path));
        let parent_directory = self.resolve_directory(device, parent_path)?;
        match self.find_entry_for_component(
            device,
            parent_directory,
            components[component_count - 1].as_slice(),
        ) {
            Ok(_) => return Err(Error::FileExists),
            Err(Error::FileNotFound) => {}
            Err(error) => return Err(error),
        }
        self.create_directory_named(device, parent_directory, name.as_bytes())?;
        Ok(())
    }

    /// Create each missing directory in a bounded ASCII short- or long-name path. Existing directories are
    /// accepted; an existing regular file in any component is rejected as NotDirectory.
    /// Earlier components remain created if a later component cannot be created.
    pub fn create_directories<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<(), Error<D::Error>> {
        self.reset_metadata_cache();
        let (components, component_count) = long_path(path)?;
        let mut directory = DirectoryLocation::Root;
        let mut original_components = path.split('/');
        for component in &components[..component_count] {
            let original_name = original_components.next().ok_or(Error::InvalidPath)?;
            match self.find_entry_for_component(device, directory, component.as_slice()) {
                Ok((start_cluster, _, attributes, _, _)) => {
                    if attributes & 0x10 == 0 {
                        return Err(Error::NotDirectory);
                    }
                    if start_cluster < 2 || u32::from(start_cluster) > self.cluster_count + 1 {
                        return Err(Error::InvalidStartCluster);
                    }
                    directory = DirectoryLocation::Cluster(start_cluster);
                }
                Err(Error::FileNotFound) => {
                    let cluster =
                        self.create_directory_named(device, directory, original_name.as_bytes())?;
                    directory = DirectoryLocation::Cluster(cluster);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn create_directory_named<D: SectorDevice>(
        &self,
        device: &mut D,
        parent_directory: DirectoryLocation,
        name: &[u8],
    ) -> Result<u16, Error<D::Error>> {
        if let Ok(name) = core::str::from_utf8(name) {
            if let Ok(short_name) = short_name::<D::Error>(name) {
                return self.create_directory_in_directory(device, parent_directory, short_name);
            }
        }
        self.create_long_directory_in_directory(device, parent_directory, name)
    }

    fn create_directory_in_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        parent_directory: DirectoryLocation,
        short_name: [u8; 11],
    ) -> Result<u16, Error<D::Error>> {
        let slot =
            match self.find_creation_slot_with_growth(device, parent_directory, short_name, 2) {
                Ok(slot) => slot,
                Err(Error::IsDirectory) => return Err(Error::FileExists),
                Err(error) => return Err(error),
            };
        let free_clusters = self.find_free_clusters(device, 1)?;
        let cluster = free_clusters[0];
        self.initialize_directory_cluster(device, cluster, parent_directory)?;
        if let Err(error) = self.set_fat_entry_all(device, cluster, u16::MAX) {
            self.rollback_fat_append(device, &[cluster], None);
            return Err(error);
        }
        if let Err(error) =
            self.write_new_entry(device, parent_directory, short_name, slot, 0x10, cluster)
        {
            self.rollback_fat_append(device, &[cluster], None);
            return Err(error);
        }
        Ok(cluster)
    }

    /// Remove one regular file after validating its complete allocation chain and references.
    /// Directories are never removed. The entry is hidden before clusters are freed; a media
    /// error restores the chain before attempting to restore the directory entry.
    pub fn unlink_file<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<(), Error<D::Error>> {
        self.reset_metadata_cache();
        let (
            parent_directory,
            short_name,
            start_cluster,
            size,
            attributes,
            directory_lba,
            directory_offset,
        ) = self.resolve_path_entry(device, path)?;
        if attributes & 0x10 != 0 {
            return Err(Error::IsDirectory);
        }
        if attributes & 0x01 != 0 {
            return Err(Error::ReadOnly);
        }

        let file = File {
            start_cluster,
            size,
            directory_lba,
            directory_offset,
            short_name,
            parent_directory,
            write_authorized: false,
        };
        let chain = self.validate_complete_file_chain(device, file)?;
        self.ensure_unlink_references(
            device,
            parent_directory,
            short_name,
            directory_lba,
            directory_offset,
            false,
            &chain,
        )?;

        let mut original_directory = [0u8; SECTOR_SIZE];
        self.read_checked(device, directory_lba, &mut original_directory)?;
        let offset = usize::from(directory_offset);
        if offset > SECTOR_SIZE - 32 || offset % 32 != 0 {
            return Err(Error::InvalidGeometry);
        }
        let entry = &original_directory[offset..offset + 32];
        if entry[0] == 0
            || entry[0] == 0xe5
            || entry[11] & 0x19 != 0
            || &entry[..11] != &short_name
            || read_u16(entry, 26) != start_cluster
            || read_u32(entry, 28) != size
        {
            return Err(Error::UnsupportedOperation);
        }

        let (directory_snapshot, directory_patch_count) = self
            .mark_entry_deleted_with_lfn(
                device,
                parent_directory,
                directory_lba,
                directory_offset,
                &short_name,
            )
            .map_err(|(error, _)| error)?;

        for index in 0..chain.count {
            if let Err(error) = self.set_fat_entry_all(device, chain.clusters[index], 0) {
                let mut chain_restored = true;
                for restore_index in (0..chain.count).rev() {
                    if self
                        .set_fat_entry_all(
                            device,
                            chain.clusters[restore_index],
                            chain.old_values[restore_index],
                        )
                        .is_err()
                    {
                        chain_restored = false;
                    }
                }
                if chain_restored {
                    let _ = self.restore_directory_snapshot(
                        device,
                        &directory_snapshot,
                        directory_patch_count,
                    );
                }
                return Err(error);
            }
        }
        Ok(())
    }

    /// Empty one regular file while preserving its directory entry and releasing its clusters.
    /// The allocation chain and all volume references are validated before any writes. The
    /// directory entry is cleared before clusters are freed; on a FAT write failure, the
    /// original chain and directory sector are restored when possible.
    pub fn truncate_file<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<(), Error<D::Error>> {
        self.reset_metadata_cache();
        let (
            parent_directory,
            short_name,
            start_cluster,
            size,
            attributes,
            directory_lba,
            directory_offset,
        ) = self.resolve_path_entry(device, path)?;
        if attributes & 0x10 != 0 {
            return Err(Error::IsDirectory);
        }
        if attributes & 0x01 != 0 {
            return Err(Error::ReadOnly);
        }

        let file = File {
            start_cluster,
            size,
            directory_lba,
            directory_offset,
            short_name,
            parent_directory,
            write_authorized: false,
        };
        let chain = self.validate_complete_file_chain(device, file)?;
        self.ensure_unlink_references(
            device,
            parent_directory,
            short_name,
            directory_lba,
            directory_offset,
            false,
            &chain,
        )?;

        let mut original_directory = [0u8; SECTOR_SIZE];
        self.read_checked(device, directory_lba, &mut original_directory)?;
        let offset = usize::from(directory_offset);
        if offset > SECTOR_SIZE - 32 || offset % 32 != 0 {
            return Err(Error::InvalidGeometry);
        }
        let entry = &original_directory[offset..offset + 32];
        if entry[0] == 0
            || entry[0] == 0xe5
            || entry[11] & 0x19 != 0
            || &entry[..11] != &short_name
            || read_u16(entry, 26) != start_cluster
            || read_u32(entry, 28) != size
        {
            return Err(if entry[11] & 0x01 != 0 {
                Error::ReadOnly
            } else {
                Error::UnsupportedOperation
            });
        }

        let mut truncated_directory = original_directory;
        truncated_directory[offset + 26..offset + 28].fill(0);
        truncated_directory[offset + 28..offset + 32].fill(0);
        if let Err(error) = self.write_checked(device, directory_lba, &truncated_directory) {
            let _ = self.write_checked(device, directory_lba, &original_directory);
            return Err(error);
        }

        for index in 0..chain.count {
            if let Err(error) = self.set_fat_entry_all(device, chain.clusters[index], 0) {
                let mut chain_restored = true;
                for restore_index in (0..chain.count).rev() {
                    if self
                        .set_fat_entry_all(
                            device,
                            chain.clusters[restore_index],
                            chain.old_values[restore_index],
                        )
                        .is_err()
                    {
                        chain_restored = false;
                    }
                }
                if chain_restored {
                    let _ = self.write_checked(device, directory_lba, &original_directory);
                }
                return Err(error);
            }
        }
        Ok(())
    }

    /// Set or clear the FAT16 read-only bit on an existing regular file.
    /// All other directory metadata and the file's cluster chain remain unchanged.
    pub fn set_file_readonly<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
        readonly: bool,
    ) -> Result<(), Error<D::Error>> {
        self.reset_metadata_cache();
        let file = self.open_file(device, path)?;
        let mut original_directory = [0u8; SECTOR_SIZE];
        self.read_checked(device, file.directory_lba, &mut original_directory)?;
        let offset = usize::from(file.directory_offset);
        if offset > SECTOR_SIZE - 32 || offset % 32 != 0 {
            return Err(Error::InvalidGeometry);
        }
        let entry = &original_directory[offset..offset + 32];
        if entry[0] == 0
            || entry[0] == 0xe5
            || entry[11] & 0x1c != 0
            || &entry[..11] != &file.short_name
            || read_u16(entry, 26) != file.start_cluster
            || read_u32(entry, 28) != file.size
        {
            return Err(if entry[11] & 0x10 != 0 {
                Error::IsDirectory
            } else {
                Error::UnsupportedOperation
            });
        }

        let mut updated_directory = original_directory;
        if readonly {
            updated_directory[offset + 11] |= 0x01;
        } else {
            updated_directory[offset + 11] &= !0x01;
        }
        if updated_directory == original_directory {
            return Ok(());
        }
        if let Err(error) = self.write_checked(device, file.directory_lba, &updated_directory) {
            let _ = self.write_checked(device, file.directory_lba, &original_directory);
            return Err(error);
        }
        Ok(())
    }

    /// Remove one empty short-name directory after validating its full FAT chain and ownership.
    /// The root itself is not a valid target. The entry is hidden before the chain is freed;
    /// on a media-write error, the original chain is restored before restoring the entry.
    pub fn remove_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<(), Error<D::Error>> {
        self.reset_metadata_cache();
        let (
            parent_directory,
            short_name,
            start_cluster,
            size,
            attributes,
            directory_lba,
            directory_offset,
        ) = self.resolve_path_entry(device, path)?;
        if attributes & 0x10 == 0 {
            return Err(Error::NotDirectory);
        }
        if attributes & 0x01 != 0 {
            return Err(Error::ReadOnly);
        }
        if size != 0 {
            return Err(Error::UnsupportedOperation);
        }
        if start_cluster < 2 || u32::from(start_cluster) > self.cluster_count + 1 {
            return Err(Error::InvalidStartCluster);
        }

        let chain = self.validate_complete_directory_chain(device, start_cluster)?;
        self.validate_empty_directory(device, parent_directory, start_cluster, &chain)?;
        self.ensure_unlink_references(
            device,
            parent_directory,
            short_name,
            directory_lba,
            directory_offset,
            true,
            &chain,
        )?;

        let mut original_directory = [0u8; SECTOR_SIZE];
        self.read_checked(device, directory_lba, &mut original_directory)?;
        let offset = usize::from(directory_offset);
        if offset > SECTOR_SIZE - 32 || offset % 32 != 0 {
            return Err(Error::InvalidGeometry);
        }
        let entry = &original_directory[offset..offset + 32];
        if entry[0] == 0
            || entry[0] == 0xe5
            || entry[11] & 0x19 != 0x10
            || &entry[..11] != &short_name
            || read_u16(entry, 26) != start_cluster
            || read_u32(entry, 28) != size
        {
            return Err(Error::UnsupportedOperation);
        }

        let (directory_snapshot, directory_patch_count) = self
            .mark_entry_deleted_with_lfn(
                device,
                parent_directory,
                directory_lba,
                directory_offset,
                &short_name,
            )
            .map_err(|(error, _)| error)?;

        for index in 0..chain.count {
            if let Err(error) = self.set_fat_entry_all(device, chain.clusters[index], 0) {
                let mut chain_restored = true;
                for restore_index in (0..chain.count).rev() {
                    if self
                        .set_fat_entry_all(
                            device,
                            chain.clusters[restore_index],
                            chain.old_values[restore_index],
                        )
                        .is_err()
                    {
                        chain_restored = false;
                    }
                }
                if chain_restored {
                    let _ = self.restore_directory_snapshot(
                        device,
                        &directory_snapshot,
                        directory_patch_count,
                    );
                }
                return Err(error);
            }
        }
        Ok(())
    }

    /// Remove a file or directory tree after validating every entry before the first write.
    /// Traversal is limited to four path components and 256 total entries. Open files,
    /// read-only entries, malformed directory records, and cross-linked chains are rejected.
    pub fn remove_tree<D, F>(
        &self,
        device: &mut D,
        path: &str,
        mut is_open: F,
    ) -> Result<(), Error<D::Error>>
    where
        D: SectorDevice,
        F: FnMut(File) -> bool,
    {
        self.reset_metadata_cache();
        let (mut components, component_count) =
            self.resolve_existing_path_components(device, path)?;
        let parent = self.resolve_components(device, &components[..component_count - 1])?;
        let mut remaining = MAX_REMOVE_TREE_ENTRIES;
        self.validate_remove_tree_entry(
            device,
            parent,
            components[component_count - 1],
            &mut components,
            component_count,
            &mut remaining,
            &mut is_open,
        )?;
        let mut remaining = MAX_REMOVE_TREE_ENTRIES;
        self.remove_tree_entry(
            device,
            parent,
            components[component_count - 1],
            &mut components,
            component_count,
            &mut remaining,
        )
    }

    /// Copy a directory tree to a new path after validating the whole source first.
    /// The destination must be absent and its parent must already exist. Traversal is
    /// limited to 256 entries and four path components; a full nested destination
    /// parent may grow up to the 4,096-entry scan limit. Write failures trigger
    /// best-effort removal of the partial destination.
    pub fn copy_tree<D, F>(
        &self,
        device: &mut D,
        source: &str,
        destination: &str,
        mut is_open: F,
    ) -> Result<(), Error<D::Error>>
    where
        D: SectorDevice,
        F: FnMut(File) -> bool,
    {
        self.reset_metadata_cache();
        let (mut source_components, source_count) =
            self.resolve_existing_path_components(device, source)?;
        let (destination_path_components, destination_count) = long_path::<D::Error>(destination)?;
        let (destination_parent_path, destination_name) =
            destination.rsplit_once('/').unwrap_or(("", destination));
        let destination_name_bytes = destination_name.as_bytes();
        let destination_parent = self.resolve_directory(device, destination_parent_path)?;
        match self.find_entry_for_component(
            device,
            destination_parent,
            destination_path_components[destination_count - 1].as_slice(),
        ) {
            Ok(_) => return Err(Error::FileExists),
            Err(Error::FileNotFound) => {}
            Err(error) => return Err(error),
        }
        let destination_short_name = match core::str::from_utf8(destination_name_bytes)
            .ok()
            .and_then(|name| short_name::<D::Error>(name).ok())
        {
            Some(short_name) => short_name,
            None => {
                self.find_unique_short_alias(device, destination_parent, destination_name_bytes)?
            }
        };
        let mut destination_components = [[0u8; 11]; MAX_PATH_COMPONENTS];
        let destination_parent_count = if destination_parent_path.is_empty() {
            0
        } else {
            let (parent_components, count) =
                self.resolve_existing_path_components(device, destination_parent_path)?;
            destination_components[..count].copy_from_slice(&parent_components[..count]);
            count
        };
        if destination_parent_count + 1 != destination_count {
            return Err(Error::InvalidPath);
        }
        destination_components[destination_parent_count] = destination_short_name;
        if destination_count >= source_count
            && destination_components[..source_count] == source_components[..source_count]
        {
            return Err(Error::UnsupportedOperation);
        }

        let source_parent =
            self.resolve_components(device, &source_components[..source_count - 1])?;
        let source_name = source_components[source_count - 1];
        let (source_cluster, _, source_attributes, _, _) =
            self.find_entry_in_directory(device, source_parent, &source_name)?;
        if source_attributes & 0x10 == 0 {
            return Err(Error::NotDirectory);
        }
        let destination_slots = match core::str::from_utf8(destination_name_bytes)
            .ok()
            .and_then(|name| short_name::<D::Error>(name).ok())
        {
            Some(_) => 1,
            None => {
                lfn_unit_count(destination_name_bytes)
                    .ok_or(Error::InvalidPath)?
                    .div_ceil(13)
                    + 1
            }
        };
        let mut required_clusters =
            self.required_directory_growth_clusters(device, destination_parent, destination_slots)?;
        let mut entries_remaining = MAX_COPY_TREE_ENTRIES;
        self.validate_copy_tree_entry(
            device,
            source_parent,
            source_name,
            &mut source_components,
            source_count,
            &mut destination_components,
            destination_count,
            &mut entries_remaining,
            &mut required_clusters,
            &mut is_open,
        )?;
        self.ensure_free_clusters_available(device, required_clusters)?;

        let destination_cluster =
            self.create_directory_named(device, destination_parent, destination_name_bytes)?;
        let mut entries_remaining = MAX_COPY_TREE_ENTRIES - 1;
        if let Err(error) = self.copy_tree_contents(
            device,
            source_parent,
            DirectoryLocation::Cluster(source_cluster),
            DirectoryLocation::Cluster(destination_cluster),
            &mut source_components,
            source_count,
            &mut destination_components,
            destination_count,
            &mut entries_remaining,
        ) {
            if self.remove_tree(device, destination, |_| false).is_err() {
                return Err(Error::PartialCopy);
            }
            return Err(error);
        }
        Ok(())
    }

    fn validate_copy_tree_entry<D, F>(
        &self,
        device: &mut D,
        parent: DirectoryLocation,
        name: [u8; 11],
        source_components: &mut [[u8; 11]; MAX_PATH_COMPONENTS],
        source_count: usize,
        destination_components: &mut [[u8; 11]; MAX_PATH_COMPONENTS],
        destination_count: usize,
        entries_remaining: &mut usize,
        required_clusters: &mut usize,
        is_open: &mut F,
    ) -> Result<(), Error<D::Error>>
    where
        D: SectorDevice,
        F: FnMut(File) -> bool,
    {
        if source_count == 0
            || source_count > MAX_PATH_COMPONENTS
            || destination_count == 0
            || destination_count > MAX_PATH_COMPONENTS
            || *entries_remaining == 0
        {
            return Err(Error::DirectoryTooLarge);
        }
        *entries_remaining -= 1;
        let (start_cluster, size, attributes, directory_lba, directory_offset) =
            self.find_entry_in_directory(device, parent, &name)?;
        if attributes & 0x10 == 0 {
            if attributes & 0x18 != 0 || attributes & 0xc0 != 0 {
                return Err(Error::UnsupportedOperation);
            }
            let file = File {
                start_cluster,
                size,
                directory_lba,
                directory_offset,
                short_name: name,
                parent_directory: parent,
                write_authorized: false,
            };
            let _ = self.validate_complete_file_chain(device, file)?;
            if is_open(file) {
                return Err(Error::Busy);
            }
            let cluster_bytes = usize::try_from(
                self.sectors_per_cluster
                    .checked_mul(SECTOR_SIZE as u32)
                    .ok_or(Error::InvalidGeometry)?,
            )
            .map_err(|_| Error::InvalidGeometry)?;
            let file_clusters = size
                .checked_add(cluster_bytes as u32 - 1)
                .ok_or(Error::FileTooLarge)? as usize
                / cluster_bytes;
            *required_clusters = required_clusters
                .checked_add(file_clusters)
                .ok_or(Error::NoSpace)?;
            return Ok(());
        }

        if attributes & 0x08 != 0 || attributes & 0xc0 != 0 || size != 0 {
            return Err(Error::UnsupportedOperation);
        }
        if start_cluster < 2 || u32::from(start_cluster) > self.cluster_count + 1 {
            return Err(Error::InvalidStartCluster);
        }
        let chain = self.validate_complete_directory_chain(device, start_cluster)?;
        self.validate_directory_dots(device, parent, start_cluster, &chain)?;
        *required_clusters = required_clusters.checked_add(1).ok_or(Error::NoSpace)?;

        let entries_per_cluster = usize::try_from(
            self.sectors_per_cluster
                .checked_mul((SECTOR_SIZE / 32) as u32)
                .ok_or(Error::InvalidGeometry)?,
        )
        .map_err(|_| Error::InvalidGeometry)?;
        let mut child_slots = 0usize;
        let mut scanned = 0usize;
        let mut finished = false;
        let mut lfn = LfnState::EMPTY;
        for &cluster in &chain.clusters[..chain.count] {
            for sector_index in 0..self.sectors_per_cluster {
                let lba = self.cluster_sector_lba(cluster, sector_index)?;
                let mut sector = [0u8; SECTOR_SIZE];
                self.read_checked(device, lba, &mut sector)?;
                for entry in sector.chunks_exact(32) {
                    if scanned == MAX_DIRECTORY_ENTRIES {
                        return Err(Error::DirectoryTooLarge);
                    }
                    scanned += 1;
                    if entry[0] == 0 {
                        if lfn.active {
                            return Err(Error::UnsupportedOperation);
                        }
                        finished = true;
                        break;
                    }
                    if entry[0] == 0xe5 {
                        lfn.reset();
                        continue;
                    }
                    if entry[11] == 0x0f {
                        lfn.push(entry);
                        if !lfn.active || !lfn.valid {
                            return Err(Error::UnsupportedOperation);
                        }
                        continue;
                    }
                    let long_name = lfn.decode(&entry[..11]);
                    if lfn.active && long_name.is_none() {
                        return Err(Error::UnsupportedOperation);
                    }
                    lfn.reset();
                    if &entry[..11] == b".          " || &entry[..11] == b"..         " {
                        continue;
                    }
                    if entry[11] & 0x08 != 0 || entry[11] & 0xc0 != 0 {
                        return Err(Error::UnsupportedOperation);
                    }
                    child_slots = child_slots
                        .checked_add(
                            1 + long_name.map_or(0, |(name, length)| {
                                core::str::from_utf8(&name[..length])
                                    .expect("decoded VFAT name is UTF-8")
                                    .encode_utf16()
                                    .count()
                                    .div_ceil(13)
                            }),
                        )
                        .ok_or(Error::DirectoryTooLarge)?;
                    if source_count == MAX_PATH_COMPONENTS
                        || destination_count == MAX_PATH_COMPONENTS
                    {
                        return Err(Error::DirectoryTooLarge);
                    }
                    let child_name = normalized_short_name(&entry[..11])?;
                    source_components[source_count] = child_name;
                    destination_components[destination_count] = child_name;
                    let mut checked_path = [0u8; MAX_SHORT_PATH_BYTES];
                    let _ = format_short_path(
                        &source_components[..source_count + 1],
                        &mut checked_path,
                    )?;
                    let _ = format_short_path(
                        &destination_components[..destination_count + 1],
                        &mut checked_path,
                    )?;
                    self.validate_copy_tree_entry(
                        device,
                        DirectoryLocation::Cluster(start_cluster),
                        child_name,
                        source_components,
                        source_count + 1,
                        destination_components,
                        destination_count + 1,
                        entries_remaining,
                        required_clusters,
                        is_open,
                    )?;
                }
                if finished {
                    break;
                }
            }
            if finished {
                break;
            }
        }
        let first_cluster_capacity = entries_per_cluster
            .checked_sub(2)
            .filter(|capacity| *capacity > 0)
            .ok_or(Error::InvalidGeometry)?;
        let entries_beyond_first_cluster = child_slots.saturating_sub(first_cluster_capacity);
        let additional_directory_clusters = entries_beyond_first_cluster
            .checked_add(entries_per_cluster - 1)
            .ok_or(Error::DirectoryTooLarge)?
            / entries_per_cluster;
        *required_clusters = required_clusters
            .checked_add(additional_directory_clusters)
            .ok_or(Error::NoSpace)?;
        Ok(())
    }

    fn copy_tree_contents<D: SectorDevice>(
        &self,
        device: &mut D,
        source_parent: DirectoryLocation,
        source_directory: DirectoryLocation,
        destination_directory: DirectoryLocation,
        source_components: &mut [[u8; 11]; MAX_PATH_COMPONENTS],
        source_count: usize,
        destination_components: &mut [[u8; 11]; MAX_PATH_COMPONENTS],
        destination_count: usize,
        entries_remaining: &mut usize,
    ) -> Result<(), Error<D::Error>> {
        let start_cluster = match source_directory {
            DirectoryLocation::Cluster(cluster) => cluster,
            DirectoryLocation::Root => return Err(Error::NotDirectory),
        };
        let chain = self.validate_complete_directory_chain(device, start_cluster)?;
        self.validate_directory_dots(device, source_parent, start_cluster, &chain)?;
        let mut scanned = 0usize;
        let mut finished = false;
        let mut lfn = LfnState::EMPTY;
        for &cluster in &chain.clusters[..chain.count] {
            for sector_index in 0..self.sectors_per_cluster {
                let lba = self.cluster_sector_lba(cluster, sector_index)?;
                let mut sector = [0u8; SECTOR_SIZE];
                self.read_checked(device, lba, &mut sector)?;
                for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                    if scanned == MAX_DIRECTORY_ENTRIES {
                        return Err(Error::DirectoryTooLarge);
                    }
                    scanned += 1;
                    if entry[0] == 0 {
                        if lfn.active {
                            return Err(Error::UnsupportedOperation);
                        }
                        finished = true;
                        break;
                    }
                    if entry[0] == 0xe5 {
                        lfn.reset();
                        continue;
                    }
                    if entry[11] == 0x0f {
                        lfn.push(entry);
                        if !lfn.active || !lfn.valid {
                            return Err(Error::UnsupportedOperation);
                        }
                        continue;
                    }
                    let long_name = lfn.decode(&entry[..11]);
                    if lfn.active && long_name.is_none() {
                        return Err(Error::UnsupportedOperation);
                    }
                    lfn.reset();
                    if &entry[..11] == b".          " || &entry[..11] == b"..         " {
                        continue;
                    }
                    if entry[11] & 0x08 != 0 || entry[11] & 0xc0 != 0 {
                        return Err(Error::UnsupportedOperation);
                    }
                    if *entries_remaining == 0
                        || source_count == MAX_PATH_COMPONENTS
                        || destination_count == MAX_PATH_COMPONENTS
                    {
                        return Err(Error::DirectoryTooLarge);
                    }
                    *entries_remaining -= 1;
                    let name = normalized_short_name(&entry[..11])?;
                    source_components[source_count] = name;
                    destination_components[destination_count] = name;
                    let source_start = read_u16(entry, 26);
                    let size = read_u32(entry, 28);
                    if entry[11] & 0x10 != 0 {
                        if entry[11] & 0x08 != 0 || size != 0 {
                            return Err(Error::UnsupportedOperation);
                        }
                        if source_start < 2 || u32::from(source_start) > self.cluster_count + 1 {
                            return Err(Error::InvalidStartCluster);
                        }
                        let destination_start = if let Some((long_name, length)) = long_name {
                            self.create_directory_named(
                                device,
                                destination_directory,
                                &long_name[..length],
                            )?
                        } else {
                            self.create_directory_in_directory(device, destination_directory, name)?
                        };
                        self.copy_tree_contents(
                            device,
                            source_directory,
                            DirectoryLocation::Cluster(source_start),
                            DirectoryLocation::Cluster(destination_start),
                            source_components,
                            source_count + 1,
                            destination_components,
                            destination_count + 1,
                            entries_remaining,
                        )?;
                    } else {
                        if entry[11] & 0x18 != 0 {
                            return Err(Error::UnsupportedOperation);
                        }
                        if size as usize > MAX_FILE_BYTES {
                            return Err(Error::FileTooLarge);
                        }
                        let source_file = File {
                            start_cluster: source_start,
                            size,
                            directory_lba: lba,
                            directory_offset: (entry_index * 32) as u16,
                            short_name: name,
                            parent_directory: source_directory,
                            write_authorized: false,
                        };
                        let _ = self.validate_complete_file_chain(device, source_file)?;
                        let mut destination_file = if let Some((long_name, length)) = long_name {
                            self.create_long_file_entry(
                                device,
                                destination_directory,
                                &long_name[..length],
                            )?
                        } else {
                            self.create_entry_in_directory(device, destination_directory, name)?
                        };
                        self.copy_file_contents(device, source_file, &mut destination_file)?;
                    }
                }
                if finished {
                    break;
                }
            }
            if finished {
                break;
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn copy_file_contents<D: SectorDevice>(
        &self,
        device: &mut D,
        source: File,
        destination: &mut File,
    ) -> Result<(), Error<D::Error>> {
        // Recursive copies run on a bounded per-process kernel stack.
        let mut buffer = [0u8; SECTOR_SIZE * 4];
        let mut offset = 0usize;
        while offset < source.len() {
            let amount = self.read_file_at(device, source, offset, &mut buffer)?;
            if amount == 0 {
                return Err(Error::ChainTooShort);
            }
            let written = self.write_file_at(device, destination, offset, &buffer[..amount])?;
            if written != amount {
                return Err(Error::UnsupportedOperation);
            }
            offset = offset.checked_add(amount).ok_or(Error::FileTooLarge)?;
        }
        Ok(())
    }

    fn validate_remove_tree_entry<D, F>(
        &self,
        device: &mut D,
        parent: DirectoryLocation,
        name: [u8; 11],
        components: &mut [[u8; 11]; MAX_PATH_COMPONENTS],
        component_count: usize,
        remaining: &mut usize,
        is_open: &mut F,
    ) -> Result<(), Error<D::Error>>
    where
        D: SectorDevice,
        F: FnMut(File) -> bool,
    {
        if component_count == 0 || component_count > MAX_PATH_COMPONENTS {
            return Err(Error::DirectoryTooLarge);
        }
        if *remaining == 0 {
            return Err(Error::DirectoryTooLarge);
        }
        *remaining -= 1;
        let (start_cluster, size, attributes, directory_lba, directory_offset) =
            self.find_entry_in_directory(device, parent, &name)?;
        if attributes & 0x10 == 0 {
            if attributes & 0x01 != 0 {
                return Err(Error::ReadOnly);
            }
            if attributes & 0x18 != 0 || attributes & 0xc0 != 0 {
                return Err(Error::UnsupportedOperation);
            }
            let file = File {
                start_cluster,
                size,
                directory_lba,
                directory_offset,
                short_name: name,
                parent_directory: parent,
                write_authorized: false,
            };
            let chain = self.validate_complete_file_chain(device, file)?;
            self.ensure_unlink_references(
                device,
                parent,
                name,
                directory_lba,
                directory_offset,
                false,
                &chain,
            )?;
            if is_open(file) {
                return Err(Error::Busy);
            }
            return Ok(());
        }
        if attributes & 0x01 != 0 {
            return Err(Error::ReadOnly);
        }
        if attributes & 0x19 != 0x10 || attributes & 0xc0 != 0 || size != 0 {
            return Err(Error::UnsupportedOperation);
        }
        if start_cluster < 2 || u32::from(start_cluster) > self.cluster_count + 1 {
            return Err(Error::InvalidStartCluster);
        }
        let cluster_count = {
            let chain = self.validate_complete_directory_chain(device, start_cluster)?;
            self.validate_directory_dots(device, parent, start_cluster, &chain)?;
            self.ensure_unlink_references(
                device,
                parent,
                name,
                directory_lba,
                directory_offset,
                true,
                &chain,
            )?;
            chain.count
        };
        let mut current = start_cluster;
        let mut scanned = 0usize;
        let mut finished = false;
        let mut lfn = LfnState::EMPTY;
        for cluster_index in 0..cluster_count {
            for sector_index in 0..self.sectors_per_cluster {
                let lba = self.cluster_sector_lba(current, sector_index)?;
                let mut sector = [0u8; SECTOR_SIZE];
                self.read_checked(device, lba, &mut sector)?;
                for entry in sector.chunks_exact(32) {
                    if scanned == MAX_DIRECTORY_ENTRIES {
                        return Err(Error::DirectoryTooLarge);
                    }
                    scanned += 1;
                    if entry[0] == 0 {
                        if lfn.active {
                            return Err(Error::UnsupportedOperation);
                        }
                        finished = true;
                        break;
                    }
                    if entry[0] == 0xe5 {
                        lfn.reset();
                        continue;
                    }
                    if entry[11] == 0x0f {
                        lfn.push(entry);
                        continue;
                    }
                    if lfn.active && lfn.decode(&entry[..11]).is_none() {
                        return Err(Error::UnsupportedOperation);
                    }
                    lfn.reset();
                    if &entry[..11] == b".          " || &entry[..11] == b"..         " {
                        continue;
                    }
                    if entry[11] & 0x08 != 0 || entry[11] & 0xc0 != 0 {
                        return Err(Error::UnsupportedOperation);
                    }
                    if component_count == MAX_PATH_COMPONENTS {
                        return Err(Error::DirectoryTooLarge);
                    }
                    let child_name = normalized_short_name(&entry[..11])?;
                    components[component_count] = child_name;
                    let mut checked_path = [0u8; MAX_SHORT_PATH_BYTES];
                    let _ =
                        format_short_path(&components[..component_count + 1], &mut checked_path)?;
                    self.validate_remove_tree_entry(
                        device,
                        DirectoryLocation::Cluster(start_cluster),
                        child_name,
                        components,
                        component_count + 1,
                        remaining,
                        is_open,
                    )?;
                }
                if finished {
                    break;
                }
            }
            if finished || cluster_index + 1 == cluster_count {
                break;
            }
            current = self.fat_entry_consistent(device, current)?;
        }
        Ok(())
    }

    fn remove_tree_entry<D: SectorDevice>(
        &self,
        device: &mut D,
        parent: DirectoryLocation,
        name: [u8; 11],
        components: &mut [[u8; 11]; MAX_PATH_COMPONENTS],
        component_count: usize,
        remaining: &mut usize,
    ) -> Result<(), Error<D::Error>> {
        if component_count == 0 || component_count > MAX_PATH_COMPONENTS {
            return Err(Error::DirectoryTooLarge);
        }
        if *remaining == 0 {
            return Err(Error::DirectoryTooLarge);
        }
        *remaining -= 1;
        let (start_cluster, size, attributes, _, _) =
            self.find_entry_in_directory(device, parent, &name)?;
        let mut path_buffer = [0u8; MAX_SHORT_PATH_BYTES];
        if attributes & 0x10 == 0 {
            let path = format_short_path(&components[..component_count], &mut path_buffer)?;
            return self.unlink_file(device, path);
        }
        if attributes & 0x01 != 0 {
            return Err(Error::ReadOnly);
        }
        if attributes & 0x19 != 0x10 || attributes & 0xc0 != 0 || size != 0 {
            return Err(Error::UnsupportedOperation);
        }
        if start_cluster < 2 || u32::from(start_cluster) > self.cluster_count + 1 {
            return Err(Error::InvalidStartCluster);
        }
        let cluster_count = {
            let chain = self.validate_complete_directory_chain(device, start_cluster)?;
            self.validate_directory_dots(device, parent, start_cluster, &chain)?;
            chain.count
        };
        let mut current = start_cluster;
        let mut scanned = 0usize;
        let mut finished = false;
        let mut lfn = LfnState::EMPTY;
        for cluster_index in 0..cluster_count {
            for sector_index in 0..self.sectors_per_cluster {
                let lba = self.cluster_sector_lba(current, sector_index)?;
                let mut sector = [0u8; SECTOR_SIZE];
                self.read_checked(device, lba, &mut sector)?;
                for entry in sector.chunks_exact(32) {
                    if scanned == MAX_DIRECTORY_ENTRIES {
                        return Err(Error::DirectoryTooLarge);
                    }
                    scanned += 1;
                    if entry[0] == 0 {
                        if lfn.active {
                            return Err(Error::UnsupportedOperation);
                        }
                        finished = true;
                        break;
                    }
                    if entry[0] == 0xe5 {
                        lfn.reset();
                        continue;
                    }
                    if entry[11] == 0x0f {
                        lfn.push(entry);
                        continue;
                    }
                    if lfn.active && lfn.decode(&entry[..11]).is_none() {
                        return Err(Error::UnsupportedOperation);
                    }
                    lfn.reset();
                    if &entry[..11] == b".          " || &entry[..11] == b"..         " {
                        continue;
                    }
                    if entry[11] & 0x08 != 0 || entry[11] & 0xc0 != 0 {
                        return Err(Error::UnsupportedOperation);
                    }
                    if component_count == MAX_PATH_COMPONENTS {
                        return Err(Error::DirectoryTooLarge);
                    }
                    let child_name = normalized_short_name(&entry[..11])?;
                    components[component_count] = child_name;
                    let mut checked_path = [0u8; MAX_SHORT_PATH_BYTES];
                    let _ =
                        format_short_path(&components[..component_count + 1], &mut checked_path)?;
                    self.remove_tree_entry(
                        device,
                        DirectoryLocation::Cluster(start_cluster),
                        child_name,
                        components,
                        component_count + 1,
                        remaining,
                    )?;
                }
                if finished {
                    break;
                }
            }
            if finished || cluster_index + 1 == cluster_count {
                break;
            }
            current = self.fat_entry_consistent(device, current)?;
        }
        let path = format_short_path(&components[..component_count], &mut path_buffer)?;
        self.remove_directory(device, path)
    }

    fn validate_directory_dots<D: SectorDevice>(
        &self,
        device: &mut D,
        parent_directory: DirectoryLocation,
        start_cluster: u16,
        chain: &UnlinkChain,
    ) -> Result<(), Error<D::Error>> {
        if chain.count == 0 {
            return Err(Error::UnsupportedOperation);
        }
        let parent_cluster = match parent_directory {
            DirectoryLocation::Root => 0,
            DirectoryLocation::Cluster(cluster) => cluster,
        };
        let lba = self.cluster_sector_lba(chain.clusters[0], 0)?;
        let mut sector = [0u8; SECTOR_SIZE];
        self.read_checked(device, lba, &mut sector)?;
        let dot = &sector[..32];
        let dotdot = &sector[32..64];
        if dot[0] == 0xe5
            || &dot[..11] != b".          "
            || dot[11] != 0x10
            || read_u16(dot, 26) != start_cluster
            || read_u32(dot, 28) != 0
            || dotdot[0] == 0xe5
            || &dotdot[..11] != b"..         "
            || dotdot[11] != 0x10
            || read_u16(dotdot, 26) != parent_cluster
            || read_u32(dotdot, 28) != 0
        {
            return Err(Error::UnsupportedOperation);
        }
        Ok(())
    }

    /// Rename a file or directory in place or move it to another existing directory.
    /// Moves preserve metadata and cluster chains, never replace a target, and reject cycles.
    pub fn rename_path<D: SectorDevice>(
        &self,
        device: &mut D,
        old_path: &str,
        new_path: &str,
    ) -> Result<(), Error<D::Error>> {
        self.reset_metadata_cache();
        if let (Ok((old_short, old_count)), Ok((_new_short, _new_count))) = (
            short_path::<D::Error>(old_path),
            short_path::<D::Error>(new_path),
        ) {
            let old_parent = self.resolve_components(device, &old_short[..old_count - 1])?;
            if let Ok((_, _, _, lba, offset)) =
                self.find_entry_in_directory(device, old_parent, &old_short[old_count - 1])
            {
                let (_, lfn_count) = self.find_preceding_lfn_positions(
                    device,
                    old_parent,
                    lba,
                    offset,
                    &old_short[old_count - 1],
                )?;
                if lfn_count == 0 {
                    return self.rename_path_short(device, old_path, new_path);
                }
            } else {
                return self.rename_path_short(device, old_path, new_path);
            }
        }
        self.rename_path_with_lfn(device, old_path, new_path)
    }

    fn rename_path_with_lfn<D: SectorDevice>(
        &self,
        device: &mut D,
        old_path: &str,
        new_path: &str,
    ) -> Result<(), Error<D::Error>> {
        self.reset_metadata_cache();
        let (old_components, old_count) =
            self.resolve_existing_path_components(device, old_path)?;
        let (destination_components, destination_count) = long_path::<D::Error>(new_path)?;
        let (new_parent_path, new_name) = new_path.rsplit_once('/').unwrap_or(("", new_path));
        let new_name_bytes = new_name.as_bytes();
        let old_parent = self.resolve_components(device, &old_components[..old_count - 1])?;
        let new_parent = self.resolve_directory(device, new_parent_path)?;
        let (new_parent_components, new_parent_count) = if new_parent_path.is_empty() {
            ([[0u8; 11]; MAX_PATH_COMPONENTS], 0)
        } else {
            self.resolve_existing_path_components(device, new_parent_path)?
        };
        if new_parent_count + 1 != destination_count {
            return Err(Error::InvalidPath);
        }
        let old_name = old_components[old_count - 1];
        let (start_cluster, size, attributes, directory_lba, directory_offset) =
            self.find_entry_in_directory(device, old_parent, &old_name)?;
        self.find_preceding_lfn_positions(
            device,
            old_parent,
            directory_lba,
            directory_offset,
            &old_name,
        )?;

        let mut original_source_sector = [0u8; SECTOR_SIZE];
        self.read_checked(device, directory_lba, &mut original_source_sector)?;
        let source_offset = usize::from(directory_offset);
        if source_offset > SECTOR_SIZE - 32 || source_offset % 32 != 0 {
            return Err(Error::InvalidGeometry);
        }
        let mut source_entry = [0u8; 32];
        source_entry.copy_from_slice(&original_source_sector[source_offset..source_offset + 32]);
        if source_entry[0] == 0
            || source_entry[0] == 0xe5
            || &source_entry[..11] != &old_name
            || source_entry[11] != attributes
            || read_u16(&source_entry, 26) != start_cluster
            || read_u32(&source_entry, 28) != size
        {
            return Err(Error::UnsupportedOperation);
        }

        let is_directory = attributes & 0x10 != 0;
        if is_directory {
            if attributes & 0x19 != 0x10 || attributes & 0xc0 != 0 || size != 0 {
                return Err(Error::UnsupportedOperation);
            }
            if start_cluster < 2 || u32::from(start_cluster) > self.cluster_count + 1 {
                return Err(Error::InvalidStartCluster);
            }
            let chain = self.validate_complete_directory_chain(device, start_cluster)?;
            self.validate_directory_dots(device, old_parent, start_cluster, &chain)?;
            let checked_old_parent = self.resolve_directory_move_parent(
                device,
                &old_components[..old_count - 1],
                start_cluster,
            )?;
            let checked_new_parent = self.resolve_directory_move_parent(
                device,
                &new_parent_components[..new_parent_count],
                start_cluster,
            )?;
            if checked_old_parent != old_parent || checked_new_parent != new_parent {
                return Err(Error::UnsupportedOperation);
            }
        } else {
            if attributes & 0x01 != 0 {
                return Err(Error::ReadOnly);
            }
            if attributes & 0x18 != 0 || attributes & 0xc0 != 0 {
                return Err(Error::UnsupportedOperation);
            }
            let file = File {
                start_cluster,
                size,
                directory_lba,
                directory_offset,
                short_name: old_name,
                parent_directory: old_parent,
                write_authorized: false,
            };
            let _ = self.validate_complete_file_chain(device, file)?;
        }

        let existing_destination = self.find_entry_for_component(
            device,
            new_parent,
            destination_components[destination_count - 1].as_slice(),
        );
        let same_source = match existing_destination {
            Ok((_, _, _, lba, offset)) => {
                if lba != directory_lba || offset != directory_offset {
                    return Err(Error::FileExists);
                }
                true
            }
            Err(Error::FileNotFound) => false,
            Err(error) => return Err(error),
        };
        let destination_short_name = match core::str::from_utf8(new_name_bytes)
            .ok()
            .and_then(|name| short_name::<D::Error>(name).ok())
        {
            Some(short_name) => short_name,
            None if same_source => old_name,
            None => self.find_unique_short_alias(device, new_parent, new_name_bytes)?,
        };
        if same_source
            && new_parent == old_parent
            && core::str::from_utf8(new_name_bytes)
                .ok()
                .and_then(|name| short_name::<D::Error>(name).ok())
                == Some(old_name)
        {
            return Ok(());
        }
        if old_parent == new_parent && old_path.rsplit('/').next() == Some(new_name) {
            return Ok(());
        }

        let long_name = if core::str::from_utf8(new_name_bytes)
            .ok()
            .and_then(|name| short_name::<D::Error>(name).ok())
            .is_some()
        {
            None
        } else {
            Some(new_name_bytes)
        };
        let slots_needed = long_name.map_or(Ok(1), |name| {
            lfn_unit_count(name)
                .map(|units| units.div_ceil(13) + 1)
                .ok_or(Error::InvalidPath)
        })?;
        let (run, growth) = self.find_creation_run_with_growth(device, new_parent, slots_needed)?;
        let new_file = match self.write_rename_entry_transaction(
            device,
            new_parent,
            long_name,
            destination_short_name,
            &run,
            &source_entry,
        ) {
            Ok(file) => file,
            Err((error, directory_restored)) => {
                if directory_restored && growth.count != 0 {
                    self.rollback_fat_append(
                        device,
                        &growth.clusters[..growth.count],
                        growth.old_tail,
                    );
                }
                return Err(if directory_restored {
                    error
                } else {
                    Error::PartialCopy
                });
            }
        };

        let mut original_dotdot = None;
        if is_directory && old_parent != new_parent {
            let dotdot_lba = self.cluster_sector_lba(start_cluster, 0)?;
            let mut original = [0u8; SECTOR_SIZE];
            self.read_checked(device, dotdot_lba, &mut original)?;
            let mut updated = original;
            let new_parent_cluster = match new_parent {
                DirectoryLocation::Root => 0,
                DirectoryLocation::Cluster(cluster) => cluster,
            };
            updated[32 + 26..32 + 28].copy_from_slice(&new_parent_cluster.to_le_bytes());
            if let Err(error) = self.write_checked(device, dotdot_lba, &updated) {
                if self.write_checked(device, dotdot_lba, &original).is_err() {
                    return Err(Error::PartialCopy);
                }
                if self
                    .mark_entry_deleted_with_lfn(
                        device,
                        new_parent,
                        new_file.directory_lba,
                        new_file.directory_offset,
                        &destination_short_name,
                    )
                    .is_err()
                {
                    return Err(Error::PartialCopy);
                }
                if growth.count != 0 {
                    self.rollback_fat_append(
                        device,
                        &growth.clusters[..growth.count],
                        growth.old_tail,
                    );
                }
                return Err(error);
            }
            original_dotdot = Some((dotdot_lba, original));
        }

        match self.mark_entry_deleted_with_lfn(
            device,
            old_parent,
            directory_lba,
            directory_offset,
            &old_name,
        ) {
            Ok(_) => Ok(()),
            Err((error, source_restored)) => {
                if !source_restored {
                    return Err(Error::PartialCopy);
                }
                if let Some((lba, original)) = original_dotdot {
                    if self.write_checked(device, lba, &original).is_err() {
                        return Err(Error::PartialCopy);
                    }
                }
                if self
                    .mark_entry_deleted_with_lfn(
                        device,
                        new_parent,
                        new_file.directory_lba,
                        new_file.directory_offset,
                        &destination_short_name,
                    )
                    .is_err()
                {
                    return Err(Error::PartialCopy);
                }
                if growth.count != 0 {
                    self.rollback_fat_append(
                        device,
                        &growth.clusters[..growth.count],
                        growth.old_tail,
                    );
                }
                Err(error)
            }
        }
    }

    fn rename_path_short<D: SectorDevice>(
        &self,
        device: &mut D,
        old_path: &str,
        new_path: &str,
    ) -> Result<(), Error<D::Error>> {
        self.reset_metadata_cache();
        let (old_components, old_count) = short_path(old_path)?;
        let (new_components, new_count) = short_path(new_path)?;
        let old_name = old_components[old_count - 1];
        let new_name = new_components[new_count - 1];
        let old_parent = self.resolve_components(device, &old_components[..old_count - 1])?;
        let new_parent = self.resolve_components(device, &new_components[..new_count - 1])?;

        let (start_cluster, size, attributes, directory_lba, directory_offset) =
            self.find_entry_in_directory(device, old_parent, &old_name)?;
        if attributes & 0x10 != 0 {
            return self.rename_directory(
                device,
                &old_components[..old_count],
                &new_components[..new_count],
                old_parent,
                new_parent,
                old_name,
                new_name,
                start_cluster,
                size,
                attributes,
                directory_lba,
                directory_offset,
            );
        }
        if attributes & 0x01 != 0 {
            return Err(Error::ReadOnly);
        }
        let file = File {
            start_cluster,
            size,
            directory_lba,
            directory_offset,
            short_name: old_name,
            parent_directory: old_parent,
            write_authorized: false,
        };
        let _ = self.validate_file_chain(device, file)?;
        if old_parent == new_parent && old_name == new_name {
            return Ok(());
        }

        let mut original_directory = [0u8; SECTOR_SIZE];
        self.read_checked(device, directory_lba, &mut original_directory)?;
        let offset = usize::from(directory_offset);
        if offset > SECTOR_SIZE - 32 || offset % 32 != 0 {
            return Err(Error::InvalidGeometry);
        }
        let entry = &original_directory[offset..offset + 32];
        if entry[0] == 0
            || entry[0] == 0xe5
            || entry[11] & 0x19 != 0
            || &entry[..11] != &old_name
            || read_u16(entry, 26) != start_cluster
            || read_u32(entry, 28) != size
        {
            return Err(Error::UnsupportedOperation);
        }

        if old_parent == new_parent {
            match self.find_entry_in_directory(device, old_parent, &new_name) {
                Ok(_) => return Err(Error::FileExists),
                Err(Error::FileNotFound) => {}
                Err(error) => return Err(error),
            }
            let mut renamed_directory = original_directory;
            renamed_directory[offset..offset + 11].copy_from_slice(&new_name);
            if let Err(error) = self.write_checked(device, directory_lba, &renamed_directory) {
                let _ = self.write_checked(device, directory_lba, &original_directory);
                return Err(error);
            }
            return Ok(());
        }

        let slot = self.find_creation_slot_with_growth(device, new_parent, new_name, 1)?;
        if slot.lba == directory_lba
            || slot
                .following
                .is_some_and(|(following_lba, _)| following_lba == directory_lba)
        {
            return Err(Error::UnsupportedOperation);
        }
        let destination_offset = usize::from(slot.offset);
        if destination_offset > SECTOR_SIZE - 32 || destination_offset % 32 != 0 {
            return Err(Error::InvalidGeometry);
        }
        let mut original_destination = [0u8; SECTOR_SIZE];
        self.read_checked(device, slot.lba, &mut original_destination)?;
        let destination_entry = &original_destination[destination_offset..destination_offset + 32];
        if destination_entry[0] != 0 && destination_entry[0] != 0xe5 {
            return Err(Error::FileExists);
        }

        let mut destination_sector = original_destination;
        let mut separate_following = None;
        if let Some((following_lba, following_offset)) = slot.following {
            let following_offset = usize::from(following_offset);
            if following_offset > SECTOR_SIZE - 32 || following_offset % 32 != 0 {
                return Err(Error::InvalidGeometry);
            }
            if following_lba == directory_lba {
                return Err(Error::UnsupportedOperation);
            }
            if following_lba == slot.lba {
                destination_sector[following_offset] = 0;
                if let Err(error) = self.write_checked(device, slot.lba, &destination_sector) {
                    let _ = self.write_checked(device, slot.lba, &original_destination);
                    return Err(error);
                }
            } else {
                let mut following_sector = [0u8; SECTOR_SIZE];
                self.read_checked(device, following_lba, &mut following_sector)?;
                let original_following = following_sector;
                following_sector[following_offset] = 0;
                if let Err(error) = self.write_checked(device, following_lba, &following_sector) {
                    let _ = self.write_checked(device, following_lba, &original_following);
                    return Err(error);
                }
                separate_following = Some((following_lba, original_following));
            }
        }

        let mut deleted_source = original_directory;
        deleted_source[offset] = 0xe5;
        if let Err(error) = self.write_checked(device, directory_lba, &deleted_source) {
            let _ = self.write_checked(device, directory_lba, &original_directory);
            if slot.following.is_some_and(|(lba, _)| lba == slot.lba) {
                let _ = self.write_checked(device, slot.lba, &original_destination);
            } else if let Some((following_lba, original_following)) = separate_following {
                let _ = self.write_checked(device, following_lba, &original_following);
            }
            return Err(error);
        }

        let mut moved_entry = [0u8; 32];
        moved_entry.copy_from_slice(&original_directory[offset..offset + 32]);
        moved_entry[..11].copy_from_slice(&new_name);
        destination_sector[destination_offset..destination_offset + 32]
            .copy_from_slice(&moved_entry);
        if let Err(error) = self.write_checked(device, slot.lba, &destination_sector) {
            let destination_restored = self
                .write_checked(device, slot.lba, &original_destination)
                .is_ok();
            let mut can_restore_source = destination_restored;
            if !can_restore_source {
                let mut observed_destination = [0u8; SECTOR_SIZE];
                if self
                    .read_checked(device, slot.lba, &mut observed_destination)
                    .is_ok()
                {
                    let observed_entry =
                        &observed_destination[destination_offset..destination_offset + 32];
                    let original_entry =
                        &original_destination[destination_offset..destination_offset + 32];
                    can_restore_source = observed_entry == original_entry;
                }
            }
            if can_restore_source {
                let _ = self.write_checked(device, directory_lba, &original_directory);
                if let Some((following_lba, original_following)) = separate_following {
                    let _ = self.write_checked(device, following_lba, &original_following);
                }
            }
            return Err(error);
        }
        Ok(())
    }

    fn rename_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        old_components: &[[u8; 11]],
        new_components: &[[u8; 11]],
        old_parent: DirectoryLocation,
        new_parent: DirectoryLocation,
        old_name: [u8; 11],
        new_name: [u8; 11],
        start_cluster: u16,
        size: u32,
        attributes: u8,
        directory_lba: u32,
        directory_offset: u16,
    ) -> Result<(), Error<D::Error>> {
        if attributes & 0x19 != 0x10 || attributes & 0xc0 != 0 || size != 0 {
            return Err(Error::UnsupportedOperation);
        }
        if start_cluster < 2 || u32::from(start_cluster) > self.cluster_count + 1 {
            return Err(Error::InvalidStartCluster);
        }

        let checked_old_parent = self.resolve_directory_move_parent(
            device,
            &old_components[..old_components.len() - 1],
            start_cluster,
        )?;
        let checked_new_parent = self.resolve_directory_move_parent(
            device,
            &new_components[..new_components.len() - 1],
            start_cluster,
        )?;
        if checked_old_parent != old_parent || checked_new_parent != new_parent {
            return Err(Error::UnsupportedOperation);
        }

        let chain = self.validate_complete_directory_chain(device, start_cluster)?;
        self.validate_directory_dots(device, old_parent, start_cluster, &chain)?;

        let offset = usize::from(directory_offset);
        if offset > SECTOR_SIZE - 32 || offset % 32 != 0 {
            return Err(Error::InvalidGeometry);
        }
        let mut original_source = [0u8; SECTOR_SIZE];
        self.read_checked(device, directory_lba, &mut original_source)?;
        let source_entry = &original_source[offset..offset + 32];
        if source_entry[0] == 0
            || source_entry[0] == 0xe5
            || source_entry[11] != attributes
            || &source_entry[..11] != &old_name
            || read_u16(source_entry, 26) != start_cluster
            || read_u32(source_entry, 28) != size
        {
            return Err(Error::UnsupportedOperation);
        }

        if old_parent == new_parent && old_name == new_name {
            return Ok(());
        }
        if old_parent == new_parent {
            match self.find_entry_in_directory(device, old_parent, &new_name) {
                Ok(_) => return Err(Error::FileExists),
                Err(Error::FileNotFound) => {}
                Err(error) => return Err(error),
            }
            let mut renamed_source = original_source;
            renamed_source[offset..offset + 11].copy_from_slice(&new_name);
            if let Err(error) = self.write_checked(device, directory_lba, &renamed_source) {
                let _ = self.write_checked(device, directory_lba, &original_source);
                return Err(error);
            }
            return Ok(());
        }

        match self.find_entry_in_directory(device, new_parent, &new_name) {
            Ok(_) => return Err(Error::FileExists),
            Err(Error::FileNotFound) => {}
            Err(error) => return Err(error),
        }
        let slot = self.find_creation_slot_with_growth(device, new_parent, new_name, 1)?;
        if slot.lba == directory_lba
            || slot
                .following
                .is_some_and(|(following_lba, _)| following_lba == directory_lba)
        {
            return Err(Error::UnsupportedOperation);
        }
        let destination_offset = usize::from(slot.offset);
        if destination_offset > SECTOR_SIZE - 32 || destination_offset % 32 != 0 {
            return Err(Error::InvalidGeometry);
        }
        let mut original_destination = [0u8; SECTOR_SIZE];
        self.read_checked(device, slot.lba, &mut original_destination)?;
        let destination_entry = &original_destination[destination_offset..destination_offset + 32];
        if destination_entry[0] != 0 && destination_entry[0] != 0xe5 {
            return Err(Error::FileExists);
        }

        let dotdot_lba = self.cluster_sector_lba(chain.clusters[0], 0)?;
        if dotdot_lba == directory_lba || dotdot_lba == slot.lba {
            return Err(Error::UnsupportedOperation);
        }
        let mut original_dotdot_sector = [0u8; SECTOR_SIZE];
        self.read_checked(device, dotdot_lba, &mut original_dotdot_sector)?;
        let mut dotdot_sector = original_dotdot_sector;
        let new_parent_cluster = match new_parent {
            DirectoryLocation::Root => 0,
            DirectoryLocation::Cluster(cluster) => cluster,
        };
        dotdot_sector[32 + 26] = new_parent_cluster as u8;
        dotdot_sector[32 + 27] = (new_parent_cluster >> 8) as u8;

        let mut destination_sector = original_destination;
        let mut separate_following = None;
        if let Some((following_lba, following_offset)) = slot.following {
            let following_offset = usize::from(following_offset);
            if following_offset > SECTOR_SIZE - 32 || following_offset % 32 != 0 {
                return Err(Error::InvalidGeometry);
            }
            if following_lba == directory_lba || following_lba == dotdot_lba {
                return Err(Error::UnsupportedOperation);
            }
            if following_lba == slot.lba {
                destination_sector[following_offset] = 0;
                if let Err(error) = self.write_checked(device, slot.lba, &destination_sector) {
                    let _ = self.write_checked(device, slot.lba, &original_destination);
                    return Err(error);
                }
            } else {
                let mut following_sector = [0u8; SECTOR_SIZE];
                self.read_checked(device, following_lba, &mut following_sector)?;
                let original_following = following_sector;
                following_sector[following_offset] = 0;
                if let Err(error) = self.write_checked(device, following_lba, &following_sector) {
                    let _ = self.write_checked(device, following_lba, &original_following);
                    return Err(error);
                }
                separate_following = Some((following_lba, original_following));
            }
        }

        let mut deleted_source = original_source;
        deleted_source[offset] = 0xe5;
        if let Err(error) = self.write_checked(device, directory_lba, &deleted_source) {
            let _ = self.write_checked(device, directory_lba, &original_source);
            if slot.following.is_some_and(|(lba, _)| lba == slot.lba) {
                let _ = self.write_checked(device, slot.lba, &original_destination);
            } else if let Some((following_lba, original_following)) = separate_following {
                let _ = self.write_checked(device, following_lba, &original_following);
            }
            return Err(error);
        }

        if let Err(error) = self.write_checked(device, dotdot_lba, &dotdot_sector) {
            let dotdot_restored = self
                .write_checked(device, dotdot_lba, &original_dotdot_sector)
                .is_ok();
            if dotdot_restored {
                let _ = self.write_checked(device, directory_lba, &original_source);
                if slot.following.is_some_and(|(lba, _)| lba == slot.lba) {
                    let _ = self.write_checked(device, slot.lba, &original_destination);
                } else if let Some((following_lba, original_following)) = separate_following {
                    let _ = self.write_checked(device, following_lba, &original_following);
                }
            }
            return Err(error);
        }

        let mut moved_entry = [0u8; 32];
        moved_entry.copy_from_slice(&original_source[offset..offset + 32]);
        moved_entry[..11].copy_from_slice(&new_name);
        destination_sector[destination_offset..destination_offset + 32]
            .copy_from_slice(&moved_entry);
        if let Err(error) = self.write_checked(device, slot.lba, &destination_sector) {
            let destination_restored = self
                .write_checked(device, slot.lba, &original_destination)
                .is_ok();
            let mut can_restore_source = destination_restored;
            if !can_restore_source {
                let mut observed_destination = [0u8; SECTOR_SIZE];
                if self
                    .read_checked(device, slot.lba, &mut observed_destination)
                    .is_ok()
                {
                    let observed_entry =
                        &observed_destination[destination_offset..destination_offset + 32];
                    let original_entry =
                        &original_destination[destination_offset..destination_offset + 32];
                    can_restore_source = observed_entry == original_entry;
                }
            }
            if can_restore_source
                && self
                    .write_checked(device, dotdot_lba, &original_dotdot_sector)
                    .is_ok()
            {
                let _ = self.write_checked(device, directory_lba, &original_source);
                if let Some((following_lba, original_following)) = separate_following {
                    let _ = self.write_checked(device, following_lba, &original_following);
                }
            }
            return Err(error);
        }
        Ok(())
    }

    fn resolve_directory_move_parent<D: SectorDevice>(
        &self,
        device: &mut D,
        components: &[[u8; 11]],
        moved_cluster: u16,
    ) -> Result<DirectoryLocation, Error<D::Error>> {
        let mut parent = DirectoryLocation::Root;
        for component in components {
            let (start_cluster, size, attributes, _, _) =
                self.find_entry_in_directory(device, parent, component)?;
            if attributes & 0x10 == 0 {
                return Err(Error::NotDirectory);
            }
            if attributes & 0x19 != 0x10 || attributes & 0xc0 != 0 || size != 0 {
                return Err(Error::UnsupportedOperation);
            }
            if start_cluster == moved_cluster {
                return Err(Error::DirectoryCycle);
            }
            let chain = self.validate_complete_directory_chain(device, start_cluster)?;
            self.validate_directory_dots(device, parent, start_cluster, &chain)?;
            parent = DirectoryLocation::Cluster(start_cluster);
        }
        Ok(parent)
    }

    fn validate_complete_file_chain<D: SectorDevice>(
        &self,
        device: &mut D,
        file: File,
    ) -> Result<UnlinkChain, Error<D::Error>> {
        if file.len() > MAX_FILE_BYTES {
            return Err(Error::FileTooLarge);
        }
        let cluster_bytes = self
            .sectors_per_cluster
            .checked_mul(SECTOR_SIZE as u32)
            .ok_or(Error::InvalidGeometry)?;
        let needed = usize::try_from(
            file.size
                .checked_add(cluster_bytes - 1)
                .ok_or(Error::FileTooLarge)?
                / cluster_bytes,
        )
        .map_err(|_| Error::FileTooLarge)?;
        let mut chain = UnlinkChain {
            clusters: [0; MAX_UNLINK_CHAIN_CLUSTERS],
            old_values: [0; MAX_UNLINK_CHAIN_CLUSTERS],
            count: 0,
        };
        if file.start_cluster == 0 {
            return if needed == 0 {
                Ok(chain)
            } else {
                Err(Error::InvalidStartCluster)
            };
        }

        let max_cluster = self.cluster_count + 1;
        let mut current = file.start_cluster;
        loop {
            if current < 2 || u32::from(current) > max_cluster {
                return Err(Error::ClusterOutOfRange);
            }
            if chain.clusters[..chain.count].contains(&current) {
                return Err(Error::ClusterLoop);
            }
            if chain.count == MAX_FILE_CLUSTERS {
                return Err(Error::FileTooLarge);
            }
            let index = chain.count;
            chain.clusters[index] = current;
            chain.old_values[index] = self.fat_entry_consistent(device, current)?;
            chain.count += 1;
            let next = chain.old_values[index];
            if next >= FAT16_EOC_MIN {
                if chain.count < needed {
                    return Err(Error::ChainTooShort);
                }
                return Ok(chain);
            }
            self.validate_next_cluster(next, max_cluster, &chain.clusters[..chain.count])?;
            current = next;
        }
    }

    fn validate_complete_directory_chain<D: SectorDevice>(
        &self,
        device: &mut D,
        start_cluster: u16,
    ) -> Result<UnlinkChain, Error<D::Error>> {
        let mut chain = UnlinkChain {
            clusters: [0; MAX_UNLINK_CHAIN_CLUSTERS],
            old_values: [0; MAX_UNLINK_CHAIN_CLUSTERS],
            count: 0,
        };
        let max_cluster = self.cluster_count + 1;
        let mut current = start_cluster;
        loop {
            if current < 2 || u32::from(current) > max_cluster {
                return Err(Error::ClusterOutOfRange);
            }
            if chain.clusters[..chain.count].contains(&current) {
                return Err(Error::ClusterLoop);
            }
            if chain.count == MAX_DIRECTORY_CLUSTERS_PER_SCAN {
                return Err(Error::DirectoryTooLarge);
            }
            let index = chain.count;
            chain.clusters[index] = current;
            chain.old_values[index] = self.fat_entry_consistent(device, current)?;
            chain.count += 1;
            let next = chain.old_values[index];
            if next >= FAT16_EOC_MIN {
                return Ok(chain);
            }
            self.validate_next_cluster(next, max_cluster, &chain.clusters[..chain.count])?;
            current = next;
        }
    }

    fn validate_empty_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        parent_directory: DirectoryLocation,
        start_cluster: u16,
        chain: &UnlinkChain,
    ) -> Result<(), Error<D::Error>> {
        let parent_cluster = match parent_directory {
            DirectoryLocation::Root => 0,
            DirectoryLocation::Cluster(cluster) => cluster,
        };
        let mut slot_index = 0usize;
        let mut scanned_entries = 0usize;
        for &cluster in &chain.clusters[..chain.count] {
            for sector_index in 0..self.sectors_per_cluster {
                let lba = self.cluster_sector_lba(cluster, sector_index)?;
                let mut sector = [0u8; SECTOR_SIZE];
                self.read_checked(device, lba, &mut sector)?;
                for entry in sector.chunks_exact(32) {
                    if entry[0] == 0 {
                        return if slot_index >= 2 {
                            Ok(())
                        } else {
                            Err(Error::UnsupportedOperation)
                        };
                    }
                    if scanned_entries == MAX_DIRECTORY_ENTRIES {
                        return Err(Error::DirectoryTooLarge);
                    }
                    scanned_entries += 1;
                    match slot_index {
                        0 => {
                            if entry[0] == 0xe5
                                || &entry[..11] != b".          "
                                || entry[11] != 0x10
                                || read_u16(entry, 26) != start_cluster
                                || read_u32(entry, 28) != 0
                            {
                                return Err(Error::UnsupportedOperation);
                            }
                        }
                        1 => {
                            if entry[0] == 0xe5
                                || &entry[..11] != b"..         "
                                || entry[11] != 0x10
                                || read_u16(entry, 26) != parent_cluster
                                || read_u32(entry, 28) != 0
                            {
                                return Err(Error::UnsupportedOperation);
                            }
                        }
                        _ if entry[0] == 0xe5 => {
                            slot_index += 1;
                            continue;
                        }
                        _ => return Err(Error::DirectoryNotEmpty),
                    }
                    slot_index += 1;
                }
            }
        }
        if slot_index >= 2 {
            Ok(())
        } else {
            Err(Error::UnsupportedOperation)
        }
    }

    fn ensure_unlink_references<D: SectorDevice>(
        &self,
        device: &mut D,
        target_parent: DirectoryLocation,
        target_name: [u8; 11],
        target_lba: u32,
        target_offset: u16,
        target_is_directory: bool,
        chain: &UnlinkChain,
    ) -> Result<(), Error<D::Error>> {
        self.reject_fat_cross_links(device, chain)?;

        let mut directories = [0u16; MAX_UNLINK_DIRECTORIES];
        let mut directory_count = 0usize;
        let mut directory_clusters = [0u16; MAX_UNLINK_DIRECTORY_CLUSTERS];
        let mut directory_cluster_count = 0usize;
        let mut scanned_entries = 0usize;
        let mut target_matches = 0usize;

        let mut root_scanned = 0u16;
        'root: for sector_index in 0..self.root_dir_sectors {
            let lba = self
                .root_start
                .checked_add(sector_index)
                .ok_or(Error::InvalidGeometry)?;
            let mut sector = [0u8; SECTOR_SIZE];
            self.read_checked(device, lba, &mut sector)?;
            for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                if root_scanned == self.root_entries || entry[0] == 0 {
                    break 'root;
                }
                root_scanned += 1;
                if scanned_entries == MAX_UNLINK_SCAN_ENTRIES {
                    return Err(Error::DirectoryTooLarge);
                }
                scanned_entries += 1;
                self.inspect_unlink_entry(
                    entry,
                    DirectoryLocation::Root,
                    lba,
                    (entry_index * 32) as u16,
                    target_parent,
                    target_name,
                    target_lba,
                    target_offset,
                    chain,
                    target_is_directory,
                    &mut directories,
                    &mut directory_count,
                    &mut target_matches,
                )?;
            }
        }

        let mut directory_index = 0usize;
        while directory_index < directory_count {
            let parent_cluster = directories[directory_index];
            directory_index += 1;
            let mut current = parent_cluster;
            let mut local_chain = [0u16; MAX_DIRECTORY_CLUSTERS_PER_SCAN];
            let mut local_count = 0usize;
            let mut entries_done = false;
            loop {
                if current < 2 || u32::from(current) > self.cluster_count + 1 {
                    return Err(Error::ClusterOutOfRange);
                }
                if local_chain[..local_count].contains(&current) {
                    return Err(Error::ClusterLoop);
                }
                if local_count == local_chain.len() {
                    return Err(Error::DirectoryTooLarge);
                }
                if directory_clusters[..directory_cluster_count].contains(&current) {
                    return Err(Error::CrossLinked);
                }
                if directory_cluster_count == directory_clusters.len() {
                    return Err(Error::DirectoryTooLarge);
                }
                if chain.clusters[..chain.count].contains(&current) {
                    return Err(Error::CrossLinked);
                }
                local_chain[local_count] = current;
                local_count += 1;
                directory_clusters[directory_cluster_count] = current;
                directory_cluster_count += 1;

                if !entries_done {
                    for sector_index in 0..self.sectors_per_cluster {
                        let lba = self.cluster_sector_lba(current, sector_index)?;
                        let mut sector = [0u8; SECTOR_SIZE];
                        self.read_checked(device, lba, &mut sector)?;
                        for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                            if entry[0] == 0 {
                                entries_done = true;
                                break;
                            }
                            if scanned_entries == MAX_UNLINK_SCAN_ENTRIES {
                                return Err(Error::DirectoryTooLarge);
                            }
                            scanned_entries += 1;
                            self.inspect_unlink_entry(
                                entry,
                                DirectoryLocation::Cluster(parent_cluster),
                                lba,
                                (entry_index * 32) as u16,
                                target_parent,
                                target_name,
                                target_lba,
                                target_offset,
                                chain,
                                target_is_directory,
                                &mut directories,
                                &mut directory_count,
                                &mut target_matches,
                            )?;
                        }
                        if entries_done {
                            break;
                        }
                    }
                }

                let next = self.fat_entry_consistent(device, current)?;
                if next >= FAT16_EOC_MIN {
                    break;
                }
                self.validate_next_cluster(
                    next,
                    self.cluster_count + 1,
                    &local_chain[..local_count],
                )?;
                current = next;
            }
        }

        if target_matches != 1 {
            return Err(if target_matches == 0 {
                Error::FileNotFound
            } else {
                Error::FileExists
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn inspect_unlink_entry<E>(
        &self,
        entry: &[u8],
        parent: DirectoryLocation,
        lba: u32,
        offset: u16,
        target_parent: DirectoryLocation,
        target_name: [u8; 11],
        target_lba: u32,
        target_offset: u16,
        chain: &UnlinkChain,
        target_is_directory: bool,
        directories: &mut [u16; MAX_UNLINK_DIRECTORIES],
        directory_count: &mut usize,
        target_matches: &mut usize,
    ) -> Result<(), Error<E>> {
        if entry[0] == 0xe5 || entry[11] == 0x0f || entry[11] & 0x08 != 0 {
            return Ok(());
        }
        let is_target = parent == target_parent && entry[..11] == target_name;
        if is_target {
            *target_matches += 1;
            if lba != target_lba || offset != target_offset {
                return Err(Error::FileExists);
            }
        }
        if target_is_directory && is_target && entry[11] & 0x10 != 0 {
            return Ok(());
        }
        if &entry[..11] == b".          " || &entry[..11] == b"..         " {
            return Ok(());
        }

        let start_cluster = read_u16(entry, 26);
        if entry[11] & 0x10 != 0 {
            if start_cluster < 2 || u32::from(start_cluster) > self.cluster_count + 1 {
                return Err(Error::InvalidStartCluster);
            }
            if chain.clusters[..chain.count].contains(&start_cluster) {
                return Err(Error::CrossLinked);
            }
            if directories[..*directory_count].contains(&start_cluster) {
                return Err(Error::CrossLinked);
            }
            if *directory_count == directories.len() {
                return Err(Error::DirectoryTooLarge);
            }
            directories[*directory_count] = start_cluster;
            *directory_count += 1;
        } else if !is_target && chain.clusters[..chain.count].contains(&start_cluster) {
            return Err(Error::CrossLinked);
        }
        Ok(())
    }

    fn reject_fat_cross_links<D: SectorDevice>(
        &self,
        device: &mut D,
        chain: &UnlinkChain,
    ) -> Result<(), Error<D::Error>> {
        let mut copies = [[0u8; SECTOR_SIZE]; 2];
        for sector_index in 0..self.sectors_per_fat {
            for copy in 0..self.fat_count as usize {
                let lba = self
                    .fat_start
                    .checked_add((copy as u32) * self.sectors_per_fat)
                    .and_then(|start| start.checked_add(sector_index))
                    .ok_or(Error::InvalidGeometry)?;
                self.read_checked(device, lba, &mut copies[copy])?;
            }
            if self.fat_count == 2 && copies[0] != copies[1] {
                return Err(Error::InvalidFatTable);
            }
            let first_cluster = sector_index * (SECTOR_SIZE as u32 / 2);
            for index in 0..SECTOR_SIZE / 2 {
                let cluster = first_cluster + index as u32;
                if cluster < 2 || cluster > self.cluster_count + 1 {
                    continue;
                }
                if chain.clusters[..chain.count].contains(&(cluster as u16)) {
                    continue;
                }
                let next = read_u16(&copies[0], index * 2);
                if chain.clusters[..chain.count].contains(&next) {
                    return Err(Error::CrossLinked);
                }
            }
        }
        Ok(())
    }

    fn initialize_directory_cluster<D: SectorDevice>(
        &self,
        device: &mut D,
        cluster: u16,
        parent_directory: DirectoryLocation,
    ) -> Result<(), Error<D::Error>> {
        let parent_cluster = match parent_directory {
            DirectoryLocation::Root => 0,
            DirectoryLocation::Cluster(start_cluster) => start_cluster,
        };
        for sector_index in 0..self.sectors_per_cluster {
            let mut sector = [0u8; SECTOR_SIZE];
            if sector_index == 0 {
                sector[..11].copy_from_slice(b".          ");
                sector[11] = 0x10;
                sector[26..28].copy_from_slice(&cluster.to_le_bytes());
                sector[32..43].copy_from_slice(b"..         ");
                sector[43] = 0x10;
                sector[58..60].copy_from_slice(&parent_cluster.to_le_bytes());
            }
            let lba = self.cluster_sector_lba(cluster, sector_index)?;
            self.write_checked(device, lba, &sector)?;
        }
        Ok(())
    }

    fn create_entry_in_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        parent_directory: DirectoryLocation,
        short_name: [u8; 11],
    ) -> Result<File, Error<D::Error>> {
        let slot = self.find_creation_slot_with_growth(device, parent_directory, short_name, 1)?;
        self.write_new_entry(device, parent_directory, short_name, slot, 0x20, 0)
    }

    fn create_long_file_entry<D: SectorDevice>(
        &self,
        device: &mut D,
        parent_directory: DirectoryLocation,
        name: &[u8],
    ) -> Result<File, Error<D::Error>> {
        let short_name = self.find_unique_short_alias(device, parent_directory, name)?;
        let lfn_count = lfn_unit_count(name).ok_or(Error::InvalidPath)?.div_ceil(13);
        let slots_needed = lfn_count + 1;
        let (run, growth) =
            self.find_creation_run_with_growth(device, parent_directory, slots_needed)?;
        match self.write_long_entry_transaction(
            device,
            parent_directory,
            name,
            short_name,
            &run,
            0x20,
            0,
        ) {
            Ok(file) => Ok(file),
            Err((error, directory_restored)) => {
                if directory_restored && growth.count != 0 {
                    self.rollback_fat_append(
                        device,
                        &growth.clusters[..growth.count],
                        growth.old_tail,
                    );
                }
                Err(error)
            }
        }
    }

    fn create_long_directory_in_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        parent_directory: DirectoryLocation,
        name: &[u8],
    ) -> Result<u16, Error<D::Error>> {
        if !valid_lfn_component(name) {
            return Err(Error::InvalidPath);
        }
        let short_name = self.find_unique_short_alias(device, parent_directory, name)?;
        let slots_needed = lfn_unit_count(name).ok_or(Error::InvalidPath)?.div_ceil(13) + 1;
        let (run, growth) =
            self.find_creation_run_with_growth(device, parent_directory, slots_needed)?;
        let cluster = match self.find_free_clusters(device, 1) {
            Ok(clusters) => clusters[0],
            Err(error) => {
                if growth.count != 0 {
                    self.rollback_fat_append(
                        device,
                        &growth.clusters[..growth.count],
                        growth.old_tail,
                    );
                }
                return Err(error);
            }
        };
        if let Err(error) = self.initialize_directory_cluster(device, cluster, parent_directory) {
            if growth.count != 0 {
                self.rollback_fat_append(device, &growth.clusters[..growth.count], growth.old_tail);
            }
            return Err(error);
        }
        if let Err(error) = self.set_fat_entry_all(device, cluster, u16::MAX) {
            self.rollback_fat_append(device, &[cluster], None);
            if growth.count != 0 {
                self.rollback_fat_append(device, &growth.clusters[..growth.count], growth.old_tail);
            }
            return Err(error);
        }
        match self.write_long_entry_transaction(
            device,
            parent_directory,
            name,
            short_name,
            &run,
            0x10,
            cluster,
        ) {
            Ok(_) => Ok(cluster),
            Err((error, directory_restored)) => {
                if directory_restored {
                    self.rollback_fat_append(device, &[cluster], None);
                    if growth.count != 0 {
                        self.rollback_fat_append(
                            device,
                            &growth.clusters[..growth.count],
                            growth.old_tail,
                        );
                    }
                }
                Err(error)
            }
        }
    }

    fn find_unique_short_alias<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: DirectoryLocation,
        long_name: &[u8],
    ) -> Result<[u8; 11], Error<D::Error>> {
        let mut used = [false; MAX_DIRECTORY_ENTRIES + 2];
        let mut lfn = LfnState::EMPTY;
        let mut consider = |entry: &[u8]| -> Result<bool, Error<D::Error>> {
            if entry[11] == 0x0f {
                lfn.push(entry);
                return Ok(false);
            }
            if entry[0] == 0 || entry[0] == 0xe5 {
                lfn.reset();
                return Ok(entry[0] == 0);
            }
            let entry_short_name: [u8; 11] =
                entry[..11].try_into().map_err(|_| Error::InvalidGeometry)?;
            mark_short_alias_suffix(long_name, &entry_short_name, &mut used);
            if entry[11] & 0x08 == 0 {
                if let Some((existing_long_name, length)) = lfn.decode(&entry_short_name) {
                    if let Ok(existing) = core::str::from_utf8(&existing_long_name[..length]) {
                        if let Ok(existing_short) = short_name::<D::Error>(existing) {
                            mark_short_alias_suffix(long_name, &existing_short, &mut used);
                        }
                    }
                }
            }
            lfn.reset();
            Ok(false)
        };

        match directory {
            DirectoryLocation::Root => {
                let mut sector = [0u8; SECTOR_SIZE];
                let mut scanned = 0u16;
                'root: for sector_index in 0..self.root_dir_sectors {
                    let lba = self
                        .root_start
                        .checked_add(sector_index)
                        .ok_or(Error::InvalidGeometry)?;
                    self.read_checked(device, lba, &mut sector)?;
                    for entry in sector.chunks_exact(32) {
                        if scanned == self.root_entries {
                            break 'root;
                        }
                        scanned += 1;
                        if consider(entry)? {
                            break 'root;
                        }
                    }
                }
            }
            DirectoryLocation::Cluster(start_cluster) => {
                let chain = self.validate_complete_directory_chain(device, start_cluster)?;
                let mut scanned = 0usize;
                'subdirectory: for &cluster in &chain.clusters[..chain.count] {
                    let mut sector = [0u8; SECTOR_SIZE];
                    for sector_index in 0..self.sectors_per_cluster {
                        let lba = self.cluster_sector_lba(cluster, sector_index)?;
                        self.read_checked(device, lba, &mut sector)?;
                        for entry in sector.chunks_exact(32) {
                            if scanned == MAX_DIRECTORY_ENTRIES {
                                return Err(Error::DirectoryTooLarge);
                            }
                            scanned += 1;
                            if consider(entry)? {
                                break 'subdirectory;
                            }
                        }
                    }
                }
            }
        }

        for suffix in 1..=MAX_DIRECTORY_ENTRIES + 1 {
            if !used[suffix] {
                return Ok(short_alias_for_lfn_name(long_name, suffix));
            }
        }
        Err(Error::FileExists)
    }

    fn find_creation_run_with_growth<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: DirectoryLocation,
        needed: usize,
    ) -> Result<(DirectoryRun, DirectoryGrowth), Error<D::Error>> {
        let run = self.find_creation_run(device, directory, needed)?;
        if run.count == needed {
            return Ok((run, DirectoryGrowth::EMPTY));
        }
        let start_cluster = match directory {
            DirectoryLocation::Root => return Err(Error::RootDirectoryFull),
            DirectoryLocation::Cluster(cluster) => cluster,
        };
        let chain = self.validate_complete_directory_chain(device, start_cluster)?;
        let entries_per_cluster = usize::try_from(
            self.sectors_per_cluster
                .checked_mul((SECTOR_SIZE / 32) as u32)
                .ok_or(Error::InvalidGeometry)?,
        )
        .map_err(|_| Error::InvalidGeometry)?;
        let missing_slots = needed.saturating_sub(run.trailing_free);
        let growth_count = missing_slots
            .checked_add(entries_per_cluster - 1)
            .ok_or(Error::DirectoryTooLarge)?
            / entries_per_cluster;
        if growth_count == 0 {
            return Err(Error::DirectoryFull);
        }
        let expanded_clusters = chain
            .count
            .checked_add(growth_count)
            .ok_or(Error::DirectoryTooLarge)?;
        let expanded_entries = expanded_clusters
            .checked_mul(entries_per_cluster)
            .ok_or(Error::DirectoryTooLarge)?;
        if expanded_clusters > MAX_DIRECTORY_CLUSTERS_PER_SCAN
            || expanded_entries > MAX_DIRECTORY_ENTRIES
        {
            return Err(Error::DirectoryTooLarge);
        }

        let free = self.find_free_clusters(device, growth_count)?;
        let mut growth = DirectoryGrowth::EMPTY;
        growth.count = growth_count;
        growth.clusters[..growth_count].copy_from_slice(&free[..growth_count]);
        let old_tail_index = chain.count - 1;
        let old_tail = chain.clusters[old_tail_index];
        let old_tail_value = chain.old_values[old_tail_index];
        growth.old_tail = Some((old_tail, old_tail_value));

        let zero_sector = [0u8; SECTOR_SIZE];
        for &cluster in &growth.clusters[..growth_count] {
            for sector_index in 0..self.sectors_per_cluster {
                let lba = self.cluster_sector_lba(cluster, sector_index)?;
                self.write_checked(device, lba, &zero_sector)?;
            }
        }
        for index in 0..growth_count {
            let next = if index + 1 == growth_count {
                u16::MAX
            } else {
                growth.clusters[index + 1]
            };
            if let Err(error) = self.set_fat_entry_all(device, growth.clusters[index], next) {
                self.rollback_fat_append(device, &growth.clusters[..growth_count], None);
                return Err(error);
            }
        }
        if let Err(error) = self.set_fat_entry_all(device, old_tail, growth.clusters[0]) {
            self.rollback_fat_append(device, &growth.clusters[..growth_count], growth.old_tail);
            return Err(error);
        }

        let expanded_run = match self.find_creation_run(device, directory, needed) {
            Ok(expanded_run) => expanded_run,
            Err(error) => {
                self.rollback_fat_append(device, &growth.clusters[..growth_count], growth.old_tail);
                return Err(error);
            }
        };
        if expanded_run.count != needed {
            self.rollback_fat_append(device, &growth.clusters[..growth_count], growth.old_tail);
            return Err(Error::DirectoryFull);
        }
        Ok((expanded_run, growth))
    }

    fn required_directory_growth_clusters<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: DirectoryLocation,
        needed_slots: usize,
    ) -> Result<usize, Error<D::Error>> {
        let run = self.find_creation_run(device, directory, needed_slots)?;
        if run.count == needed_slots {
            return Ok(0);
        }
        let start_cluster = match directory {
            DirectoryLocation::Root => return Err(Error::RootDirectoryFull),
            DirectoryLocation::Cluster(cluster) => cluster,
        };
        let chain = self.validate_complete_directory_chain(device, start_cluster)?;
        let entries_per_cluster = usize::try_from(
            self.sectors_per_cluster
                .checked_mul((SECTOR_SIZE / 32) as u32)
                .ok_or(Error::InvalidGeometry)?,
        )
        .map_err(|_| Error::InvalidGeometry)?;
        let missing_slots = needed_slots.saturating_sub(run.trailing_free);
        let growth_count = missing_slots
            .checked_add(entries_per_cluster - 1)
            .ok_or(Error::DirectoryTooLarge)?
            / entries_per_cluster;
        let expanded_clusters = chain
            .count
            .checked_add(growth_count)
            .ok_or(Error::DirectoryTooLarge)?;
        let expanded_entries = expanded_clusters
            .checked_mul(entries_per_cluster)
            .ok_or(Error::DirectoryTooLarge)?;
        if growth_count == 0
            || expanded_clusters > MAX_DIRECTORY_CLUSTERS_PER_SCAN
            || expanded_entries > MAX_DIRECTORY_ENTRIES
        {
            return Err(Error::DirectoryTooLarge);
        }
        Ok(growth_count)
    }

    fn find_creation_run<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: DirectoryLocation,
        needed: usize,
    ) -> Result<DirectoryRun, Error<D::Error>> {
        if needed == 0 || needed > MAX_LONG_CREATE_SLOTS {
            return Err(Error::InvalidPath);
        }
        let mut run = DirectoryRun::EMPTY;
        let mut run_length = 0usize;
        let mut run_has_end_marker = false;
        let mut end_of_directory = false;
        let mut awaiting_following_marker = false;
        let mut consider = |entry: &[u8], position: DirectoryPosition| {
            if awaiting_following_marker {
                run.following = Some(position);
                return true;
            }
            if entry[0] == 0 {
                end_of_directory = true;
            }
            if end_of_directory || entry[0] == 0xe5 {
                if run_length < needed {
                    run.positions[run_length] = position;
                }
                run_length += 1;
                run.trailing_free = run_length;
                run_has_end_marker |= entry[0] == 0;
                if run_length == needed {
                    run.count = needed;
                    if run_has_end_marker {
                        awaiting_following_marker = true;
                    } else {
                        return true;
                    }
                }
            } else {
                run_length = 0;
                run.trailing_free = 0;
                run_has_end_marker = false;
            }
            false
        };

        match directory {
            DirectoryLocation::Root => {
                let mut sector = [0u8; SECTOR_SIZE];
                let mut scanned = 0u16;
                'root: for sector_index in 0..self.root_dir_sectors {
                    let lba = self
                        .root_start
                        .checked_add(sector_index)
                        .ok_or(Error::InvalidGeometry)?;
                    self.read_checked(device, lba, &mut sector)?;
                    for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                        if scanned == self.root_entries {
                            break 'root;
                        }
                        let position = DirectoryPosition {
                            lba,
                            offset: (entry_index * 32) as u16,
                        };
                        scanned += 1;
                        if consider(entry, position) {
                            break 'root;
                        }
                    }
                }
            }
            DirectoryLocation::Cluster(start_cluster) => {
                let chain = self.validate_complete_directory_chain(device, start_cluster)?;
                let mut scanned = 0usize;
                'subdirectory: for &cluster in &chain.clusters[..chain.count] {
                    let mut sector = [0u8; SECTOR_SIZE];
                    for sector_index in 0..self.sectors_per_cluster {
                        let lba = self.cluster_sector_lba(cluster, sector_index)?;
                        self.read_checked(device, lba, &mut sector)?;
                        for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                            if scanned == MAX_DIRECTORY_ENTRIES {
                                return Err(Error::DirectoryTooLarge);
                            }
                            scanned += 1;
                            let position = DirectoryPosition {
                                lba,
                                offset: (entry_index * 32) as u16,
                            };
                            if consider(entry, position) {
                                break 'subdirectory;
                            }
                        }
                    }
                }
            }
        }
        Ok(run)
    }

    fn write_rename_entry_transaction<D: SectorDevice>(
        &self,
        device: &mut D,
        parent_directory: DirectoryLocation,
        long_name: Option<&[u8]>,
        short_name: [u8; 11],
        run: &DirectoryRun,
        source_entry: &[u8; 32],
    ) -> Result<File, (Error<D::Error>, bool)> {
        let lfn_count = match long_name {
            Some(name) if valid_lfn_component(name) => lfn_unit_count(name)
                .expect("validated LFN has a UTF-16 length")
                .div_ceil(13),
            Some(_) => return Err((Error::InvalidPath, true)),
            None => 0,
        };
        let slots_needed = lfn_count + 1;
        if run.count != slots_needed || slots_needed > MAX_LONG_CREATE_SLOTS {
            return Err((Error::InvalidGeometry, true));
        }

        let mut patches = [DirectoryPatch::EMPTY; MAX_LONG_CREATE_PATCHES];
        let mut patch_count = 0usize;
        if let Some(name) = long_name {
            for index in 0..lfn_count {
                let ordinal = (lfn_count - index) as u8;
                let entry = encode_lfn_entry(name, &short_name, ordinal, lfn_count as u8);
                let position = run.positions[index];
                let patch_index = self
                    .directory_patch_index(device, position.lba, &mut patches, &mut patch_count)
                    .map_err(|error| (error, true))?;
                let offset = usize::from(position.offset);
                if offset > SECTOR_SIZE - 32 || offset % 32 != 0 {
                    return Err((Error::InvalidGeometry, true));
                }
                patches[patch_index].updated[offset..offset + 32].copy_from_slice(&entry);
            }
        }

        let short_position = run.positions[lfn_count];
        let short_patch_index = self
            .directory_patch_index(device, short_position.lba, &mut patches, &mut patch_count)
            .map_err(|error| (error, true))?;
        let short_offset = usize::from(short_position.offset);
        if short_offset > SECTOR_SIZE - 32 || short_offset % 32 != 0 {
            return Err((Error::InvalidGeometry, true));
        }
        let mut renamed_entry = *source_entry;
        renamed_entry[..11].copy_from_slice(&short_name);
        patches[short_patch_index].updated[short_offset..short_offset + 32]
            .copy_from_slice(&renamed_entry);

        if let Some(following) = run.following {
            let patch_index = self
                .directory_patch_index(device, following.lba, &mut patches, &mut patch_count)
                .map_err(|error| (error, true))?;
            let offset = usize::from(following.offset);
            if offset > SECTOR_SIZE - 32 || offset % 32 != 0 {
                return Err((Error::InvalidGeometry, true));
            }
            patches[patch_index].updated[offset] = 0;
        }

        let mut attempted = [false; MAX_LONG_CREATE_PATCHES];
        for index in 0..patch_count {
            if index == short_patch_index {
                continue;
            }
            attempted[index] = true;
            if let Err(error) =
                self.write_checked(device, patches[index].lba, &patches[index].updated)
            {
                let restored = self.restore_directory_patches(device, &patches, &attempted);
                return Err((error, restored));
            }
        }
        attempted[short_patch_index] = true;
        if let Err(error) = self.write_checked(
            device,
            patches[short_patch_index].lba,
            &patches[short_patch_index].updated,
        ) {
            let restored = self.restore_directory_patches(device, &patches, &attempted);
            return Err((error, restored));
        }

        Ok(File {
            start_cluster: read_u16(source_entry, 26),
            size: read_u32(source_entry, 28),
            directory_lba: short_position.lba,
            directory_offset: short_position.offset,
            short_name,
            parent_directory,
            write_authorized: false,
        })
    }

    fn write_long_entry_transaction<D: SectorDevice>(
        &self,
        device: &mut D,
        parent_directory: DirectoryLocation,
        name: &[u8],
        short_name: [u8; 11],
        run: &DirectoryRun,
        attributes: u8,
        start_cluster: u16,
    ) -> Result<File, (Error<D::Error>, bool)> {
        if !valid_lfn_component(name) {
            return Err((Error::InvalidPath, true));
        }
        let lfn_count = lfn_unit_count(name)
            .ok_or((Error::InvalidPath, true))?
            .div_ceil(13);
        let slots_needed = lfn_count + 1;
        if run.count != slots_needed || slots_needed > MAX_LONG_CREATE_SLOTS {
            return Err((Error::InvalidGeometry, true));
        }

        let mut patches = [DirectoryPatch::EMPTY; MAX_LONG_CREATE_PATCHES];
        let mut patch_count = 0usize;
        for index in 0..lfn_count {
            let ordinal = (lfn_count - index) as u8;
            let entry = encode_lfn_entry(name, &short_name, ordinal, lfn_count as u8);
            let position = run.positions[index];
            let patch_index = match self.directory_patch_index(
                device,
                position.lba,
                &mut patches,
                &mut patch_count,
            ) {
                Ok(index) => index,
                Err(error) => return Err((error, true)),
            };
            let offset = usize::from(position.offset);
            if offset > SECTOR_SIZE - 32 || offset % 32 != 0 {
                return Err((Error::InvalidGeometry, true));
            }
            patches[patch_index].updated[offset..offset + 32].copy_from_slice(&entry);
        }

        let short_position = run.positions[lfn_count];
        let short_patch_index = match self.directory_patch_index(
            device,
            short_position.lba,
            &mut patches,
            &mut patch_count,
        ) {
            Ok(index) => index,
            Err(error) => return Err((error, true)),
        };
        let short_offset = usize::from(short_position.offset);
        if short_offset > SECTOR_SIZE - 32 || short_offset % 32 != 0 {
            return Err((Error::InvalidGeometry, true));
        }
        let short_entry = &mut patches[short_patch_index].updated[short_offset..short_offset + 32];
        short_entry.fill(0);
        short_entry[..11].copy_from_slice(&short_name);
        short_entry[11] = attributes;
        short_entry[26..28].copy_from_slice(&start_cluster.to_le_bytes());

        if let Some(following) = run.following {
            let patch_index = match self.directory_patch_index(
                device,
                following.lba,
                &mut patches,
                &mut patch_count,
            ) {
                Ok(index) => index,
                Err(error) => return Err((error, true)),
            };
            let offset = usize::from(following.offset);
            if offset > SECTOR_SIZE - 32 || offset % 32 != 0 {
                return Err((Error::InvalidGeometry, true));
            }
            patches[patch_index].updated[offset] = 0;
        }

        let mut attempted = [false; MAX_LONG_CREATE_PATCHES];
        for index in 0..patch_count {
            if index == short_patch_index {
                continue;
            }
            attempted[index] = true;
            if let Err(error) =
                self.write_checked(device, patches[index].lba, &patches[index].updated)
            {
                let restored = self.restore_directory_patches(device, &patches, &attempted);
                return Err((error, restored));
            }
        }
        attempted[short_patch_index] = true;
        if let Err(error) = self.write_checked(
            device,
            patches[short_patch_index].lba,
            &patches[short_patch_index].updated,
        ) {
            let restored = self.restore_directory_patches(device, &patches, &attempted);
            return Err((error, restored));
        }

        Ok(File {
            start_cluster: 0,
            size: 0,
            directory_lba: short_position.lba,
            directory_offset: short_position.offset,
            short_name,
            parent_directory,
            write_authorized: true,
        })
    }

    fn directory_patch_index<D: SectorDevice>(
        &self,
        device: &mut D,
        lba: u32,
        patches: &mut [DirectoryPatch; MAX_LONG_CREATE_PATCHES],
        patch_count: &mut usize,
    ) -> Result<usize, Error<D::Error>> {
        if let Some(index) = patches[..*patch_count]
            .iter()
            .position(|patch| patch.lba == lba)
        {
            return Ok(index);
        }
        if *patch_count == patches.len() {
            return Err(Error::InvalidGeometry);
        }
        let mut original = [0u8; SECTOR_SIZE];
        self.read_checked(device, lba, &mut original)?;
        let index = *patch_count;
        patches[index] = DirectoryPatch {
            lba,
            original,
            updated: original,
        };
        *patch_count += 1;
        Ok(index)
    }

    fn restore_directory_patches<D: SectorDevice>(
        &self,
        device: &mut D,
        patches: &[DirectoryPatch; MAX_LONG_CREATE_PATCHES],
        attempted: &[bool; MAX_LONG_CREATE_PATCHES],
    ) -> bool {
        let mut restored = true;
        for index in (0..patches.len()).rev() {
            if attempted[index]
                && self
                    .write_checked(device, patches[index].lba, &patches[index].original)
                    .is_err()
            {
                restored = false;
            }
        }
        restored
    }

    fn find_preceding_lfn_positions<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: DirectoryLocation,
        target_lba: u32,
        target_offset: u16,
        short_name: &[u8; 11],
    ) -> Result<([DirectoryPosition; MAX_LFN_SLOTS], usize), Error<D::Error>> {
        let mut positions = [DirectoryPosition::EMPTY; MAX_LFN_SLOTS];
        let mut position_count = 0usize;
        let mut lfn = LfnState::EMPTY;
        let mut found = None;
        let mut inspect = |entry: &[u8], position: DirectoryPosition| -> bool {
            if position.lba == target_lba && position.offset == target_offset {
                if &entry[..11] == short_name {
                    found = Some(
                        if position_count == usize::from(lfn.slot_count)
                            && lfn.decode(short_name).is_some()
                        {
                            position_count
                        } else {
                            0
                        },
                    );
                } else {
                    found = Some(0);
                }
                return true;
            }
            if entry[11] == 0x0f {
                if entry[0] & 0x40 != 0 {
                    lfn.reset();
                    position_count = 0;
                }
                lfn.push(entry);
                if lfn.active && position_count < positions.len() {
                    positions[position_count] = position;
                    position_count += 1;
                }
            } else {
                lfn.reset();
                position_count = 0;
            }
            false
        };

        match directory {
            DirectoryLocation::Root => {
                let mut scanned = 0u16;
                let mut sector = [0u8; SECTOR_SIZE];
                'root: for sector_index in 0..self.root_dir_sectors {
                    let lba = self
                        .root_start
                        .checked_add(sector_index)
                        .ok_or(Error::InvalidGeometry)?;
                    self.read_checked(device, lba, &mut sector)?;
                    for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                        if scanned == self.root_entries || entry[0] == 0 {
                            break 'root;
                        }
                        scanned += 1;
                        if inspect(
                            entry,
                            DirectoryPosition {
                                lba,
                                offset: (entry_index * 32) as u16,
                            },
                        ) {
                            break 'root;
                        }
                    }
                }
            }
            DirectoryLocation::Cluster(start_cluster) => {
                let chain = self.validate_complete_directory_chain(device, start_cluster)?;
                let mut scanned = 0usize;
                'directory: for &cluster in &chain.clusters[..chain.count] {
                    let mut sector = [0u8; SECTOR_SIZE];
                    for sector_index in 0..self.sectors_per_cluster {
                        let lba = self.cluster_sector_lba(cluster, sector_index)?;
                        self.read_checked(device, lba, &mut sector)?;
                        for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                            if scanned == MAX_DIRECTORY_ENTRIES || entry[0] == 0 {
                                break 'directory;
                            }
                            scanned += 1;
                            if inspect(
                                entry,
                                DirectoryPosition {
                                    lba,
                                    offset: (entry_index * 32) as u16,
                                },
                            ) {
                                break 'directory;
                            }
                        }
                    }
                }
            }
        }
        let count = found.ok_or(Error::FileNotFound)?;
        Ok((positions, count))
    }

    fn mark_entry_deleted_with_lfn<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: DirectoryLocation,
        target_lba: u32,
        target_offset: u16,
        short_name: &[u8; 11],
    ) -> Result<([DirectoryPatch; MAX_LONG_CREATE_PATCHES], usize), (Error<D::Error>, bool)> {
        let (lfn_positions, lfn_count) = self
            .find_preceding_lfn_positions(device, directory, target_lba, target_offset, short_name)
            .map_err(|error| (error, true))?;
        let mut patches = [DirectoryPatch::EMPTY; MAX_LONG_CREATE_PATCHES];
        let mut patch_count = 0usize;
        for position in lfn_positions[..lfn_count]
            .iter()
            .copied()
            .chain(core::iter::once(DirectoryPosition {
                lba: target_lba,
                offset: target_offset,
            }))
        {
            let patch_index = self
                .directory_patch_index(device, position.lba, &mut patches, &mut patch_count)
                .map_err(|error| (error, true))?;
            let offset = usize::from(position.offset);
            if offset > SECTOR_SIZE - 32 || offset % 32 != 0 {
                return Err((Error::InvalidGeometry, true));
            }
            patches[patch_index].updated[offset] = 0xe5;
        }
        let mut attempted = [false; MAX_LONG_CREATE_PATCHES];
        for index in 0..patch_count {
            attempted[index] = true;
            if let Err(error) =
                self.write_checked(device, patches[index].lba, &patches[index].updated)
            {
                let restored = self.restore_directory_patches(device, &patches, &attempted);
                return Err((error, restored));
            }
        }
        Ok((patches, patch_count))
    }

    fn restore_directory_snapshot<D: SectorDevice>(
        &self,
        device: &mut D,
        patches: &[DirectoryPatch; MAX_LONG_CREATE_PATCHES],
        patch_count: usize,
    ) -> bool {
        let mut attempted = [false; MAX_LONG_CREATE_PATCHES];
        attempted[..patch_count].fill(true);
        self.restore_directory_patches(device, patches, &attempted)
    }

    fn find_creation_slot_with_growth<D: SectorDevice>(
        &self,
        device: &mut D,
        parent_directory: DirectoryLocation,
        short_name: [u8; 11],
        clusters_needed_on_growth: usize,
    ) -> Result<DirectorySlot, Error<D::Error>> {
        match self.find_creation_slot(device, parent_directory, short_name) {
            Ok(slot) => return Ok(slot),
            Err(Error::DirectoryFull) => {}
            Err(error) => return Err(error),
        }

        let start_cluster = match parent_directory {
            DirectoryLocation::Root => return Err(Error::RootDirectoryFull),
            DirectoryLocation::Cluster(cluster) => cluster,
        };
        let chain = self.validate_complete_directory_chain(device, start_cluster)?;
        if chain.count >= MAX_DIRECTORY_CLUSTERS_PER_SCAN {
            return Err(Error::DirectoryTooLarge);
        }
        let entries_per_cluster = usize::try_from(
            self.sectors_per_cluster
                .checked_mul((SECTOR_SIZE / 32) as u32)
                .ok_or(Error::InvalidGeometry)?,
        )
        .map_err(|_| Error::InvalidGeometry)?;
        let expanded_entry_capacity = chain
            .count
            .checked_add(1)
            .and_then(|count| count.checked_mul(entries_per_cluster))
            .ok_or(Error::DirectoryTooLarge)?;
        if expanded_entry_capacity > MAX_DIRECTORY_ENTRIES {
            return Err(Error::DirectoryTooLarge);
        }
        self.ensure_free_clusters_available(device, clusters_needed_on_growth.max(1))?;
        let free = self.find_free_clusters(device, 1)?;
        let new_cluster = free[0];
        let new_cluster_lba = self.cluster_sector_lba(new_cluster, 0)?;

        let zero_sector = [0u8; SECTOR_SIZE];
        for sector_index in 0..self.sectors_per_cluster {
            let lba = self.cluster_sector_lba(new_cluster, sector_index)?;
            self.write_checked(device, lba, &zero_sector)?;
        }

        if let Err(error) = self.set_fat_entry_all(device, new_cluster, u16::MAX) {
            self.rollback_fat_append(device, &[new_cluster], None);
            return Err(error);
        }
        let tail_index = chain.count - 1;
        let old_tail = chain.clusters[tail_index];
        let old_tail_value = chain.old_values[tail_index];
        if let Err(error) = self.set_fat_entry_all(device, old_tail, new_cluster) {
            self.rollback_fat_append(device, &[new_cluster], Some((old_tail, old_tail_value)));
            return Err(error);
        }

        Ok(DirectorySlot {
            lba: new_cluster_lba,
            offset: 0,
            following: Some((new_cluster_lba, 32)),
        })
    }

    fn find_creation_slot<D: SectorDevice>(
        &self,
        device: &mut D,
        parent_directory: DirectoryLocation,
        short_name: [u8; 11],
    ) -> Result<DirectorySlot, Error<D::Error>> {
        if let DirectoryLocation::Cluster(start_cluster) = parent_directory {
            self.validate_directory_chain(device, start_cluster)?;
        }
        let mut reusable_slot = None;
        match parent_directory {
            DirectoryLocation::Root => {
                let mut sector = [0u8; SECTOR_SIZE];
                let mut scanned = 0u16;
                for sector_index in 0..self.root_dir_sectors {
                    let lba = self
                        .root_start
                        .checked_add(sector_index)
                        .ok_or(Error::InvalidGeometry)?;
                    self.read_checked(device, lba, &mut sector)?;
                    for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                        if scanned == self.root_entries {
                            break;
                        }
                        let offset = (entry_index * 32) as u16;
                        if entry[0] == 0 {
                            let following = if reusable_slot.is_some() {
                                None
                            } else if let Some(next_index) = scanned
                                .checked_add(1)
                                .filter(|next| *next < self.root_entries)
                            {
                                let entries_per_sector = (SECTOR_SIZE / 32) as u16;
                                let next_lba = self
                                    .root_start
                                    .checked_add(u32::from(next_index / entries_per_sector))
                                    .ok_or(Error::InvalidGeometry)?;
                                let next_offset = usize::from(next_index % entries_per_sector) * 32;
                                Some((next_lba, next_offset as u16))
                            } else {
                                None
                            };
                            let (slot_lba, slot_offset) = reusable_slot.unwrap_or((lba, offset));
                            return Ok(DirectorySlot {
                                lba: slot_lba,
                                offset: slot_offset,
                                following,
                            });
                        }
                        scanned += 1;
                        if entry[0] == 0xe5 {
                            reusable_slot.get_or_insert((lba, offset));
                            continue;
                        }
                        if entry[11] == 0x0f || entry[11] & 0x08 != 0 {
                            continue;
                        }
                        if &entry[..11] == short_name {
                            return Err(if entry[11] & 0x10 != 0 {
                                Error::IsDirectory
                            } else {
                                Error::FileExists
                            });
                        }
                    }
                    if scanned == self.root_entries {
                        break;
                    }
                }
                let (lba, offset) = reusable_slot.ok_or(Error::RootDirectoryFull)?;
                Ok(DirectorySlot {
                    lba,
                    offset,
                    following: None,
                })
            }
            DirectoryLocation::Cluster(start_cluster) => {
                let mut visited = [0u16; MAX_DIRECTORY_CLUSTERS_PER_SCAN];
                let mut visited_count = 0usize;
                let mut scanned = 0usize;
                let mut current = start_cluster;
                loop {
                    if scanned >= MAX_DIRECTORY_ENTRIES {
                        return Err(Error::DirectoryTooLarge);
                    }
                    if current < 2 || u32::from(current) > self.cluster_count + 1 {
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

                    let mut sector = [0u8; SECTOR_SIZE];
                    for sector_index in 0..self.sectors_per_cluster {
                        let lba = self.cluster_sector_lba(current, sector_index)?;
                        self.read_checked(device, lba, &mut sector)?;
                        for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                            if scanned == MAX_DIRECTORY_ENTRIES {
                                return Err(Error::DirectoryTooLarge);
                            }
                            let offset = (entry_index * 32) as u16;
                            if entry[0] == 0 {
                                let following = if reusable_slot.is_some() {
                                    None
                                } else if usize::from(offset) + 32 < SECTOR_SIZE {
                                    Some((lba, offset + 32))
                                } else if sector_index + 1 < self.sectors_per_cluster {
                                    Some((self.cluster_sector_lba(current, sector_index + 1)?, 0))
                                } else {
                                    let next = self.fat_entry(device, current)?;
                                    if next >= FAT16_EOC_MIN {
                                        None
                                    } else {
                                        self.validate_next_cluster(
                                            next,
                                            self.cluster_count + 1,
                                            &visited[..visited_count],
                                        )?;
                                        Some((self.cluster_sector_lba(next, 0)?, 0))
                                    }
                                };
                                let (slot_lba, slot_offset) =
                                    reusable_slot.unwrap_or((lba, offset));
                                return Ok(DirectorySlot {
                                    lba: slot_lba,
                                    offset: slot_offset,
                                    following,
                                });
                            }
                            scanned += 1;
                            if entry[0] == 0xe5 {
                                reusable_slot.get_or_insert((lba, offset));
                                continue;
                            }
                            if entry[11] == 0x0f || entry[11] & 0x08 != 0 {
                                continue;
                            }
                            if &entry[..11] == short_name {
                                return Err(if entry[11] & 0x10 != 0 {
                                    Error::IsDirectory
                                } else {
                                    Error::FileExists
                                });
                            }
                        }
                    }

                    let next = self.fat_entry(device, current)?;
                    if next >= FAT16_EOC_MIN {
                        break;
                    }
                    self.validate_next_cluster(
                        next,
                        self.cluster_count + 1,
                        &visited[..visited_count],
                    )?;
                    current = next;
                }
                let (lba, offset) = reusable_slot.ok_or(Error::DirectoryFull)?;
                Ok(DirectorySlot {
                    lba,
                    offset,
                    following: None,
                })
            }
        }
    }

    fn write_new_entry<D: SectorDevice>(
        &self,
        device: &mut D,
        parent_directory: DirectoryLocation,
        short_name: [u8; 11],
        slot: DirectorySlot,
        attributes: u8,
        start_cluster: u16,
    ) -> Result<File, Error<D::Error>> {
        let mut sector = [0u8; SECTOR_SIZE];
        self.read_checked(device, slot.lba, &mut sector)?;
        let offset = usize::from(slot.offset);
        if offset > SECTOR_SIZE - 32 || offset % 32 != 0 {
            return Err(Error::InvalidGeometry);
        }
        let original = sector;
        let mut following_original = None;
        if let Some((following_lba, following_offset)) = slot.following {
            let following_offset = usize::from(following_offset);
            if following_offset > SECTOR_SIZE - 32 || following_offset % 32 != 0 {
                return Err(Error::InvalidGeometry);
            }
            if following_lba == slot.lba {
                if following_offset <= offset {
                    return Err(Error::InvalidGeometry);
                }
                sector[following_offset] = 0;
            } else {
                let mut following_sector = [0u8; SECTOR_SIZE];
                self.read_checked(device, following_lba, &mut following_sector)?;
                let original_following = following_sector;
                following_sector[following_offset] = 0;
                if let Err(error) = self.write_checked(device, following_lba, &following_sector) {
                    let _ = self.write_checked(device, following_lba, &original_following);
                    return Err(error);
                }
                following_original = Some((following_lba, original_following));
            }
        }
        let entry = &mut sector[offset..offset + 32];
        if entry[0] != 0 && entry[0] != 0xe5 {
            if let Some((following_lba, original_following)) = following_original {
                let _ = self.write_checked(device, following_lba, &original_following);
            }
            return Err(Error::FileExists);
        }
        entry.fill(0);
        entry[..11].copy_from_slice(&short_name);
        entry[11] = attributes;
        entry[26..28].copy_from_slice(&start_cluster.to_le_bytes());
        if let Err(error) = self.write_checked(device, slot.lba, &sector) {
            let _ = self.write_checked(device, slot.lba, &original);
            if let Some((following_lba, original_following)) = following_original {
                let _ = self.write_checked(device, following_lba, &original_following);
            }
            return Err(error);
        }
        Ok(File {
            start_cluster: 0,
            size: 0,
            directory_lba: slot.lba,
            directory_offset: slot.offset,
            short_name,
            parent_directory,
            write_authorized: true,
        })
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
        self.reset_metadata_cache();
        let chain = self.validate_file_chain(device, file)?;
        let file_len = file.len();
        if offset >= file_len || output.is_empty() {
            return Ok(0);
        }

        let amount = core::cmp::min(output.len(), file_len - offset);
        let mut written = 0usize;
        let mut position = offset;
        let mut remaining = amount;

        if position % SECTOR_SIZE != 0 {
            let sector_index = position / SECTOR_SIZE;
            let lba = self.file_sector_lba(&chain.clusters[..chain.count], sector_index)?;
            let mut sector = [0u8; SECTOR_SIZE];
            self.read_data_checked(device, lba, &mut sector)?;
            let sector_offset = position % SECTOR_SIZE;
            let copied = core::cmp::min(remaining, SECTOR_SIZE - sector_offset);
            output[..copied].copy_from_slice(&sector[sector_offset..sector_offset + copied]);
            position += copied;
            written += copied;
            remaining -= copied;
        }

        let full_sector_bytes = remaining / SECTOR_SIZE * SECTOR_SIZE;
        if full_sector_bytes != 0 {
            self.read_file_sector_range(
                device,
                &chain.clusters[..chain.count],
                position / SECTOR_SIZE,
                &mut output[written..written + full_sector_bytes],
            )?;
            position += full_sector_bytes;
            written += full_sector_bytes;
            remaining -= full_sector_bytes;
        }

        if remaining != 0 {
            let sector_index = position / SECTOR_SIZE;
            let lba = self.file_sector_lba(&chain.clusters[..chain.count], sector_index)?;
            let mut sector = [0u8; SECTOR_SIZE];
            self.read_data_checked(device, lba, &mut sector)?;
            output[written..written + remaining].copy_from_slice(&sector[..remaining]);
            written += remaining;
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
        self.reset_metadata_cache();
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
        self.validate_file_record(device, *file)?;
        let chain = self.validate_file_chain(device, *file)?;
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
            let value = self.fat_entry(device, tail)?;
            if value < FAT16_EOC_MIN {
                return Err(Error::UnsupportedOperation);
            }
            Some((tail, value))
        } else {
            None
        };
        let additional_count = needed_clusters - chain.count;
        let additional = self.find_free_clusters(device, additional_count)?;
        let mut clusters = [0u16; MAX_FILE_CLUSTERS];
        clusters[..chain.count].copy_from_slice(&chain.clusters[..chain.count]);
        clusters[chain.count..needed_clusters].copy_from_slice(&additional[..additional_count]);

        let rollback_tail = if additional_count != 0 {
            tail_metadata
        } else {
            None
        };

        let mut directory = [0u8; SECTOR_SIZE];
        self.read_checked(device, file.directory_lba, &mut directory)?;
        let entry_offset = usize::from(file.directory_offset);
        if entry_offset > SECTOR_SIZE - 32 || entry_offset % 32 != 0 {
            return Err(Error::InvalidGeometry);
        }
        let current_entry = &directory[entry_offset..entry_offset + 32];
        if current_entry[0] == 0
            || current_entry[0] == 0xe5
            || current_entry[11] & 0x19 != 0
            || &current_entry[..11] != &file.short_name
            || read_u16(current_entry, 26) != file.start_cluster
            || read_u32(current_entry, 28) != file.size
        {
            return Err(Error::UnsupportedOperation);
        }

        self.write_file_data(device, &clusters[..needed_clusters], offset, input)?;

        for (index, &cluster) in additional[..additional_count].iter().enumerate() {
            let next = if index + 1 < additional_count {
                additional[index + 1]
            } else {
                u16::MAX
            };
            if let Err(error) = self.set_fat_entry_all(device, cluster, next) {
                self.rollback_fat_append(device, &additional[..additional_count], rollback_tail);
                return Err(error);
            }
        }
        if chain.count != 0 && additional_count != 0 {
            if let Err(error) =
                self.set_fat_entry_all(device, chain.clusters[chain.count - 1], additional[0])
            {
                self.rollback_fat_append(device, &additional[..additional_count], rollback_tail);
                return Err(error);
            }
        }

        let mut directory_update = directory;
        let entry = &mut directory_update[entry_offset..entry_offset + 32];
        let start_cluster = if file.start_cluster == 0 && additional_count != 0 {
            additional[0]
        } else {
            file.start_cluster
        };
        entry[26..28].copy_from_slice(&start_cluster.to_le_bytes());
        entry[28..32].copy_from_slice(&(new_size as u32).to_le_bytes());
        if let Err(error) = self.write_checked(device, file.directory_lba, &directory_update) {
            let mut directory_restored = self
                .write_checked(device, file.directory_lba, &directory)
                .is_ok();
            if !directory_restored {
                let mut observed = [0u8; SECTOR_SIZE];
                directory_restored = self
                    .read_checked(device, file.directory_lba, &mut observed)
                    .is_ok()
                    && observed == directory;
            }
            if directory_restored {
                self.rollback_fat_append(device, &additional[..additional_count], rollback_tail);
            }
            return Err(error);
        }
        file.start_cluster = start_cluster;
        file.size = new_size as u32;
        Ok(input.len())
    }

    /// Write a bounded byte range without changing a caller's sequential file offset.
    /// Existing bytes may be overwritten; a write may extend through EOF, but cannot
    /// create a gap. Previously visible sectors are restored when a later write fails.
    pub fn write_file_positioned<D: SectorDevice>(
        &self,
        device: &mut D,
        file: &mut File,
        offset: usize,
        input: &[u8],
    ) -> Result<usize, Error<D::Error>> {
        self.reset_metadata_cache();
        if !file.write_authorized {
            return Err(Error::ReadOnly);
        }
        if input.len() > MAX_WRITE_BYTES {
            return Err(Error::WriteTooLarge);
        }
        if offset > file.len() {
            return Err(Error::InvalidOffset);
        }
        if input.is_empty() {
            return Ok(0);
        }
        let end = offset.checked_add(input.len()).ok_or(Error::FileTooLarge)?;
        if end > MAX_FILE_BYTES {
            return Err(Error::FileTooLarge);
        }
        let new_size = core::cmp::max(file.len(), end);
        self.validate_file_record(device, *file)?;
        let chain = self.validate_file_chain(device, *file)?;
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
            let value = self.fat_entry(device, tail)?;
            if value < FAT16_EOC_MIN {
                return Err(Error::UnsupportedOperation);
            }
            Some((tail, value))
        } else {
            None
        };
        let additional_count = needed_clusters - chain.count;
        let additional = self.find_free_clusters(device, additional_count)?;
        let mut clusters = [0u16; MAX_FILE_CLUSTERS];
        clusters[..chain.count].copy_from_slice(&chain.clusters[..chain.count]);
        clusters[chain.count..needed_clusters].copy_from_slice(&additional[..additional_count]);
        let rollback_tail = if additional_count != 0 {
            tail_metadata
        } else {
            None
        };

        let mut directory = [0u8; SECTOR_SIZE];
        self.read_checked(device, file.directory_lba, &mut directory)?;
        let entry_offset = usize::from(file.directory_offset);
        if entry_offset > SECTOR_SIZE - 32 || entry_offset % 32 != 0 {
            return Err(Error::InvalidGeometry);
        }
        let current_entry = &directory[entry_offset..entry_offset + 32];
        if current_entry[0] == 0
            || current_entry[0] == 0xe5
            || current_entry[11] & 0x19 != 0
            || &current_entry[..11] != &file.short_name
            || read_u16(current_entry, 26) != file.start_cluster
            || read_u32(current_entry, 28) != file.size
        {
            return Err(Error::UnsupportedOperation);
        }

        let snapshots = self.snapshot_file_data(device, &chain, offset, input.len())?;
        if let Err(error) =
            self.write_file_data(device, &clusters[..needed_clusters], offset, input)
        {
            self.restore_file_data(device, &snapshots);
            return Err(error);
        }

        for (index, &cluster) in additional[..additional_count].iter().enumerate() {
            let next = if index + 1 < additional_count {
                additional[index + 1]
            } else {
                u16::MAX
            };
            if let Err(error) = self.set_fat_entry_all(device, cluster, next) {
                self.rollback_fat_append(device, &additional[..additional_count], rollback_tail);
                self.restore_file_data(device, &snapshots);
                return Err(error);
            }
        }
        if chain.count != 0 && additional_count != 0 {
            if let Err(error) =
                self.set_fat_entry_all(device, chain.clusters[chain.count - 1], additional[0])
            {
                self.rollback_fat_append(device, &additional[..additional_count], rollback_tail);
                self.restore_file_data(device, &snapshots);
                return Err(error);
            }
        }

        let start_cluster = if file.start_cluster == 0 && additional_count != 0 {
            additional[0]
        } else {
            file.start_cluster
        };
        if new_size != file.len() || start_cluster != file.start_cluster {
            let mut directory_update = directory;
            let entry = &mut directory_update[entry_offset..entry_offset + 32];
            entry[26..28].copy_from_slice(&start_cluster.to_le_bytes());
            entry[28..32].copy_from_slice(&(new_size as u32).to_le_bytes());
            if let Err(error) = self.write_checked(device, file.directory_lba, &directory_update) {
                let mut directory_restored = self
                    .write_checked(device, file.directory_lba, &directory)
                    .is_ok();
                if !directory_restored {
                    let mut observed = [0u8; SECTOR_SIZE];
                    directory_restored = self
                        .read_checked(device, file.directory_lba, &mut observed)
                        .is_ok()
                        && observed == directory;
                }
                if directory_restored {
                    self.rollback_fat_append(
                        device,
                        &additional[..additional_count],
                        rollback_tail,
                    );
                    self.restore_file_data(device, &snapshots);
                }
                return Err(error);
            }
        }

        file.start_cluster = start_cluster;
        file.size = new_size as u32;
        Ok(input.len())
    }

    fn snapshot_file_data<D: SectorDevice>(
        &self,
        device: &mut D,
        chain: &ClusterChain,
        offset: usize,
        length: usize,
    ) -> Result<FileDataSnapshot, Error<D::Error>> {
        let end = offset.checked_add(length).ok_or(Error::FileTooLarge)?;
        let first_sector = offset / SECTOR_SIZE;
        let last_sector = end
            .checked_add(SECTOR_SIZE - 1)
            .ok_or(Error::FileTooLarge)?
            / SECTOR_SIZE;
        let allocated_sectors = chain
            .count
            .checked_mul(self.sectors_per_cluster as usize)
            .ok_or(Error::InvalidGeometry)?;
        let last_sector = core::cmp::min(last_sector, allocated_sectors);
        let mut snapshot = FileDataSnapshot::EMPTY;
        let sector_count = last_sector
            .checked_sub(first_sector)
            .ok_or(Error::InvalidGeometry)?;
        if sector_count > MAX_POSITIONED_WRITE_SECTORS {
            return Err(Error::WriteTooLarge);
        }
        for index in 0..sector_count {
            snapshot.lbas[index] =
                self.file_sector_lba(&chain.clusters[..chain.count], first_sector + index)?;
        }
        snapshot.count = sector_count;
        let byte_count = sector_count
            .checked_mul(SECTOR_SIZE)
            .ok_or(Error::InvalidGeometry)?;
        self.read_file_sector_range(
            device,
            &chain.clusters[..chain.count],
            first_sector,
            &mut snapshot.sectors[..byte_count],
        )?;
        Ok(snapshot)
    }

    fn restore_file_data<D: SectorDevice>(&self, device: &mut D, snapshot: &FileDataSnapshot) {
        for index in (0..snapshot.count).rev() {
            let start = index * SECTOR_SIZE;
            let end = start + SECTOR_SIZE;
            let sector: &[u8; SECTOR_SIZE] = snapshot.sectors[start..end]
                .try_into()
                .expect("snapshot sector has fixed size");
            let _ = self.write_checked(device, snapshot.lbas[index], sector);
        }
    }

    fn validate_file_record<D: SectorDevice>(
        &self,
        device: &mut D,
        file: File,
    ) -> Result<(), Error<D::Error>> {
        if (file.parent_directory != DirectoryLocation::Root && !file.write_authorized)
            || usize::from(file.directory_offset) > SECTOR_SIZE - 32
            || usize::from(file.directory_offset) % 32 != 0
            || !self.directory_slot_is_reachable(
                device,
                file.parent_directory,
                file.directory_lba,
                file.directory_offset,
            )?
        {
            return Err(Error::UnsupportedOperation);
        }
        let mut sector = [0u8; SECTOR_SIZE];
        self.read_checked(device, file.directory_lba, &mut sector)?;
        let offset = usize::from(file.directory_offset);
        let entry = &sector[offset..offset + 32];
        if entry[0] == 0
            || entry[0] == 0xe5
            || entry[11] & 0x19 != 0
            || &entry[..11] != &file.short_name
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

    fn validate_directory_chain<D: SectorDevice>(
        &self,
        device: &mut D,
        start_cluster: u16,
    ) -> Result<(), Error<D::Error>> {
        let max_cluster = self.cluster_count + 1;
        let mut visited = [0u16; MAX_DIRECTORY_CLUSTERS_PER_SCAN];
        let mut visited_count = 0usize;
        let mut current = start_cluster;
        loop {
            if current < 2 || u32::from(current) > max_cluster {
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

            let next = self.fat_entry(device, current)?;
            if next >= FAT16_EOC_MIN {
                return Ok(());
            }
            self.validate_next_cluster(next, max_cluster, &visited[..visited_count])?;
            current = next;
        }
    }

    fn directory_slot_is_reachable<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: DirectoryLocation,
        wanted_lba: u32,
        wanted_offset: u16,
    ) -> Result<bool, Error<D::Error>> {
        if let DirectoryLocation::Cluster(start_cluster) = directory {
            self.validate_directory_chain(device, start_cluster)?;
        }
        match directory {
            DirectoryLocation::Root => {
                if wanted_lba < self.root_start
                    || wanted_lba >= self.root_start + self.root_dir_sectors
                {
                    return Ok(false);
                }
                let slot = (wanted_lba - self.root_start)
                    .checked_mul((SECTOR_SIZE / 32) as u32)
                    .and_then(|base| base.checked_add(u32::from(wanted_offset / 32)))
                    .ok_or(Error::InvalidGeometry)?;
                Ok(slot < u32::from(self.root_entries))
            }
            DirectoryLocation::Cluster(start_cluster) => {
                let mut visited = [0u16; MAX_DIRECTORY_CLUSTERS_PER_SCAN];
                let mut visited_count = 0usize;
                let mut scanned = 0usize;
                let mut current = start_cluster;
                loop {
                    if scanned >= MAX_DIRECTORY_ENTRIES {
                        return Err(Error::DirectoryTooLarge);
                    }
                    if current < 2 || u32::from(current) > self.cluster_count + 1 {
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

                    let mut sector = [0u8; SECTOR_SIZE];
                    for sector_index in 0..self.sectors_per_cluster {
                        let lba = self.cluster_sector_lba(current, sector_index)?;
                        self.read_checked(device, lba, &mut sector)?;
                        for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                            if scanned == MAX_DIRECTORY_ENTRIES {
                                return Err(Error::DirectoryTooLarge);
                            }
                            if lba == wanted_lba && entry_index * 32 == usize::from(wanted_offset) {
                                return Ok(entry[0] != 0);
                            }
                            if entry[0] == 0 {
                                return Ok(false);
                            }
                            scanned += 1;
                        }
                    }

                    let next = self.fat_entry(device, current)?;
                    if next >= FAT16_EOC_MIN {
                        return Ok(false);
                    }
                    self.validate_next_cluster(
                        next,
                        self.cluster_count + 1,
                        &visited[..visited_count],
                    )?;
                    current = next;
                }
            }
        }
    }

    fn write_file_data<D: SectorDevice>(
        &self,
        device: &mut D,
        clusters: &[u16],
        offset: usize,
        input: &[u8],
    ) -> Result<(), Error<D::Error>> {
        let mut consumed = 0usize;
        let mut position = offset;

        if position % SECTOR_SIZE != 0 {
            let amount = core::cmp::min(input.len(), SECTOR_SIZE - position % SECTOR_SIZE);
            self.write_partial_file_sector(device, clusters, position, &input[..amount])?;
            position += amount;
            consumed += amount;
        }

        let full_sector_bytes = (input.len() - consumed) / SECTOR_SIZE * SECTOR_SIZE;
        if full_sector_bytes != 0 {
            self.write_file_sector_range(
                device,
                clusters,
                position / SECTOR_SIZE,
                &input[consumed..consumed + full_sector_bytes],
            )?;
            position += full_sector_bytes;
            consumed += full_sector_bytes;
        }

        if consumed < input.len() {
            self.write_partial_file_sector(device, clusters, position, &input[consumed..])?;
        }
        Ok(())
    }

    fn write_partial_file_sector<D: SectorDevice>(
        &self,
        device: &mut D,
        clusters: &[u16],
        file_position: usize,
        input: &[u8],
    ) -> Result<(), Error<D::Error>> {
        let sectors_per_cluster = self.sectors_per_cluster as usize;
        let cluster_index = file_position / SECTOR_SIZE / sectors_per_cluster;
        let sector_index = file_position / SECTOR_SIZE % sectors_per_cluster;
        let offset_in_sector = file_position % SECTOR_SIZE;
        if input.is_empty() || input.len() > SECTOR_SIZE - offset_in_sector {
            return Err(Error::InvalidGeometry);
        }
        let cluster = *clusters.get(cluster_index).ok_or(Error::NoSpace)?;
        let lba = self.cluster_sector_lba(cluster, sector_index as u32)?;
        let mut sector = [0u8; SECTOR_SIZE];
        self.read_data_checked(device, lba, &mut sector)?;
        sector[offset_in_sector..offset_in_sector + input.len()].copy_from_slice(input);
        self.write_checked(device, lba, &sector)
    }

    fn write_file_sector_range<D: SectorDevice>(
        &self,
        device: &mut D,
        clusters: &[u16],
        first_file_sector: usize,
        input: &[u8],
    ) -> Result<(), Error<D::Error>> {
        if input.len() % SECTOR_SIZE != 0 {
            return Err(Error::InvalidGeometry);
        }
        let sector_count = input.len() / SECTOR_SIZE;
        let mut completed = 0usize;
        while completed < sector_count {
            let first_sector = first_file_sector
                .checked_add(completed)
                .ok_or(Error::InvalidGeometry)?;
            let sectors_per_cluster = self.sectors_per_cluster as usize;
            let first_cluster_index = first_sector / sectors_per_cluster;
            let first_sector_index = first_sector % sectors_per_cluster;
            let first_cluster = *clusters.get(first_cluster_index).ok_or(Error::NoSpace)?;
            let first_lba = self.cluster_sector_lba(first_cluster, first_sector_index as u32)?;
            let mut run_sectors = 1usize;
            while run_sectors < MAX_SECTORS_PER_DEVICE_BATCH
                && completed + run_sectors < sector_count
            {
                let next_sector = first_sector
                    .checked_add(run_sectors)
                    .ok_or(Error::InvalidGeometry)?;
                let next_cluster_index = next_sector / sectors_per_cluster;
                let next_sector_index = next_sector % sectors_per_cluster;
                let next_cluster = *clusters.get(next_cluster_index).ok_or(Error::NoSpace)?;
                let next_lba = self.cluster_sector_lba(next_cluster, next_sector_index as u32)?;
                let expected_lba = first_lba
                    .checked_add(run_sectors as u32)
                    .ok_or(Error::InvalidGeometry)?;
                if next_lba != expected_lba {
                    break;
                }
                run_sectors += 1;
            }
            let byte_start = completed
                .checked_mul(SECTOR_SIZE)
                .ok_or(Error::InvalidGeometry)?;
            let byte_end = byte_start
                .checked_add(run_sectors * SECTOR_SIZE)
                .ok_or(Error::InvalidGeometry)?;
            self.write_checked_sectors(device, first_lba, &input[byte_start..byte_end])?;
            completed += run_sectors;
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

    fn file_sector_lba<E>(&self, clusters: &[u16], file_sector: usize) -> Result<u32, Error<E>> {
        let sectors_per_cluster = self.sectors_per_cluster as usize;
        let cluster_index = file_sector / sectors_per_cluster;
        let sector_index = file_sector % sectors_per_cluster;
        let cluster = *clusters.get(cluster_index).ok_or(Error::ChainTooShort)?;
        self.cluster_sector_lba(cluster, sector_index as u32)
    }

    fn read_file_sector_range<D: SectorDevice>(
        &self,
        device: &mut D,
        clusters: &[u16],
        first_file_sector: usize,
        output: &mut [u8],
    ) -> Result<(), Error<D::Error>> {
        if output.len() % SECTOR_SIZE != 0 {
            return Err(Error::InvalidGeometry);
        }
        let sector_count = output.len() / SECTOR_SIZE;
        let mut completed = 0usize;
        while completed < sector_count {
            let first_sector = first_file_sector
                .checked_add(completed)
                .ok_or(Error::InvalidGeometry)?;
            let first_lba = self.file_sector_lba(clusters, first_sector)?;
            let mut run_sectors = 1usize;
            while run_sectors < MAX_SECTORS_PER_DEVICE_BATCH
                && completed + run_sectors < sector_count
            {
                let next_sector = first_sector
                    .checked_add(run_sectors)
                    .ok_or(Error::InvalidGeometry)?;
                let next_lba = self.file_sector_lba(clusters, next_sector)?;
                let expected_lba = first_lba
                    .checked_add(run_sectors as u32)
                    .ok_or(Error::InvalidGeometry)?;
                if next_lba != expected_lba {
                    break;
                }
                run_sectors += 1;
            }
            let byte_start = completed
                .checked_mul(SECTOR_SIZE)
                .ok_or(Error::InvalidGeometry)?;
            let byte_end = byte_start
                .checked_add(run_sectors * SECTOR_SIZE)
                .ok_or(Error::InvalidGeometry)?;
            self.read_checked_sectors(device, first_lba, &mut output[byte_start..byte_end])?;
            completed += run_sectors;
        }
        Ok(())
    }

    fn ensure_free_clusters_available<D: SectorDevice>(
        &self,
        device: &mut D,
        needed: usize,
    ) -> Result<(), Error<D::Error>> {
        if needed == 0 {
            return Ok(());
        }
        if needed > self.cluster_count as usize {
            return Err(Error::NoSpace);
        }
        let mut free_count = 0usize;
        let mut copies = [[0u8; SECTOR_SIZE]; 2];
        for sector_index in 0..self.sectors_per_fat {
            for copy in 0..self.fat_count as usize {
                let lba = self
                    .fat_start
                    .checked_add((copy as u32) * self.sectors_per_fat)
                    .and_then(|start| start.checked_add(sector_index))
                    .ok_or(Error::InvalidGeometry)?;
                self.read_checked(device, lba, &mut copies[copy])?;
            }
            let first_cluster = sector_index * (SECTOR_SIZE as u32 / 2);
            for index in 0..SECTOR_SIZE / 2 {
                let cluster = first_cluster + index as u32;
                if cluster < 2 || cluster > self.cluster_count + 1 {
                    continue;
                }
                let offset = index * 2;
                if (0..self.fat_count as usize).all(|copy| read_u16(&copies[copy], offset) == 0) {
                    free_count += 1;
                    if free_count >= needed {
                        return Ok(());
                    }
                }
            }
        }
        Err(Error::NoSpace)
    }

    fn find_free_clusters<D: SectorDevice>(
        &self,
        device: &mut D,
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
            for copy in 0..self.fat_count as usize {
                let lba = self
                    .fat_start
                    .checked_add(
                        (copy as u32)
                            .checked_mul(self.sectors_per_fat)
                            .ok_or(Error::InvalidGeometry)?,
                    )
                    .and_then(|start| start.checked_add(sector_index))
                    .ok_or(Error::InvalidGeometry)?;
                self.read_checked(device, lba, &mut copies[copy])?;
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

    #[inline(never)]
    fn rollback_fat_append<D: SectorDevice>(
        &self,
        device: &mut D,
        new_clusters: &[u16],
        old_tail: Option<(u16, u16)>,
    ) {
        // Restore the old tail before freeing newly allocated clusters. If
        // that restoration fails, keep them allocated: freeing a cluster
        // still reachable from any on-disk FAT copy could corrupt another file.
        let tail_restored = match old_tail {
            Some((tail, value)) => self.set_fat_entry_all(device, tail, value).is_ok(),
            None => true,
        };
        if tail_restored {
            for &cluster in new_clusters.iter().rev() {
                let _ = self.set_fat_entry_all(device, cluster, 0);
            }
        }
    }

    #[inline(never)]
    fn set_fat_entry_all<D: SectorDevice>(
        &self,
        device: &mut D,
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
            self.read_checked(device, lba, &mut sector)?;
            sector[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
            self.write_checked(device, lba, &sector)?;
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
        self.reset_metadata_cache();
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

    fn list_directory_entries<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: DirectoryLocation,
        output: &mut [DirectoryEntry],
    ) -> Result<usize, Error<D::Error>> {
        Ok(self
            .list_directory_entries_from(device, directory, 0, output, false)?
            .count)
    }

    fn list_directory_entries_from<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: DirectoryLocation,
        cursor: usize,
        output: &mut [DirectoryEntry],
        paginate: bool,
    ) -> Result<DirectoryPage, Error<D::Error>> {
        let mut count = 0usize;
        let mut visible_seen = 0usize;
        match directory {
            DirectoryLocation::Root => {
                let mut sector = [0u8; SECTOR_SIZE];
                let mut scanned = 0u16;
                for sector_index in 0..self.root_dir_sectors {
                    let lba = self
                        .root_start
                        .checked_add(sector_index)
                        .ok_or(Error::InvalidGeometry)?;
                    self.read_checked(device, lba, &mut sector)?;
                    for entry in sector.chunks_exact(32) {
                        if scanned == self.root_entries || entry[0] == 0 {
                            return Ok(DirectoryPage {
                                count,
                                next_cursor: visible_seen,
                            });
                        }
                        scanned += 1;
                        if !visible_directory_entry(entry) {
                            continue;
                        }
                        if visible_seen < cursor {
                            visible_seen += 1;
                            continue;
                        }
                        if count == output.len() {
                            return if paginate {
                                Ok(DirectoryPage {
                                    count,
                                    next_cursor: cursor + count,
                                })
                            } else {
                                Err(Error::DirectoryOutputTooSmall)
                            };
                        }
                        output[count] = directory_entry(entry);
                        count += 1;
                        visible_seen += 1;
                        if paginate && count == output.len() {
                            return Ok(DirectoryPage {
                                count,
                                next_cursor: cursor + count,
                            });
                        }
                    }
                }
                Ok(DirectoryPage {
                    count,
                    next_cursor: visible_seen,
                })
            }
            DirectoryLocation::Cluster(start_cluster) => {
                let mut visited = [0u16; MAX_DIRECTORY_CLUSTERS_PER_SCAN];
                let mut visited_count = 0usize;
                let mut scanned = 0usize;
                let mut current = start_cluster;
                loop {
                    if scanned >= MAX_DIRECTORY_ENTRIES {
                        return Err(Error::DirectoryTooLarge);
                    }
                    if current < 2 || u32::from(current) > self.cluster_count + 1 {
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

                    let mut sector = [0u8; SECTOR_SIZE];
                    for sector_index in 0..self.sectors_per_cluster {
                        let lba = self.cluster_sector_lba(current, sector_index)?;
                        self.read_checked(device, lba, &mut sector)?;
                        for entry in sector.chunks_exact(32) {
                            if scanned == MAX_DIRECTORY_ENTRIES {
                                return Err(Error::DirectoryTooLarge);
                            }
                            scanned += 1;
                            if entry[0] == 0 {
                                return Ok(DirectoryPage {
                                    count,
                                    next_cursor: visible_seen,
                                });
                            }
                            if !visible_directory_entry(entry) {
                                continue;
                            }
                            if visible_seen < cursor {
                                visible_seen += 1;
                                continue;
                            }
                            if count == output.len() {
                                return if paginate {
                                    Ok(DirectoryPage {
                                        count,
                                        next_cursor: cursor + count,
                                    })
                                } else {
                                    Err(Error::DirectoryOutputTooSmall)
                                };
                            }
                            output[count] = directory_entry(entry);
                            count += 1;
                            visible_seen += 1;
                            if paginate && count == output.len() {
                                return Ok(DirectoryPage {
                                    count,
                                    next_cursor: cursor + count,
                                });
                            }
                        }
                    }

                    let next = self.fat_entry(device, current)?;
                    if next >= FAT16_EOC_MIN {
                        return Ok(DirectoryPage {
                            count,
                            next_cursor: visible_seen,
                        });
                    }
                    self.validate_next_cluster(
                        next,
                        self.cluster_count + 1,
                        &visited[..visited_count],
                    )?;
                    current = next;
                }
            }
        }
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

    fn find_entry_for_component<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: DirectoryLocation,
        wanted: &[u8],
    ) -> Result<(u16, u32, u8, u32, u16), Error<D::Error>> {
        if !valid_lfn_component(wanted) {
            return Err(Error::InvalidPath);
        }
        self.find_long_entry_in_directory(device, directory, wanted)
    }

    fn find_long_entry_in_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: DirectoryLocation,
        wanted: &[u8],
    ) -> Result<(u16, u32, u8, u32, u16), Error<D::Error>> {
        let mut found: Option<(u16, u32, u8, u32, u16)> = None;
        let mut lfn = LfnState::EMPTY;
        let wanted_alias = core::str::from_utf8(wanted)
            .ok()
            .and_then(|name| short_name::<D::Error>(name).ok());
        let mut consider = |entry: &[u8], lba: u32, offset: u16| -> Result<(), Error<D::Error>> {
            if entry[11] == 0x0f {
                lfn.push(entry);
                return Ok(());
            }
            if entry[0] == 0xe5 || entry[0] == 0 || entry[11] & 0x08 != 0 {
                lfn.reset();
                return Ok(());
            }
            let short_name: [u8; 11] =
                entry[..11].try_into().map_err(|_| Error::InvalidGeometry)?;
            let alias_matches = wanted_alias == Some(short_name);
            let long_match = lfn
                .decode(&short_name)
                .is_some_and(|(name, len)| unicode_case_eq(&name[..len], wanted));
            lfn.reset();
            if alias_matches || long_match {
                if let Some(previous) = found {
                    if previous.3 != lba || previous.4 != offset {
                        return Err(Error::InvalidPath);
                    }
                } else {
                    found = matching_directory_entry(entry, &short_name, lba, offset);
                }
            }
            Ok(())
        };
        match directory {
            DirectoryLocation::Root => {
                let mut sector = [0u8; SECTOR_SIZE];
                let mut scanned = 0u16;
                for sector_index in 0..self.root_dir_sectors {
                    let lba = self
                        .root_start
                        .checked_add(sector_index)
                        .ok_or(Error::InvalidGeometry)?;
                    self.read_checked(device, lba, &mut sector)?;
                    for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                        if scanned == self.root_entries || entry[0] == 0 {
                            return found.ok_or(Error::FileNotFound);
                        }
                        scanned += 1;
                        consider(entry, lba, (entry_index * 32) as u16)?;
                    }
                }
            }
            DirectoryLocation::Cluster(start_cluster) => {
                let mut visited = [0u16; MAX_DIRECTORY_CLUSTERS_PER_SCAN];
                let mut visited_count = 0usize;
                let mut scanned = 0usize;
                let mut current = start_cluster;
                loop {
                    if scanned >= MAX_DIRECTORY_ENTRIES {
                        return Err(Error::DirectoryTooLarge);
                    }
                    if current < 2 || u32::from(current) > self.cluster_count + 1 {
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
                    let mut sector = [0u8; SECTOR_SIZE];
                    for sector_index in 0..self.sectors_per_cluster {
                        let lba = self.cluster_sector_lba(current, sector_index)?;
                        self.read_checked(device, lba, &mut sector)?;
                        for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                            if scanned == MAX_DIRECTORY_ENTRIES {
                                return Err(Error::DirectoryTooLarge);
                            }
                            scanned += 1;
                            if entry[0] == 0 {
                                return found.ok_or(Error::FileNotFound);
                            }
                            consider(entry, lba, (entry_index * 32) as u16)?;
                        }
                    }
                    let next = self.fat_entry(device, current)?;
                    if next >= FAT16_EOC_MIN {
                        break;
                    }
                    self.validate_next_cluster(
                        next,
                        self.cluster_count + 1,
                        &visited[..visited_count],
                    )?;
                    current = next;
                }
            }
        }
        found.ok_or(Error::FileNotFound)
    }

    fn find_entry_in_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: DirectoryLocation,
        wanted: &[u8; 11],
    ) -> Result<(u16, u32, u8, u32, u16), Error<D::Error>> {
        match directory {
            DirectoryLocation::Root => {
                let mut sector = [0u8; SECTOR_SIZE];
                let mut scanned = 0u16;
                for sector_index in 0..self.root_dir_sectors {
                    let lba = self
                        .root_start
                        .checked_add(sector_index)
                        .ok_or(Error::InvalidGeometry)?;
                    self.read_checked(device, lba, &mut sector)?;
                    for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                        if scanned == self.root_entries || entry[0] == 0 {
                            return Err(Error::FileNotFound);
                        }
                        scanned += 1;
                        let offset = (entry_index * 32) as u16;
                        if let Some(found) = matching_directory_entry(entry, wanted, lba, offset) {
                            return Ok(found);
                        }
                    }
                }
                Err(Error::FileNotFound)
            }
            DirectoryLocation::Cluster(start_cluster) => {
                let mut visited = [0u16; MAX_DIRECTORY_CLUSTERS_PER_SCAN];
                let mut visited_count = 0usize;
                let mut scanned = 0usize;
                let mut current = start_cluster;
                loop {
                    if scanned >= MAX_DIRECTORY_ENTRIES {
                        return Err(Error::DirectoryTooLarge);
                    }
                    if current < 2 || u32::from(current) > self.cluster_count + 1 {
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

                    let mut sector = [0u8; SECTOR_SIZE];
                    for sector_index in 0..self.sectors_per_cluster {
                        let lba = self.cluster_sector_lba(current, sector_index)?;
                        self.read_checked(device, lba, &mut sector)?;
                        for (entry_index, entry) in sector.chunks_exact(32).enumerate() {
                            if scanned == MAX_DIRECTORY_ENTRIES {
                                return Err(Error::DirectoryTooLarge);
                            }
                            scanned += 1;
                            if entry[0] == 0 {
                                return Err(Error::FileNotFound);
                            }
                            let offset = (entry_index * 32) as u16;
                            if let Some(found) =
                                matching_directory_entry(entry, wanted, lba, offset)
                            {
                                return Ok(found);
                            }
                        }
                    }

                    let next = self.fat_entry(device, current)?;
                    if next >= FAT16_EOC_MIN {
                        return Err(Error::FileNotFound);
                    }
                    self.validate_next_cluster(
                        next,
                        self.cluster_count + 1,
                        &visited[..visited_count],
                    )?;
                    current = next;
                }
            }
        }
    }

    fn find_root_file<D: SectorDevice>(
        &self,
        device: &mut D,
        wanted: &[u8; 11],
    ) -> Result<(u16, u32, u32, u16), Error<D::Error>> {
        let (start_cluster, file_size, attributes, directory_lba, directory_offset) =
            self.find_entry_in_directory(device, DirectoryLocation::Root, wanted)?;
        if attributes & 0x10 != 0 {
            return Err(Error::IsDirectory);
        }
        Ok((start_cluster, file_size, directory_lba, directory_offset))
    }

    fn fat_entry<D: SectorDevice>(
        &self,
        device: &mut D,
        cluster: u16,
    ) -> Result<u16, Error<D::Error>> {
        self.fat_entry_copy(device, cluster, 0)
    }

    fn fat_entry_consistent<D: SectorDevice>(
        &self,
        device: &mut D,
        cluster: u16,
    ) -> Result<u16, Error<D::Error>> {
        let first = self.fat_entry_copy(device, cluster, 0)?;
        for copy in 1..self.fat_count {
            if self.fat_entry_copy(device, cluster, copy)? != first {
                return Err(Error::InvalidFatTable);
            }
        }
        Ok(first)
    }

    fn fat_entry_copy<D: SectorDevice>(
        &self,
        device: &mut D,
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
        let device_lba = self.check_lba(device.sector_count(), lba)?;
        let cache_hit = { self.metadata_cache.borrow().copy_sector(device_lba, sector) };
        if cache_hit {
            return Ok(());
        }
        device
            .read_sector(device_lba, sector)
            .map_err(Error::Device)?;
        self.metadata_cache.borrow_mut().insert(device_lba, sector);
        Ok(())
    }

    fn read_data_checked<D: SectorDevice>(
        &self,
        device: &mut D,
        lba: u32,
        sector: &mut [u8; SECTOR_SIZE],
    ) -> Result<(), Error<D::Error>> {
        let device_lba = self.check_lba(device.sector_count(), lba)?;
        device
            .read_sector(device_lba, sector)
            .map_err(Error::Device)
    }

    fn write_checked<D: SectorDevice>(
        &self,
        device: &mut D,
        lba: u32,
        sector: &[u8; SECTOR_SIZE],
    ) -> Result<(), Error<D::Error>> {
        let device_lba = self.check_lba(device.sector_count(), lba)?;
        self.metadata_cache
            .borrow_mut()
            .invalidate_range(device_lba, 1);
        device
            .write_sector(device_lba, sector)
            .map_err(Error::DeviceWrite)?;
        verify_written_sector(device, device_lba, sector)
    }

    fn read_checked_sectors<D: SectorDevice>(
        &self,
        device: &mut D,
        lba: u32,
        buffer: &mut [u8],
    ) -> Result<(), Error<D::Error>> {
        if buffer.len() % SECTOR_SIZE != 0 {
            return Err(Error::InvalidGeometry);
        }
        let sector_count = buffer.len() / SECTOR_SIZE;
        if sector_count == 0 {
            return Ok(());
        }
        let device_lba = self.check_lba_range(device.sector_count(), lba, sector_count)?;
        device
            .read_sectors(device_lba, buffer)
            .map_err(Error::Device)
    }

    fn write_checked_sectors<D: SectorDevice>(
        &self,
        device: &mut D,
        lba: u32,
        buffer: &[u8],
    ) -> Result<(), Error<D::Error>> {
        if buffer.len() % SECTOR_SIZE != 0 {
            return Err(Error::InvalidGeometry);
        }
        let sector_count = buffer.len() / SECTOR_SIZE;
        if sector_count == 0 {
            return Ok(());
        }
        let device_lba = self.check_lba_range(device.sector_count(), lba, sector_count)?;
        self.metadata_cache
            .borrow_mut()
            .invalidate_range(device_lba, sector_count);
        device
            .write_sectors(device_lba, buffer)
            .map_err(Error::DeviceWrite)?;
        for (index, bytes) in buffer.chunks_exact(SECTOR_SIZE).enumerate() {
            let sector_lba = device_lba + index as u32;
            let expected: &[u8; SECTOR_SIZE] = bytes.try_into().expect("whole sector chunk");
            verify_written_sector(device, sector_lba, expected)?;
        }
        Ok(())
    }

    fn check_lba_range<E>(
        &self,
        device_sectors: u32,
        lba: u32,
        sector_count: usize,
    ) -> Result<u32, Error<E>> {
        if sector_count == 0 || sector_count > MAX_SECTORS_PER_DEVICE_BATCH {
            return Err(Error::InvalidGeometry);
        }
        let sector_count = u32::try_from(sector_count).map_err(|_| Error::InvalidGeometry)?;
        let last_lba = lba
            .checked_add(sector_count - 1)
            .ok_or(Error::VolumeOutOfRange)?;
        let first_device_lba = self.check_lba(device_sectors, lba)?;
        let last_device_lba = self.check_lba(device_sectors, last_lba)?;
        let expected_last_lba = first_device_lba
            .checked_add(sector_count - 1)
            .ok_or(Error::VolumeOutOfRange)?;
        if last_device_lba != expected_last_lba {
            return Err(Error::VolumeOutOfRange);
        }
        Ok(first_device_lba)
    }

    fn check_lba<E>(&self, device_sectors: u32, lba: u32) -> Result<u32, Error<E>> {
        if self.volume_start == 0 {
            if lba >= self.total_sectors
                || lba >= self.partition_sectors
                || lba >= self.device_sectors
                || lba >= device_sectors
                || lba >= LBA28_SECTOR_LIMIT
            {
                return Err(Error::VolumeOutOfRange);
            }
            return Ok(lba);
        }
        if lba >= self.total_sectors || lba >= self.partition_sectors {
            return Err(Error::VolumeOutOfRange);
        }
        let device_lba = self
            .volume_start
            .checked_add(lba)
            .ok_or(Error::VolumeOutOfRange)?;
        let partition_end = self
            .volume_start
            .checked_add(self.partition_sectors)
            .ok_or(Error::VolumeOutOfRange)?;
        if device_lba >= partition_end
            || device_lba >= self.device_sectors
            || device_lba >= device_sectors
            || device_lba >= LBA28_SECTOR_LIMIT
        {
            return Err(Error::VolumeOutOfRange);
        }
        Ok(device_lba)
    }
}

#[cold]
#[inline(never)]
fn select_fat16_primary_partition<E>(
    mbr: &[u8; SECTOR_SIZE],
    device_sectors: u32,
) -> Result<Option<PrimaryPartition>, Error<E>> {
    if mbr[510] != 0x55 || mbr[511] != 0xaa {
        return Ok(None);
    }

    let mut extents = [(0u32, 0u32); 4];
    let mut extent_count = 0usize;
    let mut active_count = 0usize;
    let mut saw_partition = false;
    let mut candidate = None;

    for slot in 0..4 {
        let offset = MBR_PARTITION_TABLE_OFFSET + slot * MBR_PARTITION_ENTRY_SIZE;
        let entry = &mbr[offset..offset + MBR_PARTITION_ENTRY_SIZE];
        let status = entry[0];
        let partition_type = entry[4];
        let start_lba = read_u32(entry, 8);
        let sector_count = read_u32(entry, 12);

        if partition_type == 0 {
            if status != 0 || start_lba != 0 || sector_count != 0 {
                return Err(Error::InvalidGeometry);
            }
            continue;
        }

        saw_partition = true;
        if status != 0 && status != 0x80 {
            return Err(Error::InvalidGeometry);
        }
        if status == 0x80 {
            active_count += 1;
        }
        if matches!(partition_type, 0x05 | 0x0f | 0x85 | 0xee) {
            return Err(Error::UnsupportedPartitionedVolume);
        }
        if start_lba == 0 || sector_count == 0 {
            return Err(Error::InvalidGeometry);
        }
        let end_lba = start_lba
            .checked_add(sector_count)
            .ok_or(Error::VolumeOutOfRange)?;
        if end_lba > device_sectors || end_lba > LBA28_SECTOR_LIMIT {
            return Err(Error::VolumeOutOfRange);
        }

        for &(previous_start, previous_end) in &extents[..extent_count] {
            if start_lba < previous_end && previous_start < end_lba {
                return Err(Error::InvalidGeometry);
            }
        }
        extents[extent_count] = (start_lba, end_lba);
        extent_count += 1;

        if matches!(partition_type, 0x04 | 0x06 | 0x0e) {
            if candidate.is_some() {
                return Err(Error::UnsupportedPartitionedVolume);
            }
            candidate = Some(PrimaryPartition {
                start_lba,
                sector_count,
            });
        }
    }

    if active_count > 1 {
        return Err(Error::UnsupportedPartitionedVolume);
    }
    if let Some(partition) = candidate {
        return Ok(Some(partition));
    }
    if saw_partition {
        Err(Error::UnsupportedPartitionedVolume)
    } else {
        Ok(None)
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

fn encode_lfn_entry(
    long_name: &[u8],
    short_name: &[u8; 11],
    ordinal: u8,
    slot_count: u8,
) -> [u8; 32] {
    let mut entry = [0xff; 32];
    entry[0] = ordinal | if ordinal == slot_count { 0x40 } else { 0 };
    entry[11] = 0x0f;
    entry[12] = 0;
    entry[13] = short_name_checksum(short_name);
    entry[26..28].fill(0);
    let base = usize::from(ordinal - 1) * 13;
    let name = core::str::from_utf8(long_name).expect("validated LFN is UTF-8");
    let unit_count = name.encode_utf16().count();
    let mut units = name.encode_utf16().skip(base);
    for (index, offset) in LFN_UNIT_OFFSETS.iter().copied().enumerate() {
        let name_index = base + index;
        let unit = if name_index < unit_count {
            units.next().expect("UTF-16 iterator covers validated name")
        } else if name_index == unit_count {
            0
        } else {
            0xffff
        };
        entry[offset..offset + 2].copy_from_slice(&unit.to_le_bytes());
    }
    entry
}

fn short_alias_for_lfn_name(long_name: &[u8], suffix: usize) -> [u8; 11] {
    let mut alias = [b' '; 11];
    let dot = long_name.iter().rposition(|byte| *byte == b'.');
    let stem = dot.map_or(long_name, |index| &long_name[..index]);
    let extension = dot.map_or(&[][..], |index| &long_name[index + 1..]);
    let mut stem_chars = [b'F'; 8];
    let mut stem_count = 0usize;
    for byte in stem.iter().copied() {
        if is_short_name_character(byte) && stem_count < stem_chars.len() {
            stem_chars[stem_count] = byte.to_ascii_uppercase();
            stem_count += 1;
        }
    }
    if stem_count == 0 {
        stem_chars[0] = b'F';
        stem_count = 1;
    }

    let mut digits = [0u8; 10];
    let mut number = suffix;
    let mut digit_count = 0usize;
    while number != 0 {
        digits[digit_count] = b'0' + (number % 10) as u8;
        number /= 10;
        digit_count += 1;
    }
    let base_prefix_len = 8usize.saturating_sub(digit_count + 1);
    let prefix_len = stem_count.min(base_prefix_len);
    alias[..prefix_len].copy_from_slice(&stem_chars[..prefix_len]);
    alias[prefix_len] = b'~';
    for index in 0..digit_count {
        alias[prefix_len + 1 + index] = digits[digit_count - index - 1];
    }
    let mut extension_count = 0usize;
    for source in extension.iter().copied() {
        if is_short_name_character(source) && extension_count < 3 {
            alias[8 + extension_count] = source.to_ascii_uppercase();
            extension_count += 1;
        }
    }
    alias
}

fn mark_short_alias_suffix(long_name: &[u8], existing: &[u8; 11], used: &mut [bool]) {
    let base_end = existing[..8]
        .iter()
        .position(|byte| *byte == b' ')
        .unwrap_or(8);
    let Some(tilde) = existing[..base_end].iter().position(|byte| *byte == b'~') else {
        return;
    };
    if tilde == 0 || tilde + 1 >= base_end {
        return;
    }
    let mut suffix = 0usize;
    for digit in &existing[tilde + 1..base_end] {
        if !digit.is_ascii_digit() {
            return;
        }
        let Some(next) = suffix
            .checked_mul(10)
            .and_then(|value| value.checked_add(usize::from(*digit - b'0')))
        else {
            return;
        };
        suffix = next;
    }
    if suffix == 0 || suffix >= used.len() {
        return;
    }
    if short_alias_for_lfn_name(long_name, suffix) == *existing {
        used[suffix] = true;
    }
}

fn unicode_case_eq(left: &[u8], right: &[u8]) -> bool {
    let (Ok(left), Ok(right)) = (core::str::from_utf8(left), core::str::from_utf8(right)) else {
        return false;
    };
    left.chars()
        .flat_map(char::to_uppercase)
        .eq(right.chars().flat_map(char::to_uppercase))
}

/// Resolve a FAT16 path against a canonical cwd and return its root-relative form.
/// A leading slash starts at the volume root; `.` and `..` are resolved before
/// validating ordinary components as UTF-8 FAT names. Valid 8.3 components are
/// uppercased as before, while LFN components retain their supplied display case.
/// Repeated and trailing slashes are ignored, and attempts to move above the root
/// remain at the root.
pub fn normalize_path(
    path: &str,
    cwd: &str,
) -> Result<([u8; MAX_PATH_BYTES], usize), Error<core::convert::Infallible>> {
    if path.len() > MAX_PATH_INPUT_BYTES || cwd.len() > MAX_PATH_BYTES {
        return Err(Error::InvalidPath);
    }

    let mut components = [LongPathComponent::EMPTY; MAX_PATH_COMPONENTS];
    let mut count = 0usize;
    if !path.starts_with('/') && !cwd.is_empty() {
        if cwd.is_empty() || cwd.len() > MAX_PATH_BYTES {
            return Err(Error::InvalidPath);
        }
        for component in cwd.split('/') {
            if count == MAX_PATH_COMPONENTS {
                return Err(Error::InvalidPath);
            }
            components[count] = normalized_path_component(component)?;
            count += 1;
        }
    }

    for component in path.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            count = count.saturating_sub(1);
            continue;
        }
        if count == MAX_PATH_COMPONENTS {
            return Err(Error::InvalidPath);
        }
        components[count] = normalized_path_component(component)?;
        count += 1;
    }

    let mut output = [0u8; MAX_PATH_BYTES];
    if count == 0 {
        return Ok((output, 0));
    }
    let mut canonical_len = 0usize;
    for (index, component) in components[..count].iter().enumerate() {
        let bytes = component.as_slice();
        let next_len = canonical_len
            .checked_add(usize::from(index != 0))
            .and_then(|length| length.checked_add(bytes.len()))
            .ok_or(Error::InvalidPath)?;
        if next_len > MAX_PATH_BYTES {
            return Err(Error::InvalidPath);
        }
        if index != 0 {
            output[canonical_len] = b'/';
            canonical_len += 1;
        }
        output[canonical_len..canonical_len + bytes.len()].copy_from_slice(bytes);
        canonical_len += bytes.len();
    }
    Ok((output, canonical_len))
}

fn normalized_path_component(
    component: &str,
) -> Result<LongPathComponent, Error<core::convert::Infallible>> {
    if !valid_lfn_component(component.as_bytes()) {
        return Err(Error::InvalidPath);
    }
    let uppercase = short_name::<core::convert::Infallible>(component).is_ok();
    let mut normalized = LongPathComponent::EMPTY;
    normalized.len = component.len() as u16;
    for (destination, source) in normalized.bytes.iter_mut().zip(component.bytes()) {
        *destination = if uppercase {
            source.to_ascii_uppercase()
        } else {
            source
        };
    }
    Ok(normalized)
}

fn short_path<E>(path: &str) -> Result<([[u8; 11]; MAX_PATH_COMPONENTS], usize), Error<E>> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PATH_BYTES || !bytes.is_ascii() {
        return Err(Error::InvalidPath);
    }
    let mut components = [[b' '; 11]; MAX_PATH_COMPONENTS];
    let mut count = 0usize;
    for component in path.split('/') {
        if component.is_empty() || count == MAX_PATH_COMPONENTS {
            return Err(Error::InvalidPath);
        }
        components[count] = short_name(component)?;
        count += 1;
    }
    if count == 0 {
        return Err(Error::InvalidPath);
    }
    Ok((components, count))
}

#[derive(Clone, Copy)]
struct LongPathComponent {
    bytes: [u8; MAX_LFN_UTF8_BYTES],
    len: u16,
}

impl LongPathComponent {
    const EMPTY: Self = Self {
        bytes: [0; MAX_LFN_UTF8_BYTES],
        len: 0,
    };

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

fn valid_lfn_character(character: char) -> bool {
    !character.is_control()
        && !matches!(
            character,
            '"' | '*' | '/' | ':' | '<' | '>' | '?' | '\\' | '|'
        )
}

fn lfn_unit_count(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() || bytes.len() > MAX_LFN_UTF8_BYTES {
        return None;
    }
    let name = core::str::from_utf8(bytes).ok()?;
    let count = name.encode_utf16().count();
    (count != 0 && count <= MAX_LFN_CODE_UNITS).then_some(count)
}

fn valid_lfn_component(bytes: &[u8]) -> bool {
    let Some(name) = core::str::from_utf8(bytes).ok() else {
        return false;
    };
    lfn_unit_count(bytes).is_some()
        && name.chars().all(valid_lfn_character)
        && !name.ends_with(' ')
        && !name.ends_with('.')
}

fn long_path<E>(path: &str) -> Result<([LongPathComponent; MAX_PATH_COMPONENTS], usize), Error<E>> {
    if path.is_empty() || path.len() > MAX_PATH_BYTES {
        return Err(Error::InvalidPath);
    }
    let mut components = [LongPathComponent::EMPTY; MAX_PATH_COMPONENTS];
    let mut count = 0usize;
    for component in path.split('/') {
        if component.is_empty()
            || count == MAX_PATH_COMPONENTS
            || !valid_lfn_component(component.as_bytes())
        {
            return Err(Error::InvalidPath);
        }
        components[count].len = component.len() as u16;
        for (destination, source) in components[count].bytes.iter_mut().zip(component.bytes()) {
            *destination = source.to_ascii_uppercase();
        }
        count += 1;
    }
    Ok((components, count))
}

fn normalized_short_name<E>(bytes: &[u8]) -> Result<[u8; 11], Error<E>> {
    if bytes.len() != 11 {
        return Err(Error::InvalidPath);
    }
    let mut name = [b' '; 11];
    let mut base_ended = false;
    let mut base_count = 0usize;
    for index in 0..8 {
        let byte = bytes[index];
        if byte == b' ' {
            base_ended = true;
        } else {
            if base_ended || !is_short_name_character(byte) {
                return Err(Error::InvalidPath);
            }
            name[index] = byte.to_ascii_uppercase();
            base_count += 1;
        }
    }
    if base_count == 0 {
        return Err(Error::InvalidPath);
    }
    let mut extension_ended = false;
    for index in 8..11 {
        let byte = bytes[index];
        if byte == b' ' {
            extension_ended = true;
        } else {
            if extension_ended || !is_short_name_character(byte) {
                return Err(Error::InvalidPath);
            }
            name[index] = byte.to_ascii_uppercase();
        }
    }
    Ok(name)
}

fn format_short_path<'a, E>(
    components: &[[u8; 11]],
    output: &'a mut [u8; MAX_SHORT_PATH_BYTES],
) -> Result<&'a str, Error<E>> {
    if components.is_empty() || components.len() > MAX_PATH_COMPONENTS {
        return Err(Error::InvalidPath);
    }
    let mut written = 0usize;
    for (component_index, component) in components.iter().enumerate() {
        let name = normalized_short_name::<E>(component)?;
        if component_index != 0 {
            output[written] = b'/';
            written += 1;
        }
        let base_end = name[..8].iter().position(|byte| *byte == b' ').unwrap_or(8);
        output[written..written + base_end].copy_from_slice(&name[..base_end]);
        written += base_end;
        let extension_end = name[8..]
            .iter()
            .position(|byte| *byte == b' ')
            .map(|index| index + 8)
            .unwrap_or(11);
        if extension_end != 8 {
            output[written] = b'.';
            written += 1;
            output[written..written + extension_end - 8].copy_from_slice(&name[8..extension_end]);
            written += extension_end - 8;
        }
    }
    core::str::from_utf8(&output[..written]).map_err(|_| Error::InvalidPath)
}

fn matching_directory_entry(
    entry: &[u8],
    wanted: &[u8; 11],
    lba: u32,
    directory_offset: u16,
) -> Option<(u16, u32, u8, u32, u16)> {
    if entry[0] == 0xe5 || entry[11] == 0x0f || entry[11] & 0x08 != 0 {
        return None;
    }
    if &entry[..11] != wanted {
        return None;
    }
    Some((
        read_u16(entry, 26),
        read_u32(entry, 28),
        entry[11],
        lba,
        directory_offset,
    ))
}

fn visible_directory_entry(entry: &[u8]) -> bool {
    entry[0] != 0xe5
        && entry[11] != 0x0f
        && entry[11] & 0x08 == 0
        && &entry[..11] != b".          "
        && &entry[..11] != b"..         "
}

fn directory_entry(entry: &[u8]) -> DirectoryEntry {
    let mut name = [0u8; 11];
    name.copy_from_slice(&entry[..11]);
    DirectoryEntry {
        name,
        attributes: entry[11],
        size: read_u32(entry, 28),
    }
}

fn short_name_checksum(short_name: &[u8]) -> u8 {
    short_name
        .iter()
        .fold(0u8, |sum, byte| sum.rotate_right(1).wrapping_add(*byte))
}

fn append_long_entry(
    entry: &[u8],
    lfn: &mut LfnState,
    cursor: usize,
    output: &mut [LongDirectoryEntry],
    count: &mut usize,
    visible_seen: &mut usize,
) -> bool {
    if entry[11] == 0x0f {
        lfn.push(entry);
        return false;
    }
    let alias: [u8; 11] = match entry[..11].try_into() {
        Ok(alias) => alias,
        Err(_) => {
            lfn.reset();
            return false;
        }
    };
    let decoded = lfn.decode(&alias);
    lfn.reset();
    if !visible_directory_entry(entry) {
        return false;
    }
    if *visible_seen < cursor {
        *visible_seen += 1;
        return false;
    }
    let mut record = LongDirectoryEntry {
        name: [0; MAX_LFN_NAME_BYTES + 1],
        short_name: alias,
        attributes: entry[11],
        size: read_u32(entry, 28),
        has_long_name: 0,
    };
    if let Some((name, len)) = decoded.filter(|(_, len)| *len <= MAX_LFN_NAME_BYTES) {
        record.name[..len].copy_from_slice(&name[..len]);
        record.has_long_name = 1;
    } else {
        format_short_alias(&alias, &mut record.name);
    }
    output[*count] = record;
    *count += 1;
    *visible_seen += 1;
    *count == output.len()
}

fn append_unicode_long_entry(
    entry: &[u8],
    lfn: &mut LfnState,
    cursor: usize,
    output: &mut [UnicodeLongDirectoryEntry],
    count: &mut usize,
    visible_seen: &mut usize,
) -> bool {
    if entry[11] == 0x0f {
        lfn.push(entry);
        return false;
    }
    let alias: [u8; 11] = match entry[..11].try_into() {
        Ok(alias) => alias,
        Err(_) => {
            lfn.reset();
            return false;
        }
    };
    let decoded = lfn.decode(&alias);
    lfn.reset();
    if !visible_directory_entry(entry) {
        return false;
    }
    if *visible_seen < cursor {
        *visible_seen += 1;
        return false;
    }
    let mut record = UnicodeLongDirectoryEntry {
        name: [0; MAX_LFN_UTF8_BYTES + 1],
        short_name: alias,
        attributes: entry[11],
        size: read_u32(entry, 28),
        has_long_name: 0,
    };
    if let Some((name, len)) = decoded {
        record.name[..len].copy_from_slice(&name[..len]);
        record.has_long_name = 1;
    } else {
        format_short_alias(&alias, &mut record.name);
    }
    output[*count] = record;
    *count += 1;
    *visible_seen += 1;
    *count == output.len()
}

fn format_short_alias(alias: &[u8; 11], output: &mut [u8]) {
    let base_len = alias[..8]
        .iter()
        .position(|byte| *byte == b' ')
        .unwrap_or(8);
    let extension_len = alias[8..]
        .iter()
        .position(|byte| *byte == b' ')
        .unwrap_or(3);
    let mut written = 0usize;
    for byte in &alias[..base_len] {
        output[written] = if byte.is_ascii_graphic() { *byte } else { b'?' };
        written += 1;
    }
    if extension_len != 0 {
        output[written] = b'.';
        written += 1;
        for byte in &alias[8..8 + extension_len] {
            output[written] = if byte.is_ascii_graphic() { *byte } else { b'?' };
            written += 1;
        }
    }
}

fn is_short_name_character(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'~')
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

#[cfg(test)]
mod metadata_cache_tests {
    use super::*;
    use std::vec::Vec;

    const DEVICE_SECTORS: u32 = 8;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum TestIoError {
        Read,
        Write,
    }

    struct TestDevice {
        sectors: [[u8; SECTOR_SIZE]; DEVICE_SECTORS as usize],
        reads: Vec<u32>,
        writes: Vec<u32>,
        fail_read_once_lba: Option<u32>,
        fail_write_after_commit_lba: Option<u32>,
        drop_write_once_lba: Option<u32>,
    }

    impl TestDevice {
        fn new() -> Self {
            Self {
                sectors: [[0; SECTOR_SIZE]; DEVICE_SECTORS as usize],
                reads: Vec::new(),
                writes: Vec::new(),
                fail_read_once_lba: None,
                fail_write_after_commit_lba: None,
                drop_write_once_lba: None,
            }
        }
    }

    impl SectorDevice for TestDevice {
        type Error = TestIoError;

        fn sector_count(&self) -> u32 {
            DEVICE_SECTORS
        }

        fn read_sector(
            &mut self,
            lba: u32,
            sector: &mut [u8; SECTOR_SIZE],
        ) -> Result<(), Self::Error> {
            self.reads.push(lba);
            if self.fail_read_once_lba == Some(lba) {
                self.fail_read_once_lba = None;
                return Err(TestIoError::Read);
            }
            *sector = self.sectors[lba as usize];
            Ok(())
        }

        fn write_sector(
            &mut self,
            lba: u32,
            sector: &[u8; SECTOR_SIZE],
        ) -> Result<(), Self::Error> {
            self.writes.push(lba);
            if self.drop_write_once_lba == Some(lba) {
                self.drop_write_once_lba = None;
                return Ok(());
            }
            self.sectors[lba as usize] = *sector;
            if self.fail_write_after_commit_lba == Some(lba) {
                self.fail_write_after_commit_lba = None;
                return Err(TestIoError::Write);
            }
            Ok(())
        }

        fn flush(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    fn test_volume() -> Volume {
        Volume {
            device_sectors: DEVICE_SECTORS,
            volume_start: 0,
            partition_sectors: DEVICE_SECTORS,
            total_sectors: DEVICE_SECTORS,
            sectors_per_cluster: 1,
            sectors_per_fat: 1,
            fat_count: 1,
            root_entries: 0,
            fat_start: 0,
            root_start: 1,
            root_dir_sectors: 1,
            data_start: 2,
            cluster_count: DEVICE_SECTORS - 3,
            metadata_cache: RefCell::new(MetadataCache::EMPTY),
        }
    }

    fn metadata_read(
        volume: &Volume,
        device: &mut TestDevice,
        lba: u32,
    ) -> Result<[u8; SECTOR_SIZE], Error<TestIoError>> {
        let mut sector = [0; SECTOR_SIZE];
        volume.read_checked(device, lba, &mut sector)?;
        Ok(sector)
    }

    #[test]
    fn cache_hits_and_round_robin_eviction_stay_within_the_fixed_capacity() {
        let volume = test_volume();
        let mut device = TestDevice::new();

        for lba in 1..=MAX_METADATA_CACHE_SECTORS as u32 {
            device.sectors[lba as usize] = [lba as u8; SECTOR_SIZE];
            assert_eq!(
                metadata_read(&volume, &mut device, lba),
                Ok([lba as u8; SECTOR_SIZE])
            );
        }
        assert_eq!(device.reads.len(), MAX_METADATA_CACHE_SECTORS);

        assert_eq!(metadata_read(&volume, &mut device, 2), Ok([2; SECTOR_SIZE]));
        assert_eq!(device.reads.len(), MAX_METADATA_CACHE_SECTORS);

        device.sectors[5] = [5; SECTOR_SIZE];
        assert_eq!(metadata_read(&volume, &mut device, 5), Ok([5; SECTOR_SIZE]));
        assert_eq!(device.reads.len(), MAX_METADATA_CACHE_SECTORS + 1);
        assert_eq!(metadata_read(&volume, &mut device, 1), Ok([1; SECTOR_SIZE]));
        assert_eq!(device.reads.len(), MAX_METADATA_CACHE_SECTORS + 2);
        assert_eq!(metadata_read(&volume, &mut device, 3), Ok([3; SECTOR_SIZE]));
        assert_eq!(device.reads.len(), MAX_METADATA_CACHE_SECTORS + 2);
    }

    #[test]
    fn failed_metadata_reads_are_not_cached_and_are_retried() {
        let volume = test_volume();
        let mut device = TestDevice::new();
        device.sectors[6] = [0x6a; SECTOR_SIZE];
        device.fail_read_once_lba = Some(6);

        assert_eq!(
            metadata_read(&volume, &mut device, 6),
            Err(Error::Device(TestIoError::Read))
        );
        assert_eq!(
            metadata_read(&volume, &mut device, 6),
            Ok([0x6a; SECTOR_SIZE])
        );
        assert_eq!(device.reads, [6, 6]);
    }

    #[test]
    fn single_and_batched_writes_invalidate_only_their_metadata_ranges() {
        let volume = test_volume();
        let mut device = TestDevice::new();
        for lba in 1..=4 {
            device.sectors[lba as usize] = [lba as u8; SECTOR_SIZE];
            let _ = metadata_read(&volume, &mut device, lba).unwrap();
        }

        volume
            .write_checked(&mut device, 1, &[0xa1; SECTOR_SIZE])
            .unwrap();
        let mut batch = [0u8; SECTOR_SIZE * 2];
        batch[..SECTOR_SIZE].fill(0xa2);
        batch[SECTOR_SIZE..].fill(0xa3);
        volume
            .write_checked_sectors(&mut device, 2, &batch)
            .unwrap();

        assert_eq!(
            metadata_read(&volume, &mut device, 1),
            Ok([0xa1; SECTOR_SIZE])
        );
        assert_eq!(
            metadata_read(&volume, &mut device, 2),
            Ok([0xa2; SECTOR_SIZE])
        );
        assert_eq!(
            metadata_read(&volume, &mut device, 3),
            Ok([0xa3; SECTOR_SIZE])
        );
        assert_eq!(metadata_read(&volume, &mut device, 4), Ok([4; SECTOR_SIZE]));
        assert_eq!(device.reads, [1, 2, 3, 4, 1, 2, 3, 1, 2, 3]);
    }

    #[test]
    fn a_write_error_after_device_commit_still_invalidates_the_cached_sector() {
        let volume = test_volume();
        let mut device = TestDevice::new();
        device.sectors[5] = [0x15; SECTOR_SIZE];
        assert_eq!(
            metadata_read(&volume, &mut device, 5),
            Ok([0x15; SECTOR_SIZE])
        );
        device.fail_write_after_commit_lba = Some(5);

        assert_eq!(
            volume.write_checked(&mut device, 5, &[0x55; SECTOR_SIZE]),
            Err(Error::DeviceWrite(TestIoError::Write))
        );
        assert_eq!(
            metadata_read(&volume, &mut device, 5),
            Ok([0x55; SECTOR_SIZE])
        );
        assert_eq!(device.reads, [5, 5]);
    }

    #[test]
    fn acknowledged_silent_drops_fail_single_and_batched_write_verification() {
        let volume = test_volume();
        let mut device = TestDevice::new();
        device.sectors[5] = [0x15; SECTOR_SIZE];
        device.drop_write_once_lba = Some(5);
        assert_eq!(
            volume.write_checked(&mut device, 5, &[0x55; SECTOR_SIZE]),
            Err(Error::WriteVerificationFailed)
        );
        assert_eq!(device.sectors[5], [0x15; SECTOR_SIZE]);

        device.sectors[6] = [0x16; SECTOR_SIZE];
        device.sectors[7] = [0x17; SECTOR_SIZE];
        device.drop_write_once_lba = Some(7);
        let mut batch = [0u8; SECTOR_SIZE * 2];
        batch[..SECTOR_SIZE].fill(0x66);
        batch[SECTOR_SIZE..].fill(0x77);
        assert_eq!(
            volume.write_checked_sectors(&mut device, 6, &batch),
            Err(Error::WriteVerificationFailed)
        );
        assert_eq!(device.sectors[6], [0x66; SECTOR_SIZE]);
        assert_eq!(device.sectors[7], [0x17; SECTOR_SIZE]);
    }

    #[test]
    fn single_and_batched_file_data_reads_bypass_metadata_cache() {
        let volume = test_volume();
        let mut device = TestDevice::new();
        device.sectors[7] = [0x17; SECTOR_SIZE];
        assert_eq!(
            metadata_read(&volume, &mut device, 7),
            Ok([0x17; SECTOR_SIZE])
        );

        device.sectors[7] = [0x77; SECTOR_SIZE];
        let mut single = [0; SECTOR_SIZE];
        volume
            .read_data_checked(&mut device, 7, &mut single)
            .unwrap();
        assert_eq!(single, [0x77; SECTOR_SIZE]);

        let mut batch = [0; SECTOR_SIZE];
        volume
            .read_checked_sectors(&mut device, 7, &mut batch)
            .unwrap();
        assert_eq!(batch, [0x77; SECTOR_SIZE]);
        assert_eq!(device.reads, [7, 7, 7]);
    }
}
