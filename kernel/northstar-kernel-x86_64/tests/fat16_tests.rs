#![allow(unused_attributes)]

#[path = "../src/fat16.rs"]
mod fat16;
#[path = "../src/file_abi.rs"]
mod file_abi;

use fat16::{
    Error, LongName, SectorCache, SectorDevice, Volume, MAX_FILE_BYTES, MAX_TRANSFER_SECTORS,
    MAX_WRITE_BYTES, SECTOR_SIZE,
};
use std::collections::BTreeMap;

const DEVICE_SECTORS: u32 = 5_000;
const TOTAL_SECTORS: u16 = 5_000;
const FAT_START: u32 = 1;
const FAT_SECTORS: u16 = 20;
const ROOT_START: u32 = 41;
const DATA_START: u32 = 73;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DeviceError {
    Io,
    OutOfRange,
}

struct MemoryDisk {
    sectors: BTreeMap<u32, [u8; SECTOR_SIZE]>,
    count: u32,
    fail_lba: Option<u32>,
    fail_write_lba: Option<u32>,
    fail_write_once_lba: Option<u32>,
    fail_write_from_nth_lba: Option<(u32, usize)>,
    flush_count: usize,
    fail_flush_once: bool,
    fail_flush_from_nth: Option<usize>,
    write_counts: BTreeMap<u32, usize>,
    requests: Vec<u32>,
    read_ranges: Vec<(u32, usize)>,
    writes: Vec<u32>,
    write_ranges: Vec<(u32, usize)>,
}

impl MemoryDisk {
    fn new() -> Self {
        let mut disk = Self {
            sectors: BTreeMap::new(),
            count: DEVICE_SECTORS,
            fail_lba: None,
            fail_write_lba: None,
            fail_write_once_lba: None,
            fail_write_from_nth_lba: None,
            flush_count: 0,
            fail_flush_once: false,
            fail_flush_from_nth: None,
            write_counts: BTreeMap::new(),
            requests: Vec::new(),
            read_ranges: Vec::new(),
            writes: Vec::new(),
            write_ranges: Vec::new(),
        };
        let mut boot = [0u8; SECTOR_SIZE];
        boot[0..3].copy_from_slice(&[0xeb, 0x3c, 0x90]);
        put_u16(&mut boot, 11, 512);
        boot[13] = 1;
        put_u16(&mut boot, 14, 1);
        boot[16] = 2;
        put_u16(&mut boot, 17, 512);
        put_u16(&mut boot, 19, TOTAL_SECTORS);
        boot[21] = 0xf8;
        put_u16(&mut boot, 22, FAT_SECTORS);
        put_u32(&mut boot, 28, 0);
        put_u32(&mut boot, 32, 0);
        boot[510] = 0x55;
        boot[511] = 0xaa;
        disk.sectors.insert(0, boot);
        disk.set_fat_entry(0, 0xfff8);
        disk.set_fat_entry(1, 0xffff);
        disk.set_fat_entry(2, 3);
        disk.set_fat_entry(3, 0xffff);
        disk.set_root_entry(b"INIT    ELF", 0x20, 2, 600);

        let mut first_data = [0u8; SECTOR_SIZE];
        for (index, byte) in first_data.iter_mut().enumerate() {
            *byte = index.wrapping_mul(17) as u8;
        }
        disk.sectors.insert(DATA_START, first_data);
        let mut second_data = [0u8; SECTOR_SIZE];
        for (index, byte) in second_data.iter_mut().enumerate() {
            *byte = (index + SECTOR_SIZE).wrapping_mul(17) as u8;
        }
        disk.sectors.insert(DATA_START + 1, second_data);
        disk
    }

    fn boot_mut(&mut self) -> &mut [u8; SECTOR_SIZE] {
        self.sectors.entry(0).or_insert([0; SECTOR_SIZE])
    }

    fn set_root_entry(&mut self, name: &[u8; 11], attributes: u8, cluster: u16, size: u32) {
        self.set_root_entry_at(0, name, attributes, cluster, size);
    }

    fn set_root_entry_at(
        &mut self,
        slot: usize,
        name: &[u8; 11],
        attributes: u8,
        cluster: u16,
        size: u32,
    ) {
        let lba = ROOT_START + (slot * 32 / SECTOR_SIZE) as u32;
        let sector = self.sectors.entry(lba).or_insert([0; SECTOR_SIZE]);
        let offset = slot * 32 % SECTOR_SIZE;
        sector[offset..offset + 32].fill(0);
        sector[offset..offset + 11].copy_from_slice(name);
        sector[offset + 11] = attributes;
        put_u16(sector, offset + 26, cluster);
        put_u32(sector, offset + 28, size);
    }

    fn set_fat_entry(&mut self, cluster: u16, value: u16) {
        self.set_fat_entry_copy(0, cluster, value);
        self.set_fat_entry_copy(1, cluster, value);
    }

    fn set_fat_entry_copy(&mut self, copy: u32, cluster: u16, value: u16) {
        let offset = u32::from(cluster) * 2;
        let lba = FAT_START + copy * u32::from(FAT_SECTORS) + offset / SECTOR_SIZE as u32;
        let byte = (offset % SECTOR_SIZE as u32) as usize;
        let sector = self.sectors.entry(lba).or_insert([0; SECTOR_SIZE]);
        put_u16(sector, byte, value);
    }

    fn clear_requests(&mut self) {
        self.requests.clear();
        self.read_ranges.clear();
        self.writes.clear();
        self.write_ranges.clear();
        self.flush_count = 0;
        self.write_counts.clear();
    }

    fn fat_value(&self, copy: u32, cluster: u16) -> u16 {
        let byte_offset = u32::from(cluster) * 2;
        let lba = FAT_START + copy * u32::from(FAT_SECTORS) + byte_offset / 512;
        let offset = (byte_offset % 512) as usize;
        let sector = self.sectors.get(&lba).copied().unwrap_or([0; SECTOR_SIZE]);
        u16::from_le_bytes([sector[offset], sector[offset + 1]])
    }
}

impl SectorDevice for MemoryDisk {
    type Error = DeviceError;

    fn sector_count(&self) -> u32 {
        self.count
    }

    fn invalid_transfer_error(&mut self) -> Self::Error {
        DeviceError::OutOfRange
    }

    fn read_sectors(&mut self, lba: u32, sectors: &mut [u8]) -> Result<(), Self::Error> {
        assert!(!sectors.is_empty());
        assert_eq!(sectors.len() % SECTOR_SIZE, 0);
        assert!(sectors.len() / SECTOR_SIZE <= fat16::MAX_TRANSFER_SECTORS);
        self.read_ranges.push((lba, sectors.len() / SECTOR_SIZE));
        for (index, sector) in sectors.chunks_exact_mut(SECTOR_SIZE).enumerate() {
            self.read_sector(lba + index as u32, sector.try_into().unwrap())?;
        }
        Ok(())
    }

    fn write_sectors_deferred(&mut self, lba: u32, sectors: &[u8]) -> Result<(), Self::Error> {
        assert!(!sectors.is_empty());
        assert_eq!(sectors.len() % SECTOR_SIZE, 0);
        assert!(sectors.len() / SECTOR_SIZE <= fat16::MAX_TRANSFER_SECTORS);
        self.write_ranges.push((lba, sectors.len() / SECTOR_SIZE));
        for (index, sector) in sectors.chunks_exact(SECTOR_SIZE).enumerate() {
            self.write_record(lba + index as u32, sector.try_into().unwrap())?;
        }
        Ok(())
    }

    fn read_sector(&mut self, lba: u32, sector: &mut [u8; SECTOR_SIZE]) -> Result<(), Self::Error> {
        self.requests.push(lba);
        if lba >= self.count {
            return Err(DeviceError::OutOfRange);
        }
        if self.fail_lba == Some(lba) {
            return Err(DeviceError::Io);
        }
        *sector = self.sectors.get(&lba).copied().unwrap_or([0; SECTOR_SIZE]);
        Ok(())
    }

    fn write_sector(&mut self, lba: u32, sector: &[u8; SECTOR_SIZE]) -> Result<(), Self::Error> {
        self.write_record(lba, sector)?;
        self.flush()
    }

    fn write_sector_deferred(
        &mut self,
        lba: u32,
        sector: &[u8; SECTOR_SIZE],
    ) -> Result<(), Self::Error> {
        self.write_record(lba, sector)
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        self.flush_count += 1;
        if self.fail_flush_once {
            self.fail_flush_once = false;
            return Err(DeviceError::Io);
        }
        if self
            .fail_flush_from_nth
            .is_some_and(|first| self.flush_count >= first)
        {
            return Err(DeviceError::Io);
        }
        Ok(())
    }
}

impl MemoryDisk {
    fn write_record(&mut self, lba: u32, sector: &[u8; SECTOR_SIZE]) -> Result<(), DeviceError> {
        self.writes.push(lba);
        let attempt = self.write_counts.entry(lba).or_default();
        *attempt += 1;
        let attempt = *attempt;
        if lba >= self.count {
            return Err(DeviceError::OutOfRange);
        }
        if self
            .fail_write_from_nth_lba
            .is_some_and(|(failed_lba, first_attempt)| {
                lba == failed_lba && attempt >= first_attempt
            })
        {
            return Err(DeviceError::Io);
        }
        if self.fail_write_once_lba == Some(lba) {
            self.fail_write_once_lba = None;
            return Err(DeviceError::Io);
        }
        if self.fail_write_lba == Some(lba) {
            return Err(DeviceError::Io);
        }
        self.sectors.insert(lba, *sector);
        Ok(())
    }
}

fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn mounted(disk: &mut MemoryDisk) -> Volume {
    Volume::mount(disk).expect("fixture is a valid FAT16 volume")
}

#[test]
fn supports_lfn_create_list_open_delete_and_nested_cold_mount() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let long_file = "Northstar Long Filename.txt";
    assert_eq!(volume.create_file(&mut disk, long_file).unwrap().len(), 0);
    let mut names = [LongName::empty(); 8];
    let count = volume.list_root_long_names(&mut disk, &mut names).unwrap();
    assert!(names[..count]
        .iter()
        .any(|name| name.as_bytes() == long_file.as_bytes()));
    assert!(volume.open_file(&mut disk, long_file).is_ok());
    assert!(volume.delete_file(&mut disk, long_file, Some(&mut [0u8; 512])).is_ok());
    assert!(volume.open_file(&mut disk, long_file).is_err());

    let mut scratch = [0u8; 512];
    volume.create_directory(&mut disk, "Long Parent Directory", Some(&mut scratch)).unwrap();
    volume.create_directory(&mut disk, "Long Parent Directory/Second Layer", Some(&mut scratch)).unwrap();
    volume.create_file(
        &mut disk,
        "Long Parent Directory/Second Layer/Deep Long File.bin",
    )
    .unwrap();
    let mut nested = [LongName::empty(); 8];
    let nested_count = volume
        .list_directory_long_names(&mut disk, "Long Parent Directory/Second Layer", &mut nested)
        .unwrap();
    assert!(nested[..nested_count]
        .iter()
        .any(|name| name.as_bytes() == b"Deep Long File.bin"));
    volume
        .delete_file(
            &mut disk,
            "Long Parent Directory/Second Layer/Deep Long File.bin",
            Some(&mut scratch),
        )
        .expect("delete nested long file");
    assert_eq!(
        volume.open_file(
            &mut disk,
            "Long Parent Directory/Second Layer/Deep Long File.bin",
        ),
        Err(Error::FileNotFound)
    );
    volume
        .create_file(
            &mut disk,
            "Long Parent Directory/Second Layer/Reused Long Filename.bin",
        )
        .expect("reuse deleted nested LFN slots");
    let mut reused = [LongName::empty(); 8];
    let reused_count = volume
        .list_directory_long_names(&mut disk, "Long Parent Directory/Second Layer", &mut reused)
        .unwrap();
    assert!(reused[..reused_count]
        .iter()
        .any(|name| name.as_bytes() == b"Reused Long Filename.bin"));
    let remounted = mounted(&mut disk);
    assert_eq!(
        remounted.open_file(
            &mut disk,
            "Long Parent Directory/Second Layer/Deep Long File.bin",
        ),
        Err(Error::FileNotFound)
    );
    assert!(remounted
        .open_file(
            &mut disk,
            "Long Parent Directory/Second Layer/Reused Long Filename.bin",
        )
        .is_ok());
}

#[test]
fn moves_lfn_file_across_parent_directories_without_reallocating_chain() {
    let mut disk = MemoryDisk::new();
    let mut cache = SectorCache::new();
    let mut volume = Volume::mount_cached(&mut disk, &mut cache).expect("mount");
    let mut scratch = [0u8; 512];
    volume
        .create_directory(&mut disk, "SUBDIR", &mut scratch)
        .expect("create source parent");
    volume
        .create_directory(&mut disk, "OTHER", &mut scratch)
        .expect("create destination parent");
    let old_path = "SUBDIR/Northstar Cross Parent Source.txt";
    let new_path = "OTHER/Northstar Cross Parent Arrived.txt";
    let mut file = volume.create_file(&mut disk, old_path).expect("create LFN source");
    let payload = b"LFN cross parent move payload";
    assert_eq!(volume.write_file_at(&mut disk, &mut file, 0, payload), Ok(payload.len()));
    let original_cluster = file.start_cluster();

    volume
        .rename_file(&mut disk, old_path, new_path)
        .expect("move LFN across parent directories");
    assert_eq!(volume.open_file(&mut disk, old_path), Err(Error::FileNotFound));
    let moved = volume.open_file(&mut disk, new_path).expect("open moved LFN");
    assert_eq!(moved.start_cluster(), original_cluster);
    let mut output = [0xa5; 64];
    assert_eq!(volume.read_file_at(&mut disk, moved, 0, &mut output), Ok(payload.len()));
    assert_eq!(&output[..payload.len()], payload);
    let mut names = [LongName::empty(); 8];
    let count = volume
        .list_directory_long_names(&mut disk, "OTHER", &mut names)
        .expect("list destination LFN entries");
    assert!(names[..count]
        .iter()
        .any(|name| name.as_bytes() == b"Northstar Cross Parent Arrived.txt"));
    let remounted = mounted(&mut disk);
    assert!(remounted.open_file(&mut disk, new_path).is_ok());
}

#[test]
fn renames_lfn_files_and_directories_within_one_parent() {
    let mut disk = MemoryDisk::new();
    let mut cache = SectorCache::new();
    let mut volume = Volume::mount_cached(&mut disk, &mut cache).expect("mount");
    let mut scratch = [0u8; 512];
    let old_file = "Long Source Filename.txt";
    let new_file = "Long Renamed Filename.txt";
    let mut file = volume.create_file(&mut disk, old_file).expect("create LFN file");
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, b"same parent LFN rename"),
        Ok(22)
    );
    volume
        .rename_file(&mut disk, old_file, new_file)
        .expect("rename LFN file in place");
    assert_eq!(volume.open_file(&mut disk, old_file), Err(Error::FileNotFound));
    let renamed = volume.open_file(&mut disk, new_file).expect("open renamed LFN file");
    let mut output = [0xa5; 32];
    assert_eq!(volume.read_file_at(&mut disk, renamed, 0, &mut output), Ok(22));
    assert_eq!(&output[..22], b"same parent LFN rename");

    volume
        .create_directory(&mut disk, "Long Source Directory", &mut scratch)
        .expect("create LFN directory");
    volume
        .create_file(&mut disk, "Long Source Directory/CHILD.TXT")
        .expect("create directory child");
    volume
        .rename_file(
            &mut disk,
            "Long Source Directory",
            "Long Renamed Directory",
        )
        .expect("rename LFN directory in place");
    assert_eq!(
        volume.open_file(&mut disk, "Long Source Directory/CHILD.TXT"),
        Err(Error::FileNotFound)
    );
    assert!(volume
        .open_file(&mut disk, "Long Renamed Directory/CHILD.TXT")
        .is_ok());
    let remounted = mounted(&mut disk);
    assert!(remounted.open_file(&mut disk, new_file).is_ok());
    assert!(remounted
        .open_file(&mut disk, "Long Renamed Directory/CHILD.TXT")
        .is_ok());
}

#[test]
fn reads_a_root_8_3_file_across_clusters_and_preserves_exact_bytes() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.clear_requests();
    let mut output = [0xa5; 700];
    let length = volume
        .read_file(&mut disk, "init.elf", &mut output)
        .unwrap();

    assert_eq!(length, 600);
    for index in 0..length {
        assert_eq!(output[index], index.wrapping_mul(17) as u8);
    }
    assert!(output[length..].iter().all(|byte| *byte == 0xa5));
    assert!(disk.requests.contains(&ROOT_START));
    assert!(disk.requests.contains(&FAT_START));
    assert!(disk.requests.contains(&DATA_START));
    assert!(disk.requests.contains(&(DATA_START + 1)));
    assert!(disk.requests.iter().all(|lba| *lba < disk.count));
}

#[test]
fn opens_a_file_and_reads_bounded_ranges_across_sector_and_cluster_boundaries() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let file = volume.open_file(&mut disk, "init.elf").unwrap();
    assert_eq!(file.len(), 600);

    let mut output = [0xa5; 530];
    assert_eq!(
        volume.read_file_at(&mut disk, file, 250, &mut output),
        Ok(350)
    );
    for (index, byte) in output[..350].iter().enumerate() {
        assert_eq!(*byte, (index + 250).wrapping_mul(17) as u8);
    }
    assert!(output[350..].iter().all(|byte| *byte == 0xa5));

    let mut eof = [0xa5; 4];
    assert_eq!(volume.read_file_at(&mut disk, file, 600, &mut eof), Ok(0));
    assert_eq!(volume.read_file_at(&mut disk, file, 700, &mut eof), Ok(0));
    assert_eq!(eof, [0xa5; 4]);
}

#[test]
fn lists_only_regular_short_names_and_rejects_a_full_output_buffer() {
    let mut disk = MemoryDisk::new();
    disk.set_root_entry_at(1, b"CHILD   ELF", 0x20, 4, 128);
    disk.set_root_entry_at(2, b"SUBDIR     ", 0x10, 5, 0);
    disk.set_root_entry_at(3, b"VOLUME     ", 0x08, 0, 0);
    disk.set_root_entry_at(4, b"LONGNA~1TXT", 0x0f, 0, 0);
    disk.set_root_entry_at(5, b"DELETED TXT", 0x20, 6, 12);
    disk.sectors.get_mut(&ROOT_START).unwrap()[5 * 32] = 0xe5;
    let volume = mounted(&mut disk);

    let mut names = [[0xa5; 11]; 3];
    assert_eq!(volume.list_root_files(&mut disk, &mut names), Ok(2));
    assert_eq!(&names[0], b"INIT    ELF");
    assert_eq!(&names[1], b"CHILD   ELF");
    assert_eq!(names[2], [0xa5; 11]);

    let mut too_small = [[0; 11]; 1];
    assert_eq!(
        volume.list_root_files(&mut disk, &mut too_small),
        Err(Error::RootDirectoryTooLarge)
    );
}

#[test]
fn open_validates_the_complete_chain_and_empty_files_read_as_eof() {
    let mut disk = MemoryDisk::new();
    disk.set_fat_entry(2, 0);
    let volume = mounted(&mut disk);
    assert_eq!(
        volume.open_file(&mut disk, "INIT.ELF"),
        Err(Error::FreeCluster)
    );

    let mut disk = MemoryDisk::new();
    disk.set_root_entry(b"EMPTY   TXT", 0x20, 0, 0);
    let volume = mounted(&mut disk);
    let file = volume.open_file(&mut disk, "EMPTY.TXT").unwrap();
    assert!(file.is_empty());
    let mut output = [0xa5; 1];
    assert_eq!(volume.read_file_at(&mut disk, file, 0, &mut output), Ok(0));
    assert_eq!(output, [0xa5]);
}

#[test]
fn rejects_invalid_paths_before_scanning_the_root_directory() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.clear_requests();
    let mut output = [0u8; 700];
    for path in [
        "../INIT.ELF",
        "INIT//ELF/TOO.TXT",
        "",
        ".ELF",
        "INIT.",
    ] {
        assert_eq!(
            volume.read_file(&mut disk, path, &mut output),
            Err(Error::InvalidPath),
            "path={path}"
        );
    }
    assert!(
        disk.requests.is_empty(),
        "bad paths must cause no disk reads"
    );
}

#[test]
fn supports_one_level_subdirectory_file_lifecycle() {
    let mut disk = MemoryDisk::new();
    let mut cache = SectorCache::new();
    let mut volume = Volume::mount_cached(&mut disk, &mut cache).expect("mount");
    let mut scratch = [0u8; 512];
    volume
        .create_directory(&mut disk, "SUBDIR", &mut scratch)
        .expect("create subdirectory");
    let mut file = volume
        .create_file(&mut disk, "SUBDIR/INNER.TXT")
        .expect("create child file");
    let payload = b"subdirectory payload";
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, payload),
        Ok(payload.len())
    );
    let opened = volume
        .open_file(&mut disk, "SUBDIR/INNER.TXT")
        .expect("open child file");
    let mut output = [0u8; 32];
    assert_eq!(
        volume.read_file_at(&mut disk, opened, 0, &mut output),
        Ok(payload.len())
    );
    assert_eq!(&output[..payload.len()], payload);
    volume
        .rename_file(&mut disk, "SUBDIR/INNER.TXT", "SUBDIR/RENAMED.TXT")
        .expect("rename child file");
    assert_eq!(
        volume.open_file(&mut disk, "SUBDIR/INNER.TXT"),
        Err(Error::FileNotFound)
    );
    volume
        .delete_file(&mut disk, "SUBDIR/RENAMED.TXT", &mut scratch)
        .expect("delete child file");
    assert_eq!(
        volume.open_file(&mut disk, "SUBDIR/RENAMED.TXT"),
        Err(Error::FileNotFound)
    );
}

#[test]
fn supports_two_level_subdirectory_file_lifecycle() {
    let mut disk = MemoryDisk::new();
    let mut cache = SectorCache::new();
    let mut volume = Volume::mount_cached(&mut disk, &mut cache).expect("mount");
    let mut scratch = [0u8; 512];
    volume
        .create_directory(&mut disk, "SUBDIR", &mut scratch)
        .expect("create first directory");
    volume
        .create_directory(&mut disk, "SUBDIR/SUB2", &mut scratch)
        .expect("create nested directory");
    assert_eq!(
        volume.create_directory(&mut disk, "SUBDIR/SUB2", &mut scratch),
        Err(Error::FileExists)
    );
    assert_eq!(
        volume.create_file(&mut disk, "MISSING/SUB2/FILE.TXT"),
        Err(Error::FileNotFound)
    );

    let mut file = volume
        .create_file(&mut disk, "SUBDIR/SUB2/FILE.TXT")
        .expect("create nested file");
    let payload = b"two-level subdirectory payload";
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, payload),
        Ok(payload.len())
    );
    let opened = volume
        .open_file(&mut disk, "SUBDIR/SUB2/FILE.TXT")
        .expect("open nested file");
    let mut output = [0u8; 64];
    assert_eq!(
        volume.read_file_at(&mut disk, opened, 0, &mut output),
        Ok(payload.len())
    );
    assert_eq!(&output[..payload.len()], payload);
    volume
        .rename_file(
            &mut disk,
            "SUBDIR/SUB2/FILE.TXT",
            "SUBDIR/SUB2/RENAMED.TXT",
        )
        .expect("rename nested file");
    assert_eq!(
        volume.open_file(&mut disk, "SUBDIR/SUB2/FILE.TXT"),
        Err(Error::FileNotFound)
    );
    volume
        .delete_file(&mut disk, "SUBDIR/SUB2/RENAMED.TXT", &mut scratch)
        .expect("delete nested file");
    assert_eq!(
        volume.open_file(&mut disk, "SUBDIR/SUB2/RENAMED.TXT"),
        Err(Error::FileNotFound)
    );
}

#[test]
fn renames_nonempty_nested_directory_without_moving_its_subtree() {
    let mut disk = MemoryDisk::new();
    let mut cache = SectorCache::new();
    let mut volume = Volume::mount_cached(&mut disk, &mut cache).expect("mount");
    let mut scratch = [0u8; 512];
    volume
        .create_directory(&mut disk, "SUBDIR", &mut scratch)
        .expect("create parent directory");
    volume
        .create_directory(&mut disk, "SUBDIR/SUB2", &mut scratch)
        .expect("create child directory");
    let mut file = volume
        .create_file(&mut disk, "SUBDIR/SUB2/CHILD.TXT")
        .expect("create nested child");
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, b"directory rename payload"),
        Ok(24)
    );

    volume
        .rename_file(&mut disk, "SUBDIR/SUB2", "SUBDIR/RENAMED")
        .expect("rename non-empty directory");
    assert_eq!(
        volume.open_file(&mut disk, "SUBDIR/SUB2/CHILD.TXT"),
        Err(Error::FileNotFound)
    );
    let reopened = volume
        .open_file(&mut disk, "SUBDIR/RENAMED/CHILD.TXT")
        .expect("child remains under renamed directory");
    let mut output = [0xa5; 32];
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 0, &mut output),
        Ok(24)
    );
    assert_eq!(&output[..24], b"directory rename payload");

    volume
        .create_directory(&mut disk, "SUBDIR/TARGET", &mut scratch)
        .expect("create rename target");
    assert_eq!(
        volume.rename_file(&mut disk, "SUBDIR/RENAMED", "SUBDIR/TARGET"),
        Err(Error::FileExists)
    );
    volume
        .create_directory(&mut disk, "OTHER", &mut scratch)
        .expect("create second parent");
    volume
        .rename_file(&mut disk, "SUBDIR/RENAMED", "OTHER/MOVED")
        .expect("move non-empty directory across parents");
    assert_eq!(
        volume.open_file(&mut disk, "SUBDIR/RENAMED/CHILD.TXT"),
        Err(Error::FileNotFound)
    );
    assert!(volume
        .open_file(&mut disk, "OTHER/MOVED/CHILD.TXT")
        .is_ok());
}

#[test]
fn moves_a_file_across_parent_directories_without_reallocating_its_chain() {
    let mut disk = MemoryDisk::new();
    let mut cache = SectorCache::new();
    let mut volume = Volume::mount_cached(&mut disk, &mut cache).expect("mount");
    let mut scratch = [0u8; 512];
    volume
        .create_directory(&mut disk, "SUBDIR", &mut scratch)
        .expect("create source parent");
    volume
        .create_directory(&mut disk, "OTHER", &mut scratch)
        .expect("create destination parent");
    let mut file = volume
        .create_file(&mut disk, "SUBDIR/MOVED.TXT")
        .expect("create source file");
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, b"cross parent move payload"),
        Ok(25)
    );
    let original_cluster = file.start_cluster();

    volume
        .rename_file(&mut disk, "SUBDIR/MOVED.TXT", "OTHER/ARRIVED.TXT")
        .expect("move file across parent directories");
    assert_eq!(
        volume.open_file(&mut disk, "SUBDIR/MOVED.TXT"),
        Err(Error::FileNotFound)
    );
    let reopened = volume
        .open_file(&mut disk, "OTHER/ARRIVED.TXT")
        .expect("open moved file");
    assert_eq!(reopened.start_cluster(), original_cluster);
    let mut output = [0xa5; 32];
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 0, &mut output),
        Ok(25)
    );
    assert_eq!(&output[..25], b"cross parent move payload");

    volume
        .create_directory(&mut disk, "SUBDIR/DIR", &mut scratch)
        .expect("create directory source");
    volume
        .rename_file(&mut disk, "SUBDIR/DIR", "OTHER/DIR")
        .expect("move directory across parents");
    assert_eq!(
        volume.open_file(&mut disk, "SUBDIR/DIR"),
        Err(Error::FileNotFound)
    );
    assert!(volume.open_file(&mut disk, "OTHER/DIR").is_err());
}

#[test]
fn moves_a_nested_directory_across_parents_and_updates_dotdot() {
    let mut disk = MemoryDisk::new();
    let mut cache = SectorCache::new();
    let mut volume = Volume::mount_cached(&mut disk, &mut cache).expect("mount");
    let mut scratch = [0u8; 512];
    volume
        .create_directory(&mut disk, "SOURCE", &mut scratch)
        .expect("create source parent");
    volume
        .create_directory(&mut disk, "TARGET", &mut scratch)
        .expect("create target parent");
    volume
        .create_directory(&mut disk, "SOURCE/Nested Directory", &mut scratch)
        .expect("create nested directory");
    volume
        .create_directory(&mut disk, "SOURCE/Nested Directory/INNER", &mut scratch)
        .expect("create nested descendant");
    let mut file = volume
        .create_file(&mut disk, "SOURCE/Nested Directory/INNER/PAYLOAD.TXT")
        .expect("create descendant file");
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, b"directory move payload"),
        Ok(22)
    );
    let moved_cluster = volume
        .open_file(&mut disk, "SOURCE/Nested Directory/INNER/PAYLOAD.TXT")
        .expect("open descendant")
        .start_cluster();
    assert!(
        volume
            .rename_file(
                &mut disk,
                "SOURCE/Nested Directory",
                "TARGET/Moved Nested Directory",
            )
            .is_ok()
    );
    assert_eq!(
        volume.open_file(&mut disk, "SOURCE/Nested Directory/INNER/PAYLOAD.TXT"),
        Err(Error::FileNotFound)
    );
    let reopened = volume
        .open_file(
            &mut disk,
            "TARGET/Moved Nested Directory/INNER/PAYLOAD.TXT",
        )
        .expect("open descendant after directory move");
    assert_eq!(reopened.start_cluster(), moved_cluster);
    let mut output = [0xa5; 32];
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 0, &mut output),
        Ok(22)
    );
    assert_eq!(&output[..22], b"directory move payload");
    assert_eq!(
        volume.rename_file(
            &mut disk,
            "TARGET/Moved Nested Directory",
            "TARGET/Moved Nested Directory/INNER/LOOP",
        ),
        Err(Error::UnsupportedOperation)
    );
    let remounted = mounted(&mut disk);
    assert!(remounted
        .open_file(
            &mut disk,
            "TARGET/Moved Nested Directory/INNER/PAYLOAD.TXT",
        )
        .is_ok());
}

#[test]
fn truncates_and_appends_two_level_subdirectory_files_across_clusters() {
    let mut disk = MemoryDisk::new();
    let mut cache = SectorCache::new();
    let mut volume = Volume::mount_cached(&mut disk, &mut cache).expect("mount");
    let mut scratch = [0u8; 512];
    volume
        .create_directory(&mut disk, "SUBDIR", &mut scratch)
        .expect("create first directory");
    volume
        .create_directory(&mut disk, "SUBDIR/SUB2", &mut scratch)
        .expect("create nested directory");
    let mut file = volume
        .create_file(&mut disk, "SUBDIR/SUB2/APPEND.TXT")
        .expect("create nested file");
    assert_eq!(
        volume.create_file(&mut disk, "SUBDIR/SUB2/APPEND.TXT"),
        Err(Error::FileExists)
    );
    assert_eq!(
        volume.open_file(&mut disk, "MISSING/SUB2/APPEND.TXT"),
        Err(Error::FileNotFound)
    );

    let first = vec![0x31; 500];
    let appended = vec![0x52; 40];
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, &first),
        Ok(first.len())
    );
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, first.len(), &appended),
        Ok(appended.len())
    );
    assert_eq!(file.len(), 540);
    let grown_cluster = file.start_cluster();
    assert_eq!(disk.fat_value(0, grown_cluster), grown_cluster + 1);

    volume
        .truncate_file_with_scratch(&mut disk, &mut file, 17, &mut scratch)
        .expect("shrink nested file");
    assert_eq!(file.len(), 17);
    assert!(disk.fat_value(0, grown_cluster) >= 0xfff8);
    assert_eq!(disk.fat_value(0, grown_cluster + 1), 0);

    volume
        .truncate_file_with_scratch(&mut disk, &mut file, 557, &mut scratch)
        .expect("extend nested file with zero fill");
    assert_eq!(file.len(), 557);
    let reopened = volume
        .open_file(&mut disk, "SUBDIR/SUB2/APPEND.TXT")
        .expect("reopen nested file");
    let mut readback = vec![0xa5; 557];
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 0, &mut readback),
        Ok(557)
    );
    assert_eq!(&readback[..17], &first[..17]);
    assert!(readback[17..].iter().all(|byte| *byte == 0));
    let remounted = mounted(&mut disk);
    let mut remounted_scratch = [0u8; 512];
    remounted
        .delete_file(
            &mut disk,
            "SUBDIR/SUB2/APPEND.TXT",
            Some(&mut remounted_scratch),
        )
        .expect("delete remounted truncated file");
    assert_eq!(
        remounted.open_file(&mut disk, "SUBDIR/SUB2/APPEND.TXT"),
        Err(Error::FileNotFound)
    );
    remounted
        .create_file(&mut disk, "SUBDIR/SUB2/APPEND.TXT")
        .expect("reuse clusters after remounted delete");
}

#[test]
fn removes_only_empty_directories_and_reclaims_nested_clusters() {
    let mut disk = MemoryDisk::new();
    let mut cache = SectorCache::new();
    let mut volume = Volume::mount_cached(&mut disk, &mut cache).expect("mount");
    let mut scratch = [0u8; 512];
    let parent = volume
        .create_directory(&mut disk, "SUBDIR", &mut scratch)
        .expect("create parent directory");
    let child = volume
        .create_directory(&mut disk, "SUBDIR/SUB2", &mut scratch)
        .expect("create child directory");
    let mut file = volume
        .create_file(&mut disk, "SUBDIR/SUB2/FILE.TXT")
        .expect("create nested file");
    assert_eq!(
        volume.delete_file(&mut disk, "SUBDIR/SUB2", &mut scratch),
        Err(Error::IsDirectory)
    );
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, b"keep this file"),
        Ok(14)
    );
    volume
        .delete_file(&mut disk, "SUBDIR/SUB2/FILE.TXT", &mut scratch)
        .expect("delete nested file first");
    volume
        .delete_file(&mut disk, "SUBDIR/SUB2", &mut scratch)
        .expect("delete empty child directory");
    assert_eq!(
        volume.open_file(&mut disk, "SUBDIR/SUB2"),
        Err(Error::FileNotFound)
    );
    volume
        .delete_file(&mut disk, "SUBDIR", &mut scratch)
        .expect("delete empty parent directory");
    assert_eq!(
        volume.open_file(&mut disk, "SUBDIR"),
        Err(Error::FileNotFound)
    );

    let parent_reused = volume
        .create_directory(&mut disk, "SUBDIR", &mut scratch)
        .expect("recreate parent directory");
    let child_reused = volume
        .create_directory(&mut disk, "SUBDIR/SUB2", &mut scratch)
        .expect("recreate child directory");
    assert_eq!(parent_reused, parent);
    assert_eq!(child_reused, child);
    assert_eq!(
        volume.delete_file(&mut disk, "MISSING", &mut scratch),
        Err(Error::FileNotFound)
    );
}

#[test]
fn rejects_bad_signature_and_non_512_sector_size() {
    let mut disk = MemoryDisk::new();
    disk.boot_mut()[511] = 0;
    assert_eq!(Volume::mount(&mut disk), Err(Error::BadBootSector));

    let mut disk = MemoryDisk::new();
    put_u16(disk.boot_mut(), 11, 1024);
    assert_eq!(Volume::mount(&mut disk), Err(Error::UnsupportedSectorSize));
}

#[test]
fn rejects_invalid_cluster_geometry_and_fat12_cluster_counts() {
    let mut disk = MemoryDisk::new();
    disk.boot_mut()[13] = 3;
    assert_eq!(Volume::mount(&mut disk), Err(Error::InvalidGeometry));

    let mut disk = MemoryDisk::new();
    disk.count = 2_000;
    put_u16(disk.boot_mut(), 19, 2_000);
    assert_eq!(Volume::mount(&mut disk), Err(Error::NotFat16));
}

#[test]
fn rejects_partitioned_sector_offset_ambiguous_and_out_of_range_volumes() {
    let mut disk = MemoryDisk::new();
    put_u32(disk.boot_mut(), 28, 1);
    assert_eq!(
        Volume::mount(&mut disk),
        Err(Error::UnsupportedPartitionedVolume)
    );

    let mut disk = MemoryDisk::new();
    put_u32(disk.boot_mut(), 32, 5_000);
    assert_eq!(Volume::mount(&mut disk), Err(Error::InvalidGeometry));

    let mut disk = MemoryDisk::new();
    put_u16(disk.boot_mut(), 19, 5_001);
    assert_eq!(Volume::mount(&mut disk), Err(Error::VolumeOutOfRange));
    assert_eq!(disk.requests, [0]);
}

#[test]
fn rejects_a_fat_too_small_to_describe_all_data_clusters() {
    let mut disk = MemoryDisk::new();
    put_u16(disk.boot_mut(), 22, 1);
    assert_eq!(Volume::mount(&mut disk), Err(Error::InvalidFatTable));
}

#[test]
fn rejects_missing_deleted_lfn_and_directory_entries() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.set_root_entry(b"INIT    ELF", 0x20, 2, 600);
    disk.sectors.get_mut(&ROOT_START).unwrap()[0] = 0xe5;
    assert_eq!(
        volume.read_file(&mut disk, "INIT.ELF", &mut [0u8; 700]),
        Err(Error::FileNotFound)
    );

    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.set_root_entry(b"INIT    ELF", 0x0f, 2, 600);
    assert_eq!(
        volume.read_file(&mut disk, "INIT.ELF", &mut [0u8; 700]),
        Err(Error::FileNotFound)
    );

    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.set_root_entry(b"INIT    ELF", 0x10, 2, 600);
    assert_eq!(
        volume.read_file(&mut disk, "INIT.ELF", &mut [0u8; 700]),
        Err(Error::IsDirectory)
    );

    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.set_root_entry(b"OTHER   ELF", 0x20, 2, 600);
    assert_eq!(
        volume.read_file(&mut disk, "INIT.ELF", &mut [0u8; 700]),
        Err(Error::FileNotFound)
    );
}

#[test]
fn rejects_empty_oversized_and_invalid_start_cluster_files() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.set_root_entry(b"INIT    ELF", 0x20, 2, 0);
    assert_eq!(
        volume.read_file(&mut disk, "INIT.ELF", &mut [0u8; 700]),
        Err(Error::EmptyFile)
    );

    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.set_root_entry(b"INIT    ELF", 0x20, 2, MAX_FILE_BYTES as u32 + 1);
    assert_eq!(
        volume.read_file(&mut disk, "INIT.ELF", &mut [0u8; MAX_FILE_BYTES]),
        Err(Error::FileTooLarge)
    );

    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.set_root_entry(b"INIT    ELF", 0x20, 1, 600);
    assert_eq!(
        volume.read_file(&mut disk, "INIT.ELF", &mut [0u8; 700]),
        Err(Error::InvalidStartCluster)
    );
}

#[test]
fn validates_cluster_chain_before_writing_any_file_bytes() {
    for (fat_value, expected) in [
        (0, Error::FreeCluster),
        (0xfff0, Error::ReservedCluster),
        (0xfff7, Error::BadCluster),
        (6_000, Error::ClusterOutOfRange),
        (2, Error::ClusterLoop),
        (0xfff8, Error::ChainTooShort),
    ] {
        let mut disk = MemoryDisk::new();
        let volume = mounted(&mut disk);
        disk.set_fat_entry(2, fat_value);
        disk.clear_requests();
        let mut output = [0xa5; 700];
        assert_eq!(
            volume.read_file(&mut disk, "INIT.ELF", &mut output),
            Err(expected),
            "FAT[2]={fat_value:#06x}"
        );
        assert!(output.iter().all(|byte| *byte == 0xa5));
        assert!(!disk.requests.contains(&DATA_START));
        assert!(disk.requests.iter().all(|lba| *lba < disk.count));
    }
}

#[test]
fn detects_loops_and_invalid_final_cluster_markers() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.set_fat_entry(3, 2);
    let mut output = [0xa5; 700];
    assert_eq!(
        volume.read_file(&mut disk, "INIT.ELF", &mut output),
        Err(Error::ClusterLoop)
    );
    assert!(output.iter().all(|byte| *byte == 0xa5));

    for (fat_value, expected) in [
        (0, Error::FreeCluster),
        (0xfff0, Error::ReservedCluster),
        (0xfff7, Error::BadCluster),
        (6_000, Error::ClusterOutOfRange),
    ] {
        let mut disk = MemoryDisk::new();
        let volume = mounted(&mut disk);
        disk.set_fat_entry(3, fat_value);
        let mut output = [0xa5; 700];
        assert_eq!(
            volume.read_file(&mut disk, "INIT.ELF", &mut output),
            Err(expected),
            "final FAT[3]={fat_value:#06x}"
        );
        assert!(output.iter().all(|byte| *byte == 0xa5));
    }
}

#[test]
fn reports_device_errors_and_never_issues_out_of_range_reads() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.clear_requests();
    disk.fail_lba = Some(ROOT_START);
    assert_eq!(
        volume.read_file(&mut disk, "INIT.ELF", &mut [0u8; 700]),
        Err(Error::Device(DeviceError::Io))
    );
    assert!(disk.requests.iter().all(|lba| *lba < disk.count));

    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.clear_requests();
    disk.fail_lba = Some(DATA_START + 1);
    assert_eq!(
        volume.read_file(&mut disk, "INIT.ELF", &mut [0u8; 700]),
        Err(Error::Device(DeviceError::Io))
    );
    assert!(disk.requests.contains(&DATA_START));
    assert!(disk.requests.contains(&(DATA_START + 1)));
    assert!(disk.requests.iter().all(|lba| *lba < disk.count));
}

#[test]
fn reads_a_file_at_the_last_sector_of_the_declared_volume() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let last_cluster = 4_928u16;
    let last_sector = TOTAL_SECTORS as u32 - 1;
    disk.set_root_entry(b"INIT    ELF", 0x20, last_cluster, 512);
    disk.set_fat_entry(last_cluster, 0xffff);
    let mut data = [0u8; SECTOR_SIZE];
    data.fill(0x5a);
    disk.sectors.insert(last_sector, data);
    disk.clear_requests();

    let mut output = [0; SECTOR_SIZE];
    assert_eq!(
        volume.read_file(&mut disk, "INIT.ELF", &mut output),
        Ok(SECTOR_SIZE)
    );
    assert_eq!(output, [0x5a; SECTOR_SIZE]);
    assert!(disk.requests.contains(&last_sector));
    assert!(disk.requests.iter().all(|lba| *lba < disk.count));
}

#[test]
fn creates_and_appends_a_file_across_clusters_without_changing_siblings() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let mut created = volume.create_file(&mut disk, "new.txt").unwrap();
    assert!(created.is_empty());
    let first = (0..700).map(|n| (n * 13) as u8).collect::<Vec<_>>();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut created, 0, &first),
        Ok(first.len())
    );
    let second = (0..900).map(|n| (255 - n) as u8).collect::<Vec<_>>();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut created, first.len(), &second),
        Ok(second.len())
    );
    assert_eq!(created.len(), first.len() + second.len());

    let reopened = volume.open_file(&mut disk, "NEW.TXT").unwrap();
    let mut readback = vec![0xa5; reopened.len()];
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 0, &mut readback),
        Ok(readback.len())
    );
    assert_eq!(&readback[..first.len()], first);
    assert_eq!(&readback[first.len()..], second);
    assert_eq!(
        volume.read_file(&mut disk, "INIT.ELF", &mut [0u8; 700]),
        Ok(600)
    );
    for cluster in 4..8 {
        assert_eq!(disk.fat_value(0, cluster), disk.fat_value(1, cluster));
    }
    assert_eq!(disk.fat_value(0, 4), 5);
    assert!(disk.writes.iter().all(|lba| *lba < disk.count));
}

#[test]
fn writes_the_full_file_limit_in_bounded_chunks_and_rejects_one_more_byte() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let mut file = volume.create_file(&mut disk, "LIMIT.TXT").unwrap();
    let chunk = vec![0x35; MAX_WRITE_BYTES];
    for offset in (0..MAX_FILE_BYTES).step_by(MAX_WRITE_BYTES) {
        assert_eq!(
            volume.write_file_at(&mut disk, &mut file, offset, &chunk),
            Ok(MAX_WRITE_BYTES)
        );
    }
    assert_eq!(file.len(), MAX_FILE_BYTES);
    let reopened = volume.open_file(&mut disk, "LIMIT.TXT").unwrap();
    let mut tail = [0u8; SECTOR_SIZE];
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 112 * SECTOR_SIZE - SECTOR_SIZE, &mut tail),
        Ok(SECTOR_SIZE)
    );
    assert_eq!(tail, [0x35; SECTOR_SIZE]);

    disk.clear_requests();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, MAX_FILE_BYTES, b"x"),
        Err(Error::FileTooLarge)
    );
    assert!(disk.writes.is_empty());
    assert!(disk.requests.is_empty());
}

#[test]
fn fat_read_only_attribute_blocks_writes_through_the_filesystem_api() {
    let mut disk = MemoryDisk::new();
    disk.set_root_entry_at(0, b"INIT    ELF", 0x21, 2, 600);
    let volume = mounted(&mut disk);
    let mut file = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    disk.clear_requests();
    let offset = file.len();

    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, offset, b"denied"),
        Err(Error::ReadOnly)
    );
    assert!(disk.writes.is_empty());
}

#[test]
fn create_rejects_bad_names_duplicates_and_full_fixed_root_without_touching_disk() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.clear_requests();
    for bad_name in ["../BAD.TXT", "BAD."] {
        assert_eq!(
            volume.create_file(&mut disk, bad_name),
            Err(Error::InvalidPath),
            "name={bad_name}"
        );
    }
    assert!(volume.create_file(&mut disk, "TOOLONGNAME.TXT").is_ok());
    assert!(!disk.requests.is_empty());
    disk.clear_requests();
    assert_eq!(
        volume.create_file(&mut disk, "INIT.ELF"),
        Err(Error::FileExists)
    );
    assert!(disk.writes.is_empty());

    let mut full_disk = MemoryDisk::new();
    for slot in 1..512 {
        let name = format!("F{:07}TXT", slot);
        full_disk.set_root_entry_at(slot, name.as_bytes().try_into().unwrap(), 0x20, 0, 0);
    }
    let full_volume = mounted(&mut full_disk);
    full_disk.clear_requests();
    assert_eq!(
        full_volume.create_file(&mut full_disk, "EXTRA.TXT"),
        Err(Error::RootDirectoryFull)
    );
    assert!(full_disk.writes.is_empty());
}

#[test]
fn full_disk_and_oversized_writes_leave_file_metadata_unchanged() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let mut created = volume.create_file(&mut disk, "FULL.TXT").unwrap();
    disk.clear_requests();
    let oversized = vec![0x5a; MAX_WRITE_BYTES + 1];
    assert_eq!(
        volume.write_file_at(&mut disk, &mut created, 0, &oversized),
        Err(Error::WriteTooLarge)
    );
    assert!(disk.writes.is_empty());

    for cluster in 4..=4_928 {
        disk.set_fat_entry(cluster, 0xfff8);
    }
    disk.clear_requests();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut created, 0, b"no space"),
        Err(Error::NoSpace)
    );
    assert!(disk.writes.is_empty());
    let unchanged = volume.open_file(&mut disk, "FULL.TXT").unwrap();
    assert!(unchanged.is_empty());
}

#[test]
fn data_fat_mirror_and_directory_write_failures_do_not_alter_other_files() {
    let mut data_failure = MemoryDisk::new();
    let volume = mounted(&mut data_failure);
    let mut file = volume.create_file(&mut data_failure, "FAIL.TXT").unwrap();
    data_failure.fail_write_lba = Some(DATA_START + 2);
    assert_eq!(
        volume.write_file_at(&mut data_failure, &mut file, 0, b"safe"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(data_failure.fat_value(0, 4), 0);
    assert_eq!(
        volume
            .open_file(&mut data_failure, "INIT.ELF")
            .unwrap()
            .len(),
        600
    );

    let mut mirror_failure = MemoryDisk::new();
    let volume = mounted(&mut mirror_failure);
    let mut file = volume
        .create_file(&mut mirror_failure, "MIRROR.TXT")
        .unwrap();
    mirror_failure.fail_write_lba = Some(FAT_START + u32::from(FAT_SECTORS));
    assert_eq!(
        volume.write_file_at(&mut mirror_failure, &mut file, 0, b"safe"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(mirror_failure.fat_value(0, 4), 0);
    assert_eq!(mirror_failure.fat_value(1, 4), 0);
    assert!(volume
        .open_file(&mut mirror_failure, "MIRROR.TXT")
        .unwrap()
        .is_empty());
    assert_eq!(
        volume
            .open_file(&mut mirror_failure, "INIT.ELF")
            .unwrap()
            .len(),
        600
    );

    let mut directory_failure = MemoryDisk::new();
    let volume = mounted(&mut directory_failure);
    let mut file = volume
        .create_file(&mut directory_failure, "DIRFAIL.TXT")
        .unwrap();
    directory_failure.fail_write_lba = Some(ROOT_START);
    assert_eq!(
        volume.write_file_at(&mut directory_failure, &mut file, 0, b"safe"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(directory_failure.fat_value(0, 4), 0);
    assert_eq!(directory_failure.fat_value(1, 4), 0);
    assert_eq!(
        volume
            .open_file(&mut directory_failure, "INIT.ELF")
            .unwrap()
            .len(),
        600
    );
    assert!(volume
        .open_file(&mut directory_failure, "DIRFAIL.TXT")
        .unwrap()
        .is_empty());
}

#[test]
fn transient_metadata_write_errors_restore_the_existing_file_chain_and_directory() {
    let mut tail_failure = MemoryDisk::new();
    let volume = mounted(&mut tail_failure);
    let mut file = volume.create_file(&mut tail_failure, "TAIL.TXT").unwrap();
    let original = [0x67; SECTOR_SIZE];
    assert_eq!(
        volume.write_file_at(&mut tail_failure, &mut file, 0, &original),
        Ok(SECTOR_SIZE)
    );
    tail_failure.fail_write_once_lba = Some(FAT_START + u32::from(FAT_SECTORS));
    assert_eq!(
        volume.write_file_at(&mut tail_failure, &mut file, SECTOR_SIZE, b"x"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(tail_failure.fat_value(0, 4), 0xffff);
    assert_eq!(tail_failure.fat_value(1, 4), 0xffff);
    assert_eq!(tail_failure.fat_value(0, 5), 0);
    assert_eq!(tail_failure.fat_value(1, 5), 0);
    let reopened = volume.open_file(&mut tail_failure, "TAIL.TXT").unwrap();
    assert_eq!(reopened.len(), SECTOR_SIZE);
    let mut readback = [0u8; SECTOR_SIZE];
    assert_eq!(
        volume.read_file_at(&mut tail_failure, reopened, 0, &mut readback),
        Ok(SECTOR_SIZE)
    );
    assert_eq!(readback, original);

    let mut directory_failure = MemoryDisk::new();
    let volume = mounted(&mut directory_failure);
    let mut file = volume
        .create_file(&mut directory_failure, "ROLLBACK.TXT")
        .unwrap();
    directory_failure.fail_write_once_lba = Some(ROOT_START);
    assert_eq!(
        volume.write_file_at(&mut directory_failure, &mut file, 0, b"not published"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(directory_failure.fat_value(0, 4), 0);
    assert_eq!(directory_failure.fat_value(1, 4), 0);
    assert!(volume
        .open_file(&mut directory_failure, "ROLLBACK.TXT")
        .unwrap()
        .is_empty());
}

#[test]
fn persistent_tail_restore_failure_keeps_new_clusters_unavailable() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let mut file = volume.create_file(&mut disk, "SAFE.TXT").unwrap();
    let original = [0x67; SECTOR_SIZE];
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, &original),
        Ok(SECTOR_SIZE)
    );
    disk.clear_requests();
    // Batched FAT updates make the old tail's second copy write disappear.
    // Instead fail its durable restore barrier during rollback. The append's
    // own FAT commit and failed directory write have already succeeded here.
    disk.fail_flush_from_nth = Some(3);

    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, SECTOR_SIZE, b"x"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(disk.fat_value(0, 4), 0xffff);
    assert_eq!(disk.fat_value(1, 4), 0xffff);
    assert_eq!(disk.fat_value(0, 5), 0xffff);
    assert_eq!(disk.fat_value(1, 5), 0xffff);

    let reopened = volume.open_file(&mut disk, "SAFE.TXT").unwrap();
    assert_eq!(reopened.len(), SECTOR_SIZE);
    let mut readback = [0u8; SECTOR_SIZE];
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 0, &mut readback),
        Ok(SECTOR_SIZE)
    );
    assert_eq!(readback, original);
}

#[test]
fn file_table_keeps_writer_permissions_and_offsets_per_descriptor() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let readonly = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    let writable = volume.create_file(&mut disk, "FDTEST.TXT").unwrap();
    let mut table = file_abi::FileTable::EMPTY;
    assert_eq!(table.open(readonly, false), Ok(0));
    assert_eq!(table.open(writable, true), Ok(1));
    assert!(!table.get(0).unwrap().writable);
    assert!(table.get(1).unwrap().writable);
    assert_eq!(
        table.complete_write(0, writable, 0),
        Err(file_abi::TableError::NotWritable)
    );
    assert_eq!(table.complete_write(1, writable, 0), Ok(()));
    assert_eq!(
        file_abi::checked_write_count(MAX_WRITE_BYTES as u64),
        Ok(MAX_WRITE_BYTES)
    );
    assert_eq!(
        file_abi::checked_write_count((MAX_WRITE_BYTES + 1) as u64),
        Err(file_abi::TableError::WriteTooLarge)
    );
    assert_eq!(table.get(1).unwrap().offset, 0);
    assert_eq!(table.close(0), Ok(()));
    assert_eq!(table.get(1).unwrap().writable, true);
}

#[test]
fn cached_tail_reads_validate_the_full_chain_once_and_preserve_bytes() {
    let mut disk = MemoryDisk::new();
    for cluster in 2..=121 {
        disk.set_fat_entry(
            cluster,
            if cluster == 121 {
                u16::MAX
            } else {
                cluster + 1
            },
        );
    }
    disk.set_root_entry(b"LARGE   BIN", 0x20, 2, MAX_FILE_BYTES as u32);
    for index in 0..MAX_FILE_BYTES {
        let lba = DATA_START + (index / SECTOR_SIZE) as u32;
        disk.sectors.entry(lba).or_insert([0; SECTOR_SIZE])[index % SECTOR_SIZE] =
            index.wrapping_mul(19) as u8;
    }
    let mut cache = fat16::SectorCache::new();
    let mut volume = Volume::mount_cached(&mut disk, &mut cache).unwrap();
    let file = volume.open_file(&mut disk, "LARGE.BIN").unwrap();
    disk.clear_requests();
    let mut output = [0u8; 4096];
    assert_eq!(
        volume.read_file_at(&mut disk, file, MAX_FILE_BYTES - output.len(), &mut output),
        Ok(output.len())
    );
    for (index, byte) in output.iter().enumerate() {
        assert_eq!(
            *byte,
            (index + MAX_FILE_BYTES - output.len()).wrapping_mul(19) as u8
        );
    }
    assert_eq!(
        disk.requests.len(),
        8,
        "only eight data sectors should be read"
    );
    assert!(disk.requests.iter().all(|lba| *lba >= DATA_START));

    drop(volume);
    let uncached = Volume::mount(&mut disk).unwrap();
    disk.clear_requests();
    // Every private single-entry lookup receives a fresh empty cache. This
    // measures the old uncached access pattern without exposing test hooks
    // in the production cache or retaining stale sectors across operations.
    for cluster in 2..=121 {
        uncached.fat_entry_test(&mut disk, cluster).unwrap();
    }
    assert_eq!(
        disk.requests.len(),
        120,
        "the old scan rereads the FAT for every cluster"
    );
}

#[test]
fn appending_coalesces_fat_sectors_and_durably_updates_both_copies() {
    let mut disk = MemoryDisk::new();
    let mut cache = fat16::SectorCache::new();
    let mut volume = Volume::mount_cached(&mut disk, &mut cache).unwrap();
    let mut file = volume.create_file(&mut disk, "BATCH.TXT").unwrap();
    let mut metadata_scratch = [0u8; MAX_WRITE_BYTES];
    disk.clear_requests();
    let input = [0x67; 4096];
    assert_eq!(
        volume.write_file_at_with_scratch(
            &mut disk, &mut file, 0, &input, &mut metadata_scratch,
        ),
        Ok(input.len())
    );
    for copy in 0..2 {
        assert_eq!(
            disk.write_counts[&(FAT_START + copy * u32::from(FAT_SECTORS))],
            1,
            "all eight FAT entries must share one write per copy"
        );
    }
    assert_eq!(
        disk.write_ranges,
        [
            (DATA_START + 2, MAX_TRANSFER_SECTORS),
            (FAT_START, 1),
            (FAT_START + u32::from(FAT_SECTORS), 1),
        ],
        "body and both FAT copies use four range commands; directory remains scalar"
    );
    assert_eq!(disk.writes.last(), Some(&ROOT_START));
    assert_eq!(
        disk.flush_count, 3,
        "one body barrier, one FAT barrier and one directory barrier"
    );
    for cluster in 4..=11 {
        let next = if cluster == 11 { u16::MAX } else { cluster + 1 };
        assert_eq!(disk.fat_value(0, cluster), next);
        assert_eq!(disk.fat_value(1, cluster), next);
    }
    let reopened = volume.open_file(&mut disk, "BATCH.TXT").unwrap();
    let mut output = [0; 4096];
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 0, &mut output),
        Ok(4096)
    );
    assert_eq!(output, input);
}

#[test]
fn sector_transfer_limits_reject_empty_oversized_overflow_and_end_crossing() {
    assert_eq!(fat16::valid_sector_transfer(0, 1, SECTOR_SIZE), Some(1));
    assert_eq!(
        fat16::valid_sector_transfer(0, 8, MAX_WRITE_BYTES),
        Some(MAX_TRANSFER_SECTORS)
    );
    assert_eq!(fat16::valid_sector_transfer(0, 8, 0), None);
    assert_eq!(fat16::valid_sector_transfer(0, 8, 1), None);
    assert_eq!(
        fat16::valid_sector_transfer(0, 9, MAX_WRITE_BYTES + SECTOR_SIZE),
        None
    );
    assert_eq!(fat16::valid_sector_transfer(1, 8, MAX_WRITE_BYTES), None);
    assert_eq!(fat16::valid_sector_transfer(8, 8, SECTOR_SIZE), None);
    assert_eq!(
        fat16::valid_sector_transfer(u32::MAX, u32::MAX, MAX_WRITE_BYTES),
        None
    );
}

#[test]
fn contiguous_reads_and_unaligned_appends_stay_within_eight_sectors() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let mut file = volume.create_file(&mut disk, "RANGE.TXT").unwrap();
    let first = [0x31; 511];
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, &first),
        Ok(first.len())
    );
    disk.clear_requests();
    let mut input = [0u8; 1537];
    for (index, byte) in input.iter_mut().enumerate() {
        *byte = index.wrapping_mul(23) as u8;
    }
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, first.len(), &input),
        Ok(input.len())
    );
    assert_eq!(
        disk.write_ranges,
        [(DATA_START + 2, 1), (DATA_START + 3, 3)]
    );
    assert_eq!(disk.flush_count, 3, "body, FAT, and directory barriers");
    disk.clear_requests();
    let mut output = [0u8; 2048];
    assert_eq!(
        volume.read_file_at(&mut disk, file, 0, &mut output),
        Ok(output.len())
    );
    assert_eq!(&output[..first.len()], &first);
    assert_eq!(&output[first.len()..], &input);
    assert_eq!(disk.read_ranges, [(DATA_START + 2, 4)]);
    assert!(disk
        .read_ranges
        .iter()
        .all(|(_, count)| *count <= MAX_TRANSFER_SECTORS));
}

#[test]
fn unaligned_append_keeps_the_unaligned_source_and_partial_tail_in_order() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let mut file = volume.create_file(&mut disk, "TAIL.TXT").unwrap();
    let first = [0x31; 511];
    let mut input = [0u8; 1500];
    for (index, byte) in input.iter_mut().enumerate() {
        *byte = index.wrapping_mul(29) as u8;
    }
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, &first),
        Ok(first.len())
    );
    disk.clear_requests();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, first.len(), &input),
        Ok(input.len())
    );
    assert_eq!(
        disk.write_ranges,
        [
            (DATA_START + 2, 1),
            (DATA_START + 3, 2),
            (DATA_START + 5, 1)
        ]
    );
    let mut output = [0u8; 2011];
    assert_eq!(
        volume.read_file_at(&mut disk, file, 0, &mut output),
        Ok(output.len())
    );
    assert_eq!(&output[..first.len()], &first);
    assert_eq!(&output[first.len()..], &input);
}

#[test]
fn noncontiguous_allocated_clusters_split_body_ranges_without_reordering() {
    let mut disk = MemoryDisk::new();
    disk.set_fat_entry(4, 0xffff);
    disk.set_fat_entry(6, 0xffff);
    let volume = mounted(&mut disk);
    let mut file = volume.create_file(&mut disk, "SPLIT.TXT").unwrap();
    disk.clear_requests();
    let mut input = [0u8; 4096];
    for (index, byte) in input.iter_mut().enumerate() {
        *byte = index.wrapping_mul(31) as u8;
    }
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, &input),
        Ok(input.len())
    );
    assert_eq!(
        disk.write_ranges,
        [(DATA_START + 3, 1), (DATA_START + 5, 7)]
    );
    let mut output = [0u8; 4096];
    assert_eq!(
        volume.read_file_at(&mut disk, file, 0, &mut output),
        Ok(output.len())
    );
    assert_eq!(output, input);
    assert_eq!(disk.read_ranges, [(DATA_START + 3, 1), (DATA_START + 5, 7)]);
}

#[test]
fn failed_body_barrier_never_publishes_new_file_size_and_recovers() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let mut file = volume.create_file(&mut disk, "BODYFAIL.TXT").unwrap();
    disk.clear_requests();
    disk.fail_flush_once = true;
    let input = [0x73; 4096];
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, &input),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert!(file.is_empty());
    for cluster in 4..=11 {
        assert_eq!(disk.fat_value(0, cluster), 0);
        assert_eq!(disk.fat_value(1, cluster), 0);
    }
    assert_eq!(disk.flush_count, 1);
    assert_eq!(disk.write_ranges, [(DATA_START + 2, MAX_TRANSFER_SECTORS)]);
    let reopened = volume.open_file(&mut disk, "BODYFAIL.TXT").unwrap();
    assert!(reopened.is_empty());
    assert_eq!(volume.open_file(&mut disk, "INIT.ELF").unwrap().len(), 600);
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, &input),
        Ok(input.len())
    );
    let mut output = [0u8; 4096];
    assert_eq!(
        volume.read_file_at(&mut disk, file, 0, &mut output),
        Ok(output.len())
    );
    assert_eq!(output, input);
}

fn boundary_append_fixture(disk: &mut MemoryDisk) {
    for cluster in 2u16..=135 {
        disk.set_fat_entry(cluster, u16::MAX);
    }
    for cluster in 136u16..=246 {
        disk.set_fat_entry(cluster, cluster + 1);
    }
    disk.set_fat_entry(246, 255);
    disk.set_fat_entry(255, u16::MAX);
    for cluster in 247u16..=254 {
        disk.set_fat_entry(cluster, u16::MAX);
    }
    let old_size = 112 * SECTOR_SIZE;
    disk.set_root_entry(b"INIT    ELF", 0x20, 136, old_size as u32);
}

#[test]
fn metadata_scratch_splits_dirty_fat_ranges_across_physical_boundaries() {
    let mut disk = MemoryDisk::new();
    boundary_append_fixture(&mut disk);
    let mut cache = fat16::SectorCache::new();
    let mut volume = Volume::mount_cached(&mut disk, &mut cache).unwrap();
    let mut file = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    assert_eq!(file.len(), (112 * SECTOR_SIZE));
    disk.clear_requests();
    let input = [0x66; SECTOR_SIZE * 8];
    let mut scratch = [0u8; SECTOR_SIZE];
    assert_eq!(
        volume.write_file_at_with_scratch(&mut disk, &mut file, 112 * SECTOR_SIZE, &input, &mut scratch),
        Ok(input.len())
    );
    assert_eq!(
        disk.write_ranges,
        [
            (DATA_START + 254, 8),
            (FAT_START, 1),
            (FAT_START + 1, 1),
            (FAT_START + u32::from(FAT_SECTORS), 1),
            (FAT_START + u32::from(FAT_SECTORS) + 1, 1),
        ],
        "one-sector scratch splits both dirty FAT sectors per mirrored copy"
    );
    assert_eq!(disk.writes.last(), Some(&ROOT_START));
    assert_eq!(disk.flush_count, 3);
    for cluster in 256u16..=263 {
        let next = if cluster == 263 { u16::MAX } else { cluster + 1 };
        assert_eq!(disk.fat_value(0, cluster), next);
        assert_eq!(disk.fat_value(1, cluster), next);
    }
    assert_eq!(disk.fat_value(0, 255), 256);
    assert_eq!(disk.fat_value(1, 255), 256);
    let reopened = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    assert_eq!(reopened.len(), 112 * SECTOR_SIZE + input.len());
    let mut readback = [0u8; SECTOR_SIZE * 8];
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 112 * SECTOR_SIZE, &mut readback),
        Ok(readback.len())
    );
    assert_eq!(readback, input);
}

#[test]
fn invalid_metadata_scratch_is_rejected_before_any_disk_request() {
    for length in [0usize, 1, 511, 513, MAX_WRITE_BYTES + 1] {
        let mut disk = MemoryDisk::new();
        let mut cache = fat16::SectorCache::new();
        let mut volume = Volume::mount_cached(&mut disk, &mut cache).unwrap();
        let mut file = volume.open_file(&mut disk, "INIT.ELF").unwrap();
        let mut scratch = vec![0u8; length];
        disk.clear_requests();
        assert_eq!(
            volume.write_file_at_with_scratch(&mut disk, &mut file, 600, b"x", &mut scratch),
            Err(Error::WriteTooLarge),
            "invalid scratch length {length}"
        );
        assert!(disk.read_ranges.is_empty());
        assert!(disk.writes.is_empty());
        assert_eq!(disk.flush_count, 0);
    }
}

#[test]
fn failed_cross_boundary_fat_range_never_publishes_growth_and_recovers() {
    let mut disk = MemoryDisk::new();
    boundary_append_fixture(&mut disk);
    let mut cache = fat16::SectorCache::new();
    let mut volume = Volume::mount_cached(&mut disk, &mut cache).unwrap();
    let mut file = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    disk.clear_requests();
    disk.fail_write_once_lba = Some(FAT_START + u32::from(FAT_SECTORS));
    let input = [0x77; SECTOR_SIZE * 8];
    let mut scratch = [0u8; MAX_WRITE_BYTES];
    assert_eq!(
        volume.write_file_at_with_scratch(&mut disk, &mut file, 112 * SECTOR_SIZE, &input, &mut scratch),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(file.len(), 112 * SECTOR_SIZE);
    assert_eq!(disk.fat_value(0, 255), u16::MAX);
    assert_eq!(disk.fat_value(1, 255), u16::MAX);
    for cluster in 256u16..=263 {
        assert_eq!(disk.fat_value(0, cluster), 0);
        assert_eq!(disk.fat_value(1, cluster), 0);
    }
    let reopened = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    assert_eq!(reopened.len(), 112 * SECTOR_SIZE);
    let mut tail = [0u8; SECTOR_SIZE];
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 112 * SECTOR_SIZE - SECTOR_SIZE, &mut tail),
        Ok(SECTOR_SIZE)
    );
    assert_eq!(tail, [0; SECTOR_SIZE]);
}

#[test]
fn full_metadata_buffer_joins_two_dirty_fat_sectors_per_mirror() {
    let mut disk = MemoryDisk::new();
    boundary_append_fixture(&mut disk);
    let mut cache = fat16::SectorCache::new();
    let mut volume = Volume::mount_cached(&mut disk, &mut cache).unwrap();
    let mut file = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    disk.clear_requests();
    let input = [0x68; SECTOR_SIZE * 8];
    let mut scratch = [0u8; MAX_WRITE_BYTES];
    assert_eq!(
        volume.write_file_at_with_scratch(
            &mut disk, &mut file, 112 * SECTOR_SIZE, &input, &mut scratch,
        ),
        Ok(input.len())
    );
    assert_eq!(
        disk.write_ranges,
        [
            (DATA_START + 254, 8),
            (FAT_START, 2),
            (FAT_START + u32::from(FAT_SECTORS), 2),
        ],
        "each mirrored copy packs its two contiguous dirty FAT sectors"
    );
    assert_eq!(disk.writes.last(), Some(&ROOT_START));
    assert_eq!(disk.flush_count, 3);
    assert_eq!(disk.fat_value(0, 255), 256);
    assert_eq!(disk.fat_value(1, 255), 256);
    for cluster in 256u16..=263 {
        let next = if cluster == 263 { u16::MAX } else { cluster + 1 };
        assert_eq!(disk.fat_value(0, cluster), next);
        assert_eq!(disk.fat_value(1, cluster), next);
    }
    let mut readback = [0u8; SECTOR_SIZE * 8];
    assert_eq!(
        volume.read_file_at(&mut disk, file, 112 * SECTOR_SIZE, &mut readback),
        Ok(readback.len())
    );
    assert_eq!(readback, input);
}
