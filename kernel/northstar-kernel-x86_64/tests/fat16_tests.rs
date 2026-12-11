#![allow(unused_attributes)]

#[path = "../src/fat16.rs"]
mod fat16;

use fat16::{Error, SectorDevice, Volume, MAX_FILE_BYTES, SECTOR_SIZE};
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
    requests: Vec<u32>,
}

impl MemoryDisk {
    fn new() -> Self {
        let mut disk = Self {
            sectors: BTreeMap::new(),
            count: DEVICE_SECTORS,
            fail_lba: None,
            requests: Vec::new(),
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
        let sector = self.sectors.entry(ROOT_START).or_insert([0; SECTOR_SIZE]);
        let offset = slot * 32;
        sector[offset..offset + 32].fill(0);
        sector[offset..offset + 11].copy_from_slice(name);
        sector[offset + 11] = attributes;
        put_u16(sector, offset + 26, cluster);
        put_u32(sector, offset + 28, size);
    }

    fn set_fat_entry(&mut self, cluster: u16, value: u16) {
        let offset = u32::from(cluster) * 2;
        let lba = FAT_START + offset / SECTOR_SIZE as u32;
        let byte = (offset % SECTOR_SIZE as u32) as usize;
        let sector = self.sectors.entry(lba).or_insert([0; SECTOR_SIZE]);
        put_u16(sector, byte, value);
    }

    fn clear_requests(&mut self) {
        self.requests.clear();
    }
}

impl SectorDevice for MemoryDisk {
    type Error = DeviceError;

    fn sector_count(&self) -> u32 {
        self.count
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
        "INIT/ELF",
        "",
        ".ELF",
        "TOOLONGNAME.ELF",
        "INIT.",
        "A.B.C",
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
