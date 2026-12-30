#![allow(unused_attributes)]

#[path = "../src/fat16.rs"]
mod fat16;
#[path = "../src/fat32_user_abi.rs"]
mod fat32_user_abi;
#[path = "../src/file_abi.rs"]
mod file_abi;

use fat16::{
    DirectoryEntry, Error, SectorDevice, Volume, MAX_FILE_BYTES, MAX_WRITE_BYTES, SECTOR_SIZE,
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

#[test]
fn durable_write_flushes_after_the_write() {
    let calls = std::cell::RefCell::new(Vec::new());
    let result = fat16::write_and_flush(
        || {
            calls.borrow_mut().push("write");
            Ok::<(), DeviceError>(())
        },
        || {
            calls.borrow_mut().push("flush");
            Ok(())
        },
    );

    assert_eq!(result, Ok(()));
    assert_eq!(calls.into_inner(), ["write", "flush"]);
}

#[test]
fn durable_write_does_not_flush_after_write_error() {
    let mut flushed = false;
    let result = fat16::write_and_flush(
        || Err::<(), _>(DeviceError::Io),
        || {
            flushed = true;
            Ok(())
        },
    );

    assert_eq!(result, Err(DeviceError::Io));
    assert!(!flushed);
}

#[test]
fn durable_write_propagates_flush_error() {
    let mut wrote = false;
    let result = fat16::write_and_flush(
        || {
            wrote = true;
            Ok::<(), DeviceError>(())
        },
        || Err(DeviceError::Io),
    );

    assert!(wrote);
    assert_eq!(result, Err(DeviceError::Io));
}

struct MemoryDisk {
    sectors: BTreeMap<u32, [u8; SECTOR_SIZE]>,
    count: u32,
    fail_lba: Option<u32>,
    fail_write_lba: Option<u32>,
    fail_write_once_lba: Option<u32>,
    fail_write_at_nth_lba: Option<(u32, usize)>,
    fail_write_from_nth_lba: Option<(u32, usize)>,
    write_counts: BTreeMap<u32, usize>,
    requests: Vec<u32>,
    writes: Vec<u32>,
    read_batches: Vec<(u32, usize)>,
    write_batches: Vec<(u32, usize)>,
}

impl MemoryDisk {
    fn new() -> Self {
        let mut disk = Self {
            sectors: BTreeMap::new(),
            count: DEVICE_SECTORS,
            fail_lba: None,
            fail_write_lba: None,
            fail_write_once_lba: None,
            fail_write_at_nth_lba: None,
            fail_write_from_nth_lba: None,
            write_counts: BTreeMap::new(),
            requests: Vec::new(),
            writes: Vec::new(),
            read_batches: Vec::new(),
            write_batches: Vec::new(),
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

    fn set_cluster_entry_at(
        &mut self,
        cluster: u16,
        slot: usize,
        name: &[u8; 11],
        attributes: u8,
        start_cluster: u16,
        size: u32,
    ) {
        let sectors_per_cluster = self
            .sectors
            .get(&0)
            .map(|boot| u32::from(boot[13]))
            .unwrap_or(1);
        let lba = DATA_START
            + (u32::from(cluster) - 2) * sectors_per_cluster
            + (slot * 32 / SECTOR_SIZE) as u32;
        let sector = self.sectors.entry(lba).or_insert([0; SECTOR_SIZE]);
        let offset = slot * 32 % SECTOR_SIZE;
        sector[offset..offset + 32].fill(0);
        sector[offset..offset + 11].copy_from_slice(name);
        sector[offset + 11] = attributes;
        put_u16(sector, offset + 26, start_cluster);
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
        self.writes.clear();
        self.write_counts.clear();
        self.read_batches.clear();
        self.write_batches.clear();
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
        self.writes.push(lba);
        let attempt = self.write_counts.entry(lba).or_default();
        *attempt += 1;
        let attempt = *attempt;
        if lba >= self.count {
            return Err(DeviceError::OutOfRange);
        }
        if self.fail_write_at_nth_lba == Some((lba, attempt)) {
            self.fail_write_at_nth_lba = None;
            return Err(DeviceError::Io);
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

    fn read_sectors(&mut self, lba: u32, buffer: &mut [u8]) -> Result<(), Self::Error> {
        assert_eq!(buffer.len() % SECTOR_SIZE, 0);
        self.read_batches.push((lba, buffer.len() / SECTOR_SIZE));
        for (index, bytes) in buffer.chunks_exact_mut(SECTOR_SIZE).enumerate() {
            let sector: &mut [u8; SECTOR_SIZE] = bytes.try_into().unwrap();
            self.read_sector(lba + index as u32, sector)?;
        }
        Ok(())
    }

    fn write_sectors(&mut self, lba: u32, buffer: &[u8]) -> Result<(), Self::Error> {
        assert_eq!(buffer.len() % SECTOR_SIZE, 0);
        self.write_batches.push((lba, buffer.len() / SECTOR_SIZE));
        for (index, bytes) in buffer.chunks_exact(SECTOR_SIZE).enumerate() {
            let sector: &[u8; SECTOR_SIZE] = bytes.try_into().unwrap();
            self.write_sector(lba + index as u32, sector)?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

struct LegacyDevice<'a>(&'a mut MemoryDisk);

impl SectorDevice for LegacyDevice<'_> {
    type Error = DeviceError;

    fn sector_count(&self) -> u32 {
        self.0.sector_count()
    }

    fn read_sector(&mut self, lba: u32, sector: &mut [u8; SECTOR_SIZE]) -> Result<(), Self::Error> {
        self.0.read_sector(lba, sector)
    }

    fn write_sector(&mut self, lba: u32, sector: &[u8; SECTOR_SIZE]) -> Result<(), Self::Error> {
        self.0.write_sector(lba, sector)
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        self.0.flush()
    }
}

const TEST_PARTITION_START: u32 = 2_048;
const TEST_PARTITION_SECTORS: u32 = DEVICE_SECTORS;

fn partitioned_disk(partition_type: u8) -> MemoryDisk {
    let mut disk = MemoryDisk::new();
    let original = std::mem::take(&mut disk.sectors);
    for (relative_lba, mut sector) in original {
        if relative_lba == 0 {
            put_u32(&mut sector, 28, TEST_PARTITION_START);
        }
        disk.sectors
            .insert(TEST_PARTITION_START + relative_lba, sector);
    }
    disk.count = TEST_PARTITION_START + TEST_PARTITION_SECTORS + 1;
    disk.sectors
        .insert(TEST_PARTITION_START - 1, [0xa5; SECTOR_SIZE]);
    disk.sectors.insert(
        TEST_PARTITION_START + TEST_PARTITION_SECTORS,
        [0x5a; SECTOR_SIZE],
    );

    let mut mbr = [0u8; SECTOR_SIZE];
    write_mbr_entry(
        &mut mbr,
        0,
        0x80,
        partition_type,
        TEST_PARTITION_START,
        TEST_PARTITION_SECTORS,
    );
    mbr[510] = 0x55;
    mbr[511] = 0xaa;
    disk.sectors.insert(0, mbr);
    disk
}

fn write_mbr_entry(
    mbr: &mut [u8; SECTOR_SIZE],
    slot: usize,
    status: u8,
    partition_type: u8,
    start_lba: u32,
    sector_count: u32,
) {
    let offset = 446 + slot * 16;
    mbr[offset] = status;
    mbr[offset + 4] = partition_type;
    put_u32(mbr, offset + 8, start_lba);
    put_u32(mbr, offset + 12, sector_count);
}

fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn lfn_slots(name: &str, short_name: &[u8; 11]) -> Vec<[u8; 32]> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let slot_count = units.len().div_ceil(13);
    let mut padded = vec![0xffff; slot_count * 13];
    padded[..units.len()].copy_from_slice(&units);
    if units.len() < padded.len() {
        padded[units.len()] = 0;
    }
    let checksum = short_name
        .iter()
        .fold(0u8, |sum, byte| sum.rotate_right(1).wrapping_add(*byte));
    let offsets = [1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    (1..=slot_count)
        .rev()
        .map(|ordinal| {
            let mut entry = [0u8; 32];
            entry[0] = ordinal as u8 | if ordinal == slot_count { 0x40 } else { 0 };
            entry[11] = 0x0f;
            entry[13] = checksum;
            for (index, offset) in offsets.iter().copied().enumerate() {
                put_u16(&mut entry, offset, padded[(ordinal - 1) * 13 + index]);
            }
            entry
        })
        .collect()
}

fn set_root_raw_entry(disk: &mut MemoryDisk, slot: usize, entry: &[u8; 32]) {
    let lba = ROOT_START + (slot * 32 / SECTOR_SIZE) as u32;
    let offset = slot * 32 % SECTOR_SIZE;
    disk.sectors.entry(lba).or_insert([0; SECTOR_SIZE])[offset..offset + 32].copy_from_slice(entry);
}

fn root_raw_entry(disk: &MemoryDisk, slot: usize) -> [u8; 32] {
    let lba = ROOT_START + (slot * 32 / SECTOR_SIZE) as u32;
    let offset = slot * 32 % SECTOR_SIZE;
    let sector = disk.sectors.get(&lba).copied().unwrap_or([0; SECTOR_SIZE]);
    sector[offset..offset + 32].try_into().unwrap()
}

fn set_cluster_raw_entry(disk: &mut MemoryDisk, cluster: u16, slot: usize, entry: &[u8; 32]) {
    let sectors_per_cluster = u32::from(disk.sectors.get(&0).unwrap()[13]);
    let lba = DATA_START
        + (u32::from(cluster) - 2) * sectors_per_cluster
        + (slot * 32 / SECTOR_SIZE) as u32;
    let offset = slot * 32 % SECTOR_SIZE;
    disk.sectors.entry(lba).or_insert([0; SECTOR_SIZE])[offset..offset + 32].copy_from_slice(entry);
}

fn mounted(disk: &mut MemoryDisk) -> Volume {
    Volume::mount(disk).expect("fixture is a valid FAT16 volume")
}

fn install_nested_fixture(disk: &mut MemoryDisk) {
    disk.set_root_entry_at(1, b"WEB        ", 0x10, 4, 0);
    disk.set_fat_entry(4, 7);
    disk.set_fat_entry(7, 0xffff);
    disk.set_fat_entry(5, 0xffff);
    disk.set_fat_entry(6, 0xffff);

    disk.set_cluster_entry_at(4, 0, b".          ", 0x10, 4, 0);
    disk.set_cluster_entry_at(4, 1, b"..         ", 0x10, 0, 0);
    for slot in 2..16 {
        disk.set_cluster_entry_at(4, slot, b"OTHER   TXT", 0x20, 0, 0);
    }
    disk.set_cluster_entry_at(7, 0, b".          ", 0x10, 4, 0);
    disk.set_cluster_entry_at(7, 1, b"..         ", 0x10, 0, 0);
    disk.set_cluster_entry_at(7, 2, b"ASSETS     ", 0x0f, 0, 0);
    disk.set_cluster_entry_at(7, 3, b"ASSETS     ", 0x08, 0, 0);
    disk.set_cluster_entry_at(7, 4, b"ASSETS     ", 0x10, 5, 0);

    disk.set_cluster_entry_at(5, 0, b".          ", 0x10, 5, 0);
    disk.set_cluster_entry_at(5, 1, b"..         ", 0x10, 4, 0);
    disk.set_cluster_entry_at(5, 2, b"NOTE    TXT", 0x20, 6, 21);
    let mut data = [0u8; SECTOR_SIZE];
    data[..21].copy_from_slice(b"nested directory data");
    disk.sectors.insert(DATA_START + 4, data);
}

fn install_empty_root_directory(disk: &mut MemoryDisk, name: &[u8; 11], cluster: u16) {
    disk.set_root_entry_at(1, name, 0x10, cluster, 0);
    disk.set_fat_entry(cluster, 0xffff);
    disk.set_cluster_entry_at(cluster, 0, b".          ", 0x10, cluster, 0);
    disk.set_cluster_entry_at(cluster, 1, b"..         ", 0x10, 0, 0);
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
fn contiguous_file_data_uses_multi_sector_reads_and_writes_without_touching_output_tail() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let mut file = volume.create_file(&mut disk, "BATCH.TXT").unwrap();
    let payload = (0..MAX_WRITE_BYTES)
        .map(|index| (index * 29 + 7) as u8)
        .collect::<Vec<_>>();

    disk.clear_requests();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, &payload),
        Ok(payload.len())
    );
    assert!(disk.write_batches.contains(&(DATA_START + 2, 8)));

    let reopened = volume.open_file(&mut disk, "BATCH.TXT").unwrap();
    let mut output = vec![0xa5; payload.len() + 13];
    disk.clear_requests();
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 0, &mut output),
        Ok(payload.len())
    );
    assert_eq!(&output[..payload.len()], payload);
    assert_eq!(&output[payload.len()..], &[0xa5; 13]);
    assert!(disk.read_batches.contains(&(DATA_START + 2, 8)));

    output.fill(0xa5);
    disk.clear_requests();
    assert_eq!(
        volume.read_file(&mut disk, "BATCH.TXT", &mut output),
        Ok(payload.len())
    );
    assert_eq!(&output[..payload.len()], payload);
    assert_eq!(&output[payload.len()..], &[0xa5; 13]);
    assert!(disk.read_batches.contains(&(DATA_START + 2, 8)));
}

#[test]
fn fragmented_file_clusters_split_batches_and_positioned_writes_preserve_the_chain() {
    let mut read_disk = MemoryDisk::new();
    read_disk.set_fat_entry(2, 4);
    read_disk.set_fat_entry(4, 0xffff);
    read_disk.set_root_entry(b"INIT    ELF", 0x20, 2, 1_024);
    read_disk.sectors.insert(DATA_START, [0x21; SECTOR_SIZE]);
    read_disk
        .sectors
        .insert(DATA_START + 2, [0x42; SECTOR_SIZE]);
    let read_volume = mounted(&mut read_disk);
    let mut output = [0xa5; 1_024];
    read_disk.clear_requests();
    assert_eq!(
        read_volume.read_file(&mut read_disk, "INIT.ELF", &mut output),
        Ok(output.len())
    );
    assert_eq!(&output[..SECTOR_SIZE], &[0x21; SECTOR_SIZE]);
    assert_eq!(&output[SECTOR_SIZE..], &[0x42; SECTOR_SIZE]);
    assert_eq!(
        read_disk.read_batches,
        [(DATA_START, 1), (DATA_START + 2, 1)]
    );

    let mut write_disk = MemoryDisk::new();
    let write_volume = mounted(&mut write_disk);
    let mut file = write_volume
        .create_file(&mut write_disk, "FRAG.TXT")
        .unwrap();
    let original = [0x19; SECTOR_SIZE * 2];
    assert_eq!(
        write_volume.write_file_at(&mut write_disk, &mut file, 0, &original),
        Ok(original.len())
    );
    write_disk.set_fat_entry(4, 6);
    write_disk.set_fat_entry(6, 0xffff);
    write_disk.set_fat_entry(5, 0);
    write_disk.clear_requests();
    let replacement = [0x73; SECTOR_SIZE * 2];
    assert_eq!(
        write_volume.write_file_positioned(&mut write_disk, &mut file, 0, &replacement),
        Ok(replacement.len())
    );
    assert_eq!(
        write_disk.write_batches,
        [(DATA_START + 2, 1), (DATA_START + 4, 1)]
    );
    let reopened = write_volume.open_file(&mut write_disk, "FRAG.TXT").unwrap();
    let mut readback = [0; SECTOR_SIZE * 2];
    assert_eq!(
        write_volume.read_file_at(&mut write_disk, reopened, 0, &mut readback),
        Ok(readback.len())
    );
    assert_eq!(readback, replacement);
}

#[test]
fn legacy_single_sector_devices_use_the_default_batch_fallback() {
    let mut disk = MemoryDisk::new();
    disk.set_fat_entry(3, 4);
    disk.set_fat_entry(4, 5);
    disk.set_fat_entry(5, 0xffff);
    disk.set_root_entry(b"INIT    ELF", 0x20, 2, SECTOR_SIZE as u32 * 4);
    for index in 0..4u32 {
        disk.sectors
            .insert(DATA_START + index, [index as u8 + 1; SECTOR_SIZE]);
    }
    let volume = mounted(&mut disk);
    let file = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    disk.clear_requests();

    let mut legacy = LegacyDevice(&mut disk);
    let mut output = [0; SECTOR_SIZE * 4];
    assert_eq!(
        volume.read_file_at(&mut legacy, file, 0, &mut output),
        Ok(output.len())
    );
    for index in 0..4 {
        assert_eq!(
            &output[index * SECTOR_SIZE..(index + 1) * SECTOR_SIZE],
            &[index as u8 + 1; SECTOR_SIZE]
        );
    }
    assert!(legacy.0.requests.contains(&DATA_START));
    assert!(legacy.0.requests.contains(&(DATA_START + 3)));
    assert!(legacy.0.read_batches.is_empty());

    let mut legacy_file = volume.create_file(&mut legacy, "LEGACY.TXT").unwrap();
    let payload = [0x6d; SECTOR_SIZE * 4];
    legacy.0.clear_requests();
    assert_eq!(
        volume.write_file_at(&mut legacy, &mut legacy_file, 0, &payload),
        Ok(payload.len())
    );
    assert!(legacy.0.write_batches.is_empty());
    assert!(legacy.0.writes.windows(4).any(|sectors| {
        sectors[1] == sectors[0] + 1 && sectors[2] == sectors[1] + 1 && sectors[3] == sectors[2] + 1
    }));
    let reopened = volume.open_file(&mut legacy, "LEGACY.TXT").unwrap();
    let mut readback = [0; SECTOR_SIZE * 4];
    assert_eq!(
        volume.read_file_at(&mut legacy, reopened, 0, &mut readback),
        Ok(readback.len())
    );
    assert_eq!(readback, payload);
}

#[test]
fn batched_lba_range_is_rejected_before_any_data_sector_io() {
    let mut disk = MemoryDisk::new();
    disk.set_fat_entry(3, 4);
    disk.set_fat_entry(4, 0xffff);
    disk.set_root_entry(b"INIT    ELF", 0x20, 2, SECTOR_SIZE as u32 * 3);
    let volume = mounted(&mut disk);
    let file = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    disk.clear_requests();
    disk.count = DATA_START + 1;

    let mut output = [0xa5; SECTOR_SIZE * 3];
    assert_eq!(
        volume.read_file_at(&mut disk, file, 0, &mut output),
        Err(Error::VolumeOutOfRange)
    );
    assert!(disk.requests.iter().all(|lba| *lba < DATA_START));
    assert!(disk.read_batches.is_empty());
    assert_eq!(output, [0xa5; SECTOR_SIZE * 3]);

    let mut write_disk = MemoryDisk::new();
    let write_volume = mounted(&mut write_disk);
    let mut write_file = write_volume
        .create_file(&mut write_disk, "RANGE.TXT")
        .unwrap();
    let original = [0x35; SECTOR_SIZE];
    assert_eq!(
        write_volume.write_file_at(&mut write_disk, &mut write_file, 0, &original),
        Ok(original.len())
    );
    write_disk.clear_requests();
    write_disk.count = DATA_START + 4;
    let extension = [0xc7; SECTOR_SIZE * 2];
    assert_eq!(
        write_volume.write_file_at(&mut write_disk, &mut write_file, SECTOR_SIZE, &extension),
        Err(Error::VolumeOutOfRange)
    );
    assert!(write_disk.write_batches.is_empty());
    assert!(write_disk.writes.is_empty());
    assert_eq!(write_file.len(), SECTOR_SIZE);
    assert_eq!(write_disk.sectors.get(&(DATA_START + 2)), Some(&original));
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
fn opens_a_multilevel_path_through_a_chained_subdirectory_and_reads_exact_bytes() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let volume = mounted(&mut disk);
    disk.clear_requests();

    let file = volume
        .open_file(&mut disk, "web/assets/note.txt")
        .expect("nested lowercase path resolves case-insensitively");
    assert_eq!(file.len(), 21);
    let mut output = [0xa5; 24];
    assert_eq!(volume.read_file_at(&mut disk, file, 0, &mut output), Ok(21));
    assert_eq!(&output[..21], b"nested directory data");
    assert_eq!(&output[21..], &[0xa5; 3]);
    assert!(disk.requests.contains(&(DATA_START + 2)));
    assert!(disk.requests.contains(&(DATA_START + 5)));
    assert!(disk.requests.iter().all(|lba| *lba < disk.count));
}

#[test]
fn lists_root_and_nested_directories_with_short_names_and_metadata() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let volume = mounted(&mut disk);
    let empty = DirectoryEntry {
        name: [0xa5; 11],
        attributes: 0xa5,
        size: 0xa5a5_a5a5,
    };
    let mut root = [empty; 16];
    assert_eq!(volume.list_directory(&mut disk, "", &mut root), Ok(2));
    assert_eq!(root[0].name, *b"INIT    ELF");
    assert_eq!(root[0].attributes, 0x20);
    assert_eq!(root[0].size, 600);
    assert_eq!(root[1].name, *b"WEB        ");
    assert_eq!(root[1].attributes, 0x10);
    assert_eq!(root[1].size, 0);
    assert_eq!(root[2], empty, "entries beyond count stay untouched");

    let mut web = [empty; 16];
    assert_eq!(volume.list_directory(&mut disk, "web", &mut web), Ok(15));
    assert_eq!(web[0].name, *b"OTHER   TXT");
    assert_eq!(web[14].name, *b"ASSETS     ");
    assert_eq!(web[14].attributes, 0x10);

    let mut assets = [empty; 4];
    assert_eq!(
        volume.list_directory(&mut disk, "WEB/ASSETS", &mut assets),
        Ok(1)
    );
    assert_eq!(assets[0].name, *b"NOTE    TXT");
    assert_eq!(assets[0].attributes, 0x20);
    assert_eq!(assets[0].size, 21);
    assert!(disk.writes.is_empty(), "directory listing is read-only");
}

#[test]
fn stats_root_directories_and_nested_files_without_writing() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let volume = mounted(&mut disk);

    let root = volume.stat_path(&mut disk, "").unwrap();
    assert_eq!(root.name, *b"           ");
    assert_eq!(root.attributes, 0x10);
    assert_eq!(root.size, 0);

    let web = volume.stat_path(&mut disk, "web").unwrap();
    assert_eq!(web.name, *b"WEB        ");
    assert_eq!(web.attributes, 0x10);
    assert_eq!(web.size, 0);

    let note = volume.stat_path(&mut disk, "web/assets/note.txt").unwrap();
    assert_eq!(note.name, *b"NOTE    TXT");
    assert_eq!(note.attributes, 0x20);
    assert_eq!(note.size, 21);
    assert!(disk.writes.is_empty(), "stat must remain read-only");
}

#[test]
fn stat_rejects_traversal_missing_paths_and_non_directory_prefixes() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let volume = mounted(&mut disk);
    disk.clear_requests();

    assert_eq!(
        volume.stat_path(&mut disk, "WEB/../NOTE.TXT"),
        Err(Error::InvalidPath)
    );
    assert!(disk.requests.is_empty(), "invalid paths must cause no I/O");
    assert_eq!(
        volume.stat_path(&mut disk, "WEB/MISSING.TXT"),
        Err(Error::FileNotFound)
    );
    assert_eq!(
        volume.stat_path(&mut disk, "INIT.ELF/CHILD.TXT"),
        Err(Error::NotDirectory)
    );
    assert!(disk.writes.is_empty());
}

#[test]
fn directory_pages_resume_at_the_next_visible_entry_and_stop_at_eof() {
    let mut disk = MemoryDisk::new();
    for index in 0..40usize {
        let name: [u8; 11] = format!("F{index:07}TXT").into_bytes().try_into().unwrap();
        disk.set_root_entry_at(index + 1, &name, 0x20, 0, index as u32);
    }
    let volume = mounted(&mut disk);
    let empty = DirectoryEntry {
        name: [0xa5; 11],
        attributes: 0xa5,
        size: 0xa5a5_a5a5,
    };
    let mut output = [empty; 32];

    let first = volume
        .list_directory_page(&mut disk, "", 0, &mut output)
        .unwrap();
    assert_eq!(first.count, 32);
    assert_eq!(first.next_cursor, 32);
    assert_eq!(output[0].name, *b"INIT    ELF");
    assert_eq!(output[31].name, *b"F0000030TXT");
    assert_eq!(output[31].size, 30);

    output.fill(empty);
    let second = volume
        .list_directory_page(&mut disk, "", first.next_cursor, &mut output)
        .unwrap();
    assert_eq!(second.count, 9);
    assert_eq!(second.next_cursor, 41);
    assert_eq!(output[0].name, *b"F0000031TXT");
    assert_eq!(output[8].name, *b"F0000039TXT");
    assert_eq!(
        output[9], empty,
        "entries beyond the returned count stay untouched"
    );

    let end = volume
        .list_directory_page(&mut disk, "", second.next_cursor, &mut output)
        .unwrap();
    assert_eq!(end.count, 0);
    assert_eq!(end.next_cursor, 41);
    assert!(disk.writes.is_empty(), "pagination must remain read-only");
}

#[test]
fn directory_pages_reject_unbounded_cursors_and_empty_output_before_disk_io() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.clear_requests();
    assert_eq!(
        volume.list_directory_page(
            &mut disk,
            "",
            4_097,
            &mut [DirectoryEntry {
                name: [0; 11],
                attributes: 0,
                size: 0,
            }; 1]
        ),
        Err(Error::DirectoryTooLarge)
    );
    assert_eq!(
        volume.list_directory_page(&mut disk, "", 0, &mut []),
        Err(Error::DirectoryOutputTooSmall)
    );
    assert!(disk.requests.is_empty());
    assert!(disk.writes.is_empty());
}

#[test]
fn directory_listing_rejects_bad_paths_files_small_buffers_and_cluster_loops() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let volume = mounted(&mut disk);
    let mut entries = [DirectoryEntry {
        name: [0; 11],
        attributes: 0,
        size: 0,
    }; 32];
    disk.clear_requests();
    assert_eq!(
        volume.list_directory(&mut disk, "WEB/../INIT.ELF", &mut entries),
        Err(Error::InvalidPath)
    );
    assert!(disk.requests.is_empty(), "invalid paths must cause no I/O");
    assert_eq!(
        volume.list_directory(&mut disk, "INIT.ELF", &mut entries),
        Err(Error::NotDirectory)
    );

    let mut too_small = [entries[0]; 1];
    assert_eq!(
        volume.list_directory(&mut disk, "WEB", &mut too_small),
        Err(Error::DirectoryOutputTooSmall)
    );
    assert!(disk.writes.is_empty());

    let mut looping_disk = MemoryDisk::new();
    install_nested_fixture(&mut looping_disk);
    looping_disk.set_fat_entry(4, 4);
    let looping_volume = mounted(&mut looping_disk);
    assert_eq!(
        looping_volume.list_directory(&mut looping_disk, "WEB", &mut entries),
        Err(Error::ClusterLoop)
    );
    assert!(looping_disk
        .requests
        .iter()
        .all(|lba| *lba < looping_disk.count));
    assert!(looping_disk.writes.is_empty());
}

#[test]
fn rejects_traversal_empty_components_and_paths_deeper_than_the_bound_before_io() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.clear_requests();
    for path in [
        "/INIT.ELF",
        "WEB//NOTE.TXT",
        "WEB/./NOTE.TXT",
        "WEB/../INIT.ELF",
        "WEB/NOTE.",
        "A/B/C/D/E.TXT",
        "WEB/NOTE.TXT/",
    ] {
        assert_eq!(
            volume.open_file(&mut disk, path),
            Err(Error::InvalidPath),
            "path={path}"
        );
    }
    assert!(
        disk.requests.is_empty(),
        "invalid paths must cause no disk reads"
    );

    assert_eq!(
        volume.open_file(&mut disk, "WEB/TOOLONG99.TXT"),
        Err(Error::FileNotFound)
    );

    let component = "界".repeat(fat16::MAX_LFN_CODE_UNITS);
    let maximum = [component.as_str(); 4].join("/");
    assert_eq!(maximum.len(), fat16::MAX_PATH_BYTES);
    assert_eq!(
        volume.open_file(&mut disk, &maximum),
        Err(Error::FileNotFound)
    );
}

#[test]
fn normalizes_absolute_relative_dot_and_parent_paths_within_the_four_component_limit() {
    let (absolute, absolute_len) = fat16::normalize_path("/web/assets/../note.txt", "OTHER")
        .expect("absolute paths start at the FAT16 root");
    assert_eq!(&absolute[..absolute_len], b"WEB/NOTE.TXT");

    let (relative, relative_len) = fat16::normalize_path("../note.txt", "WEB/ASSETS")
        .expect("parent components resolve against the cwd");
    assert_eq!(&relative[..relative_len], b"WEB/NOTE.TXT");

    let (current, current_len) =
        fat16::normalize_path("./note.txt", "web/assets").expect("dot components preserve the cwd");
    assert_eq!(&current[..current_len], b"WEB/ASSETS/NOTE.TXT");

    let (root, root_len) = fat16::normalize_path("../../../../", "WEB/ASSETS")
        .expect("parent traversal remains bounded at the root");
    assert_eq!(root_len, 0);
    assert!(root.iter().all(|byte| *byte == 0));

    let (absolute_root, absolute_root_len) =
        fat16::normalize_path("/", "WEB/ASSETS").expect("slash names the volume root");
    assert_eq!(absolute_root_len, 0);
    assert!(absolute_root.iter().all(|byte| *byte == 0));
}

#[test]
fn preserves_lfn_case_while_keeping_short_path_components_canonical() {
    let (absolute, absolute_len) =
        fat16::normalize_path("web/Project Archive/Quarterly Reports", "")
            .expect("ASCII LFN components normalize without losing display case");
    assert_eq!(
        &absolute[..absolute_len],
        b"WEB/Project Archive/Quarterly Reports"
    );

    let (relative, relative_len) =
        fat16::normalize_path("../Final Release", "WEB/Project Archive/Quarterly Reports")
            .expect("relative paths retain the cwd's LFN display case");
    assert_eq!(
        &relative[..relative_len],
        b"WEB/Project Archive/Final Release"
    );
}

#[test]
fn normalized_lfn_path_keeps_directory_display_case_when_created_and_listed() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let volume = mounted(&mut disk);
    let (path, path_len) =
        fat16::normalize_path("web/Project Archive/Quarterly Reports/Final Release", "")
            .expect("normalize the same path form used by filesystem syscalls");
    let path = core::str::from_utf8(&path[..path_len]).unwrap();

    volume
        .create_directories(&mut disk, path)
        .expect("normalized path creates all LFN directory levels");
    let mut page = [fat16::LongDirectoryEntry {
        name: [0; fat16::MAX_LFN_NAME_BYTES + 1],
        short_name: [0; 11],
        attributes: 0,
        size: 0,
        has_long_name: 0,
    }; 32];
    let listing = volume
        .list_directory_long_page(
            &mut disk,
            "WEB/Project Archive/Quarterly Reports",
            0,
            &mut page,
        )
        .unwrap();
    assert!(page[..listing.count].iter().any(|entry| {
        &entry.name[.."Final Release".len()] == b"Final Release" && entry.attributes & 0x10 != 0
    }));
}

#[test]
fn reads_and_lists_a_multislot_lfn_with_spaces_across_a_root_sector_boundary() {
    let mut disk = MemoryDisk::new();
    let alias = *b"LONGDO~1TXT";
    let slots = lfn_slots("Long Document.txt", &alias);
    for slot in 1..15 {
        set_root_raw_entry(&mut disk, slot, &[0xe5; 32]);
    }
    set_root_raw_entry(&mut disk, 15, &slots[0]);
    set_root_raw_entry(&mut disk, 16, &slots[1]);
    disk.set_root_entry_at(17, &alias, 0x20, 2, 600);
    let volume = mounted(&mut disk);

    let metadata = volume.stat_path(&mut disk, "Long Document.txt").unwrap();
    assert_eq!(metadata.name, alias);
    let file = volume.open_file(&mut disk, "long document.TXT").unwrap();
    assert_eq!(file.len(), 600);
    let mut bytes = [0u8; 4];
    assert_eq!(volume.read_file_at(&mut disk, file, 0, &mut bytes), Ok(4));
    assert_eq!(bytes, [0, 17, 34, 51]);

    let mut page = [fat16::LongDirectoryEntry {
        name: [0; fat16::MAX_LFN_NAME_BYTES + 1],
        short_name: [0; 11],
        attributes: 0,
        size: 0,
        has_long_name: 0,
    }; 1];
    let first = volume
        .list_directory_long_page(&mut disk, "", 0, &mut page)
        .unwrap();
    assert_eq!((first.count, first.next_cursor), (1, 1));
    let second = volume
        .list_directory_long_page(&mut disk, "", first.next_cursor, &mut page)
        .unwrap();
    assert_eq!((second.count, second.next_cursor), (1, 2));
    assert_eq!(page[0].has_long_name, 1);
    assert_eq!(
        &page[0].name[.."Long Document.txt".len()],
        b"Long Document.txt"
    );
    assert_eq!(page[0].short_name, alias);
    let end = volume
        .list_directory_long_page(&mut disk, "", second.next_cursor, &mut page)
        .unwrap();
    assert_eq!((end.count, end.next_cursor), (0, 2));
}

#[test]
fn corrupt_lfn_checksum_falls_back_to_short_alias_without_misnaming_the_entry() {
    let mut disk = MemoryDisk::new();
    let alias = *b"LONGDO~1TXT";
    let mut slots = lfn_slots("Long Document.txt", &alias);
    slots[0][13] ^= 0xff;
    set_root_raw_entry(&mut disk, 1, &slots[0]);
    set_root_raw_entry(&mut disk, 2, &slots[1]);
    disk.set_root_entry_at(3, &alias, 0x20, 2, 600);
    let volume = mounted(&mut disk);

    assert_eq!(
        volume.stat_path(&mut disk, "Long Document.txt"),
        Err(Error::FileNotFound)
    );
    assert_eq!(
        volume.stat_path(&mut disk, "LONGDO~1.TXT").unwrap().name,
        alias
    );
    let mut page = [fat16::LongDirectoryEntry {
        name: [0; fat16::MAX_LFN_NAME_BYTES + 1],
        short_name: [0; 11],
        attributes: 0,
        size: 0,
        has_long_name: 0,
    }; 8];
    let result = volume
        .list_directory_long_page(&mut disk, "", 0, &mut page)
        .unwrap();
    let entry = page[..result.count]
        .iter()
        .find(|entry| entry.short_name == alias)
        .unwrap();
    assert_eq!(entry.has_long_name, 0);
    assert_eq!(&entry.name[..12], b"LONGDO~1.TXT");
}

#[test]
fn malformed_lfn_ordinals_and_missing_last_marker_fall_back_to_the_short_alias() {
    let alias = *b"LONGDO~1TXT";
    let mut malformed_sequences = Vec::new();

    let mut wrong_ordinal = lfn_slots("Long Document.txt", &alias);
    wrong_ordinal[1][0] = 2;
    malformed_sequences.push(wrong_ordinal);

    let mut missing_last = lfn_slots("Long Document.txt", &alias);
    missing_last[0][0] &= !0x40;
    malformed_sequences.push(missing_last);

    for slots in malformed_sequences {
        let mut disk = MemoryDisk::new();
        set_root_raw_entry(&mut disk, 1, &slots[0]);
        set_root_raw_entry(&mut disk, 2, &slots[1]);
        disk.set_root_entry_at(3, &alias, 0x20, 2, 600);
        let volume = mounted(&mut disk);

        assert_eq!(
            volume.stat_path(&mut disk, "Long Document.txt"),
            Err(Error::FileNotFound)
        );
        assert_eq!(
            volume.stat_path(&mut disk, "LONGDO~1.TXT").unwrap().name,
            alias
        );
        let mut page = [fat16::LongDirectoryEntry {
            name: [0; fat16::MAX_LFN_NAME_BYTES + 1],
            short_name: [0; 11],
            attributes: 0,
            size: 0,
            has_long_name: 0,
        }; 8];
        let result = volume
            .list_directory_long_page(&mut disk, "", 0, &mut page)
            .unwrap();
        let entry = page[..result.count]
            .iter()
            .find(|entry| entry.short_name == alias)
            .unwrap();
        assert_eq!(entry.has_long_name, 0);
        assert_eq!(&entry.name[..12], b"LONGDO~1.TXT");
    }
}

#[test]
fn creates_writes_and_reopens_ascii_long_filename_through_long_name_and_alias() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let name = "This is a long name.txt";
    let alias = *b"THISIS~1TXT";
    let mut created = volume.create_file(&mut disk, name).unwrap();

    let root = disk.sectors.get(&ROOT_START).unwrap();
    let first_lfn = &root[32..64];
    let second_lfn = &root[64..96];
    let short_entry = &root[96..128];
    let checksum = alias
        .iter()
        .fold(0u8, |sum, byte| sum.rotate_right(1).wrapping_add(*byte));
    assert_eq!(first_lfn[0], 0x42);
    assert_eq!(second_lfn[0], 1);
    assert_eq!(first_lfn[11], 0x0f);
    assert_eq!(second_lfn[11], 0x0f);
    assert_eq!(first_lfn[13], checksum);
    assert_eq!(second_lfn[13], checksum);
    assert_eq!(&short_entry[..11], &alias);
    assert_eq!(short_entry[11], 0x20);
    assert_eq!(root[128], 0, "the next end marker must remain intact");

    let payload = b"written through the LFN";
    assert_eq!(
        volume.write_file_at(&mut disk, &mut created, 0, payload),
        Ok(payload.len())
    );
    let long_file = volume
        .open_file(&mut disk, "this IS a long name.TXT")
        .unwrap();
    let alias_file = volume.open_file(&mut disk, "THISIS~1.TXT").unwrap();
    assert_eq!(long_file.len(), payload.len());
    assert_eq!(alias_file.len(), payload.len());
    let mut readback = [0u8; 32];
    assert_eq!(
        volume.read_file_at(&mut disk, long_file, 0, &mut readback),
        Ok(payload.len())
    );
    assert_eq!(&readback[..payload.len()], payload);
    assert_eq!(volume.stat_path(&mut disk, name).unwrap().name, alias);
    let mut entries = [fat16::LongDirectoryEntry {
        name: [0; fat16::MAX_LFN_NAME_BYTES + 1],
        short_name: [0; 11],
        attributes: 0,
        size: 0,
        has_long_name: 0,
    }; 8];
    let page = volume
        .list_directory_long_page(&mut disk, "", 0, &mut entries)
        .unwrap();
    let listed = entries[..page.count]
        .iter()
        .find(|entry| entry.short_name == alias)
        .unwrap();
    assert_eq!(listed.has_long_name, 1);
    assert_eq!(&listed.name[..name.len()], name.as_bytes());
}

#[test]
fn generated_short_alias_skips_collisions_with_short_names_and_existing_long_names() {
    let mut disk = MemoryDisk::new();
    disk.set_root_entry_at(1, b"COLLIS~1TXT", 0x20, 0, 0);
    let existing_alias = *b"OTHER~1 TXT";
    let existing_lfn = lfn_slots("COLLIS~2.TXT", &existing_alias);
    set_root_raw_entry(&mut disk, 2, &existing_lfn[0]);
    disk.set_root_entry_at(3, &existing_alias, 0x20, 0, 0);
    let volume = mounted(&mut disk);

    let created = volume.create_file(&mut disk, "Collision Name.txt").unwrap();
    let root = disk.sectors.get(&ROOT_START).unwrap();
    let short_entry = &root[6 * 32..7 * 32];
    assert_eq!(&short_entry[..11], b"COLLIS~3TXT");
    assert_eq!(created.len(), 0);
    let writes_before_duplicate = disk.writes.len();
    assert_eq!(
        volume.create_file(&mut disk, "collision name.TXT"),
        Err(Error::FileExists)
    );
    assert_eq!(disk.writes.len(), writes_before_duplicate);
    assert!(volume.open_file(&mut disk, "COLLIS~3.TXT").is_ok());
}

#[test]
fn writes_valid_lfn_sequences_for_13_14_and_255_byte_names() {
    for name in [
        "ABCDEFGHIJKLM".to_owned(),
        "ABCDEFGHIJKLMN".to_owned(),
        "Z".repeat(255),
    ] {
        let mut disk = MemoryDisk::new();
        let volume = mounted(&mut disk);
        let created = volume.create_file(&mut disk, &name).unwrap();
        assert!(created.is_empty());

        let lfn_count = name.len().div_ceil(13);
        let mut alias = [0u8; 11];
        for index in 0..lfn_count {
            let entry = root_raw_entry(&disk, index + 1);
            let expected_ordinal = (lfn_count - index) as u8 | if index == 0 { 0x40 } else { 0 };
            assert_eq!(entry[0], expected_ordinal, "name length={}", name.len());
            assert_eq!(entry[11], 0x0f);
            assert_eq!(entry[12], 0);
            assert_eq!(&entry[26..28], &[0, 0]);
        }
        let short_entry = root_raw_entry(&disk, lfn_count + 1);
        alias.copy_from_slice(&short_entry[..11]);
        let alias_base_end = alias[..8]
            .iter()
            .position(|byte| *byte == b' ')
            .unwrap_or(8);
        let alias_ext_end = alias[8..]
            .iter()
            .position(|byte| *byte == b' ')
            .map(|length| 8 + length)
            .unwrap_or(11);
        let alias_path = if alias_ext_end == 8 {
            String::from_utf8(alias[..alias_base_end].to_vec()).unwrap()
        } else {
            format!(
                "{}.{}",
                String::from_utf8(alias[..alias_base_end].to_vec()).unwrap(),
                String::from_utf8(alias[8..alias_ext_end].to_vec()).unwrap()
            )
        };
        assert_eq!(root_raw_entry(&disk, lfn_count + 2)[0], 0);
        assert!(volume.open_file(&mut disk, &name).unwrap().is_empty());
        assert!(volume.open_file(&mut disk, &alias_path).unwrap().is_empty());
        assert_eq!(
            volume.stat_path(&mut disk, &name).unwrap().name,
            alias,
            "name length={}",
            name.len()
        );
    }
}

#[test]
fn long_name_creation_crosses_root_sector_boundary_and_keeps_the_end_marker() {
    let mut disk = MemoryDisk::new();
    for slot in 1..15 {
        let name: [u8; 11] = format!("F{:07}TXT", slot).into_bytes().try_into().unwrap();
        disk.set_root_entry_at(slot, &name, 0x20, 0, 0);
    }
    let volume = mounted(&mut disk);
    volume.create_file(&mut disk, "ABCDEFGHIJKLMN").unwrap();

    let first_sector = disk.sectors.get(&ROOT_START).unwrap();
    let second_sector = disk.sectors.get(&(ROOT_START + 1)).unwrap();
    assert_eq!(first_sector[15 * 32], 0x42);
    assert_eq!(second_sector[0], 1);
    assert_eq!(&second_sector[32..43], b"ABCDEF~1   ");
    assert_eq!(second_sector[32 + 11], 0x20);
    assert_eq!(second_sector[64], 0);
    assert!(volume.open_file(&mut disk, "ABCDEFGHIJKLMN").is_ok());
}

#[test]
fn full_subdirectory_grows_by_two_clusters_for_a_255_byte_lfn_and_preserves_file_io() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    volume.create_directory(&mut disk, "TREE").unwrap();
    for index in 0..14 {
        volume
            .create_file(&mut disk, &format!("TREE/F{index:02}.TXT"))
            .unwrap();
    }
    let name = "X".repeat(255);
    let path = format!("TREE/{name}");
    let mut created = volume.create_file(&mut disk, &path).unwrap();
    assert_eq!(disk.fat_value(0, 4), 5);
    assert_eq!(disk.fat_value(1, 4), 5);
    assert_eq!(disk.fat_value(0, 5), 6);
    assert_eq!(disk.fat_value(1, 5), 6);
    assert!(disk.fat_value(0, 6) >= 0xfff8);
    assert!(disk.fat_value(1, 6) >= 0xfff8);

    let first_new_cluster = disk.sectors.get(&(DATA_START + 3)).unwrap();
    let second_new_cluster = disk.sectors.get(&(DATA_START + 4)).unwrap();
    assert_eq!(first_new_cluster[0], 0x54, "20th LFN slot starts the run");
    assert_eq!(second_new_cluster[3 * 32], 1);
    assert_eq!(&second_new_cluster[4 * 32..4 * 32 + 11], b"XXXXXX~1   ");
    let payload = b"cluster-spanning long file";
    assert_eq!(
        volume.write_file_at(&mut disk, &mut created, 0, payload),
        Ok(payload.len())
    );
    let long_file = volume.open_file(&mut disk, &path).unwrap();
    let alias_file = volume.open_file(&mut disk, "TREE/XXXXXX~1").unwrap();
    assert_eq!(long_file.len(), payload.len());
    assert_eq!(alias_file.len(), payload.len());
    let mut readback = [0u8; 32];
    assert_eq!(
        volume.read_file_at(&mut disk, alias_file, 0, &mut readback),
        Ok(payload.len())
    );
    assert_eq!(&readback[..payload.len()], payload);
}

#[test]
fn long_name_growth_and_directory_sector_failures_restore_tail_and_leave_no_entry() {
    let name = "Z".repeat(255);
    let path = format!("TREE/{name}");
    for failure in 0..4 {
        let mut disk = MemoryDisk::new();
        let volume = mounted(&mut disk);
        volume.create_directory(&mut disk, "TREE").unwrap();
        for index in 0..14 {
            volume
                .create_file(&mut disk, &format!("TREE/F{index:02}.TXT"))
                .unwrap();
        }
        disk.clear_requests();
        match failure {
            0 => disk.fail_write_once_lba = Some(DATA_START + 3),
            1 => disk.fail_write_once_lba = Some(FAT_START + FAT_SECTORS as u32),
            2 => disk.fail_write_at_nth_lba = Some((DATA_START + 3, 2)),
            _ => disk.fail_write_at_nth_lba = Some((DATA_START + 4, 2)),
        }

        assert_eq!(
            volume.create_file(&mut disk, &path),
            Err(Error::DeviceWrite(DeviceError::Io)),
            "failure case {failure}"
        );
        for copy in 0..2 {
            assert_eq!(disk.fat_value(copy, 4), 0xffff, "failure case {failure}");
            assert_eq!(disk.fat_value(copy, 5), 0, "failure case {failure}");
            assert_eq!(disk.fat_value(copy, 6), 0, "failure case {failure}");
        }
        assert_eq!(
            volume.open_file(&mut disk, &path),
            Err(Error::FileNotFound),
            "failure case {failure}"
        );
        assert!(volume.open_file(&mut disk, "TREE/F13.TXT").is_ok());
    }
}

#[test]
fn invalid_lfn_attribute_type_cluster_and_terminator_padding_are_rejected() {
    let alias = *b"LONGDO~1TXT";
    let mut malformed_sequences = Vec::new();

    let mut bad_attribute = lfn_slots("Long Document.txt", &alias);
    bad_attribute[0][11] = 0x1f;
    malformed_sequences.push(bad_attribute);

    let mut bad_type = lfn_slots("Long Document.txt", &alias);
    bad_type[0][12] = 1;
    malformed_sequences.push(bad_type);

    let mut bad_cluster = lfn_slots("Long Document.txt", &alias);
    bad_cluster[0][26] = 2;
    malformed_sequences.push(bad_cluster);

    let mut bad_padding = lfn_slots("Long Document.txt", &alias);
    bad_padding[0][14..16].copy_from_slice(&(b'X' as u16).to_le_bytes());
    malformed_sequences.push(bad_padding);

    for slots in malformed_sequences {
        let mut disk = MemoryDisk::new();
        set_root_raw_entry(&mut disk, 1, &slots[0]);
        set_root_raw_entry(&mut disk, 2, &slots[1]);
        disk.set_root_entry_at(3, &alias, 0x20, 2, 600);
        let volume = mounted(&mut disk);

        assert_eq!(
            volume.stat_path(&mut disk, "Long Document.txt"),
            Err(Error::FileNotFound)
        );
        assert_eq!(
            volume.stat_path(&mut disk, "LONGDO~1.TXT").unwrap().name,
            alias
        );
        let mut page = [fat16::LongDirectoryEntry {
            name: [0; fat16::MAX_LFN_NAME_BYTES + 1],
            short_name: [0; 11],
            attributes: 0,
            size: 0,
            has_long_name: 0,
        }; 8];
        let result = volume
            .list_directory_long_page(&mut disk, "", 0, &mut page)
            .unwrap();
        let entry = page[..result.count]
            .iter()
            .find(|entry| entry.short_name == alias)
            .unwrap();
        assert_eq!(entry.has_long_name, 0);
        assert_eq!(&entry.name[..12], b"LONGDO~1.TXT");
    }
}

#[test]
fn ambiguous_duplicate_long_names_are_rejected_instead_of_first_match_wins() {
    let first_alias = *b"DUPLI~1 TXT";
    let second_alias = *b"DUPLI~2 TXT";
    let first_slots = lfn_slots("Shared Name.txt", &first_alias);
    let second_slots = lfn_slots("Shared Name.txt", &second_alias);
    let mut disk = MemoryDisk::new();
    set_root_raw_entry(&mut disk, 1, &first_slots[0]);
    set_root_raw_entry(&mut disk, 2, &first_slots[1]);
    disk.set_root_entry_at(3, &first_alias, 0x20, 2, 600);
    set_root_raw_entry(&mut disk, 4, &second_slots[0]);
    set_root_raw_entry(&mut disk, 5, &second_slots[1]);
    disk.set_root_entry_at(6, &second_alias, 0x20, 2, 600);
    let volume = mounted(&mut disk);

    assert_eq!(
        volume.stat_path(&mut disk, "shared name.TXT"),
        Err(Error::InvalidPath)
    );
    assert_eq!(
        volume.open_file(&mut disk, "Shared Name.txt"),
        Err(Error::InvalidPath)
    );
    assert_eq!(
        volume.stat_path(&mut disk, "DUPLI~1.TXT").unwrap().name,
        first_alias
    );
    assert_eq!(
        volume.stat_path(&mut disk, "DUPLI~2.TXT").unwrap().name,
        second_alias
    );
}

#[test]
fn lfn_sequence_state_survives_a_directory_cluster_boundary() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let alias = *b"VERYL~1 TXT";
    let slots = lfn_slots("Very Long Name.txt", &alias);
    set_cluster_raw_entry(&mut disk, 4, 15, &slots[0]);
    set_cluster_raw_entry(&mut disk, 7, 0, &slots[1]);
    disk.set_cluster_entry_at(7, 1, &alias, 0x20, 6, 21);
    let volume = mounted(&mut disk);

    let file = volume
        .open_file(&mut disk, "WEB/Very Long Name.txt")
        .unwrap();
    let mut content = [0u8; 21];
    assert_eq!(
        volume.read_file_at(&mut disk, file, 0, &mut content),
        Ok(21)
    );
    assert_eq!(&content, b"nested directory data");
    let mut page = [fat16::LongDirectoryEntry {
        name: [0; fat16::MAX_LFN_NAME_BYTES + 1],
        short_name: [0; 11],
        attributes: 0,
        size: 0,
        has_long_name: 0,
    }; 32];
    let result = volume
        .list_directory_long_page(&mut disk, "WEB", 0, &mut page)
        .unwrap();
    assert!(page[..result.count].iter().any(|entry| {
        entry.has_long_name == 1
            && &entry.name[.."Very Long Name.txt".len()] == b"Very Long Name.txt"
    }));
}

#[test]
fn unicode_vfat_paths_round_trip_bmp_surrogates_aliases_and_both_listing_abis() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let directory = "文档🌟/年度";
    volume.create_directories(&mut disk, directory).unwrap();

    for name in ["猫🌟.txt", "猫🚀.txt"] {
        volume
            .create_file(&mut disk, &format!("{directory}/{name}"))
            .unwrap();
    }
    let path = format!("{directory}/Résumé🌟.txt");
    let mut file = volume.create_file(&mut disk, &path).unwrap();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, b"unicode-vfat"),
        Ok(12)
    );
    let case_variant = format!("{directory}/résumé🌟.TXT");
    let reopened = volume.open_file(&mut disk, &case_variant).unwrap();
    let mut contents = [0u8; 12];
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 0, &mut contents),
        Ok(contents.len())
    );
    assert_eq!(&contents, b"unicode-vfat");

    let mut unicode_page = [fat16::UnicodeLongDirectoryEntry {
        name: [0; fat16::MAX_LFN_UTF8_BYTES + 1],
        short_name: [0; 11],
        attributes: 0,
        size: 0,
        has_long_name: 0,
    }; 8];
    let result = volume
        .list_directory_unicode_page(&mut disk, directory, 0, &mut unicode_page)
        .unwrap();
    assert_eq!(result.count, 3);
    let names = ["Résumé🌟.txt", "猫🌟.txt", "猫🚀.txt"];
    let mut aliases = Vec::new();
    for name in names {
        let entry = unicode_page[..result.count]
            .iter()
            .find(|entry| entry.name[..name.len()] == *name.as_bytes())
            .unwrap_or_else(|| panic!("missing UTF-8 listing for {name}"));
        assert_eq!(entry.has_long_name, 1);
        assert_eq!(entry.name[name.len()], 0);
        aliases.push(entry.short_name);
    }
    assert_ne!(
        aliases[1], aliases[2],
        "Unicode names need unique 8.3 aliases"
    );

    let mut legacy_page = [fat16::LongDirectoryEntry {
        name: [0; fat16::MAX_LFN_NAME_BYTES + 1],
        short_name: [0; 11],
        attributes: 0,
        size: 0,
        has_long_name: 0,
    }; 8];
    let legacy_result = volume
        .list_directory_long_page(&mut disk, directory, 0, &mut legacy_page)
        .unwrap();
    let legacy = legacy_page[..legacy_result.count]
        .iter()
        .find(|entry| entry.short_name == aliases[0])
        .unwrap();
    assert_eq!(legacy.has_long_name, 1);
    assert_eq!(
        &legacy.name[.."Résumé🌟.txt".len()],
        "Résumé🌟.txt".as_bytes()
    );
}

#[test]
fn unicode_lfn_limits_use_utf16_units_and_legacy_listing_falls_back_safely() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    for (name, expected_units, expected_slots) in [
        (format!("{}a", "🌟".repeat(6)), 13usize, 1usize),
        (format!("{}aa", "🌟".repeat(6)), 14usize, 2usize),
    ] {
        assert_eq!(name.encode_utf16().count(), expected_units);
        let first_free = (0..512)
            .find(|slot| root_raw_entry(&disk, *slot)[0] == 0)
            .unwrap();
        volume.create_file(&mut disk, &name).unwrap();
        assert_eq!(
            root_raw_entry(&disk, first_free)[0],
            0x40 | expected_slots as u8,
            "wrong slot ordinal for {} UTF-16 units",
            name.encode_utf16().count()
        );
        assert_eq!(root_raw_entry(&disk, first_free + expected_slots)[11], 0x20);
    }
    let maximum = "界".repeat(fat16::MAX_LFN_CODE_UNITS);
    assert_eq!(maximum.encode_utf16().count(), 255);
    assert_eq!(maximum.len(), fat16::MAX_LFN_UTF8_BYTES);
    volume.create_file(&mut disk, &maximum).unwrap();
    assert_eq!(volume.stat_path(&mut disk, &maximum).unwrap().size, 0);

    let too_many_units = "🌟".repeat(fat16::MAX_LFN_CODE_UNITS / 2 + 1);
    assert_eq!(too_many_units.encode_utf16().count(), 256);
    disk.clear_requests();
    assert_eq!(
        volume.create_file(&mut disk, &too_many_units),
        Err(Error::InvalidPath)
    );
    assert!(
        disk.writes.is_empty(),
        "oversized UTF-16 names must not write"
    );

    let mut unicode_page = [fat16::UnicodeLongDirectoryEntry {
        name: [0; fat16::MAX_LFN_UTF8_BYTES + 1],
        short_name: [0; 11],
        attributes: 0,
        size: 0,
        has_long_name: 0,
    }; 4];
    let result = volume
        .list_directory_unicode_page(&mut disk, "", 0, &mut unicode_page)
        .unwrap();
    let full = unicode_page[..result.count]
        .iter()
        .find(|entry| {
            entry.has_long_name == 1 && entry.name[..maximum.len()] == *maximum.as_bytes()
        })
        .unwrap();
    assert_eq!(full.name[maximum.len()], 0);

    let mut legacy_page = [fat16::LongDirectoryEntry {
        name: [0; fat16::MAX_LFN_NAME_BYTES + 1],
        short_name: [0; 11],
        attributes: 0,
        size: 0,
        has_long_name: 0,
    }; 4];
    let legacy_result = volume
        .list_directory_long_page(&mut disk, "", 0, &mut legacy_page)
        .unwrap();
    let fallback = legacy_page[..legacy_result.count]
        .iter()
        .find(|entry| entry.short_name == full.short_name)
        .unwrap();
    assert_eq!(fallback.has_long_name, 0);
    assert!(fallback.name[..8].iter().all(u8::is_ascii));
}

#[test]
fn malformed_utf16_surrogate_sequences_are_hidden_and_use_the_short_alias() {
    let alias = *b"SURRO~1 TXT";
    let mut slots = lfn_slots("Surrogate Name.txt", &alias);
    put_u16(slots.last_mut().unwrap(), 1, 0xd800);
    let mut disk = MemoryDisk::new();
    for (index, slot) in slots.iter().enumerate() {
        set_root_raw_entry(&mut disk, index + 1, slot);
    }
    disk.set_root_entry_at(slots.len() + 1, &alias, 0x20, 2, 0);
    let volume = mounted(&mut disk);

    assert_eq!(
        volume.stat_path(&mut disk, "Surrogate Name.txt"),
        Err(Error::FileNotFound)
    );
    assert_eq!(
        volume.stat_path(&mut disk, "SURRO~1.TXT").unwrap().name,
        alias
    );
    let mut unicode_page = [fat16::UnicodeLongDirectoryEntry {
        name: [0; fat16::MAX_LFN_UTF8_BYTES + 1],
        short_name: [0; 11],
        attributes: 0,
        size: 0,
        has_long_name: 0,
    }; 4];
    let result = volume
        .list_directory_unicode_page(&mut disk, "", 0, &mut unicode_page)
        .unwrap();
    let entry = unicode_page[..result.count]
        .iter()
        .find(|entry| entry.short_name == alias)
        .unwrap();
    assert_eq!(entry.has_long_name, 0);
    assert_eq!(&entry.name[..11], b"SURRO~1.TXT");
    assert_eq!(entry.name[11], 0);
}

#[test]
fn accepts_the_maximum_canonical_path_and_rejects_more_than_four_components() {
    let component = "界".repeat(fat16::MAX_LFN_CODE_UNITS);
    let canonical = [component.as_str(); 4].join("/");
    assert_eq!(canonical.len(), fat16::MAX_PATH_BYTES);
    let absolute = format!("/{canonical}");
    assert_eq!(absolute.len(), fat16::MAX_PATH_INPUT_BYTES);
    let (resolved, length) = fat16::normalize_path(&absolute, "IGNORED")
        .expect("absolute max-length path fits the canonical FAT16 limit");
    assert_eq!(&resolved[..length], canonical.as_bytes());

    assert_eq!(
        fat16::normalize_path("A/B/C/D/E.TXT", ""),
        Err(Error::InvalidPath)
    );
    assert_eq!(
        fat16::normalize_path(&format!("{absolute}/A"), ""),
        Err(Error::InvalidPath)
    );
}

#[test]
fn distinguishes_missing_files_directories_and_non_directory_intermediate_components() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let volume = mounted(&mut disk);
    assert_eq!(
        volume.open_file(&mut disk, "WEB/MISSING.TXT"),
        Err(Error::FileNotFound)
    );
    assert_eq!(volume.open_file(&mut disk, "WEB"), Err(Error::IsDirectory));
    assert_eq!(
        volume.open_file(&mut disk, "INIT.ELF/CHILD.TXT"),
        Err(Error::NotDirectory)
    );
    let created = volume
        .create_file(&mut disk, "WEB/NEW.TXT")
        .expect("creation is allowed in an existing subdirectory");
    assert!(created.is_empty());
}

#[test]
fn rejects_nested_writes_and_malformed_directory_clusters_without_out_of_range_io() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let volume = mounted(&mut disk);
    let file = volume.open_file(&mut disk, "WEB/ASSETS/NOTE.TXT").unwrap();
    disk.clear_requests();
    let mut write_target = file;
    assert_eq!(
        volume.write_file_at(&mut disk, &mut write_target, 21, b"no"),
        Err(Error::UnsupportedOperation),
        "a read-opened subdirectory file cannot enter the append writer"
    );
    assert!(disk.writes.is_empty());

    for (fat_value, expected) in [
        (0, Error::FreeCluster),
        (0xfff0, Error::ReservedCluster),
        (0xfff7, Error::BadCluster),
        (6_000, Error::ClusterOutOfRange),
        (4, Error::ClusterLoop),
        (0xffff, Error::FileNotFound),
    ] {
        let mut disk = MemoryDisk::new();
        disk.set_root_entry_at(1, b"WEB        ", 0x10, 4, 0);
        for slot in 0..16 {
            disk.set_cluster_entry_at(4, slot, b"OTHER   TXT", 0x20, 0, 0);
        }
        disk.set_fat_entry(4, fat_value);
        let volume = mounted(&mut disk);
        disk.clear_requests();
        assert_eq!(
            volume.open_file(&mut disk, "WEB/MISSING.TXT"),
            Err(expected),
            "FAT[4]={fat_value:#06x}"
        );
        assert!(disk.requests.iter().all(|lba| *lba < disk.count));
        assert!(disk.writes.is_empty());
    }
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
fn rejects_hidden_sector_mismatch_and_ambiguous_superfloppy_geometry() {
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
fn mounts_supported_mbr_fat16_types_at_absolute_lbas_and_confines_writes() {
    for partition_type in [0x04, 0x06, 0x0e] {
        let mut disk = partitioned_disk(partition_type);
        let volume = mounted(&mut disk);
        assert_eq!(disk.requests, [0, TEST_PARTITION_START]);

        disk.clear_requests();
        let mut original = [0u8; 700];
        assert_eq!(
            volume.read_file(&mut disk, "INIT.ELF", &mut original),
            Ok(600)
        );
        assert_eq!(original[0], 0);
        assert_eq!(original[1], 17);
        assert_eq!(original[512], 0);
        assert!(disk.requests.contains(&(TEST_PARTITION_START + ROOT_START)));
        assert!(disk.requests.contains(&(TEST_PARTITION_START + DATA_START)));
        assert!(disk
            .requests
            .contains(&(TEST_PARTITION_START + DATA_START + 1)));
        assert!(disk.requests.iter().all(|lba| {
            *lba >= TEST_PARTITION_START && *lba < TEST_PARTITION_START + TEST_PARTITION_SECTORS
        }));

        let mut created = volume.create_file(&mut disk, "MBR.TXT").unwrap();
        assert_eq!(
            volume.write_file_at(&mut disk, &mut created, 0, b"partition-relative write"),
            Ok(24)
        );
        assert!(disk.writes.iter().all(|lba| {
            *lba >= TEST_PARTITION_START && *lba < TEST_PARTITION_START + TEST_PARTITION_SECTORS
        }));
        let mut readback = [0u8; 24];
        assert_eq!(
            volume.read_file(&mut disk, "MBR.TXT", &mut readback),
            Ok(readback.len())
        );
        assert_eq!(&readback, b"partition-relative write");
        assert_eq!(
            disk.sectors[&(TEST_PARTITION_START - 1)],
            [0xa5; SECTOR_SIZE]
        );
        assert_eq!(
            disk.sectors[&(TEST_PARTITION_START + TEST_PARTITION_SECTORS)],
            [0x5a; SECTOR_SIZE]
        );
    }
}

#[test]
fn partitioned_write_rollback_never_writes_outside_the_partition() {
    let mut disk = partitioned_disk(0x06);
    let volume = mounted(&mut disk);
    let mut file = volume.create_file(&mut disk, "ROLLBACK.TXT").unwrap();
    let payload = (0..700).map(|index| (index * 11) as u8).collect::<Vec<_>>();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, &payload),
        Ok(payload.len())
    );

    disk.clear_requests();
    disk.fail_write_once_lba = Some(TEST_PARTITION_START + FAT_START + u32::from(FAT_SECTORS));
    assert_eq!(
        volume.truncate_file(&mut disk, "ROLLBACK.TXT"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert!(
        disk.writes.len() > 2,
        "failure and rollback writes were exercised"
    );
    assert!(disk.writes.iter().all(|lba| {
        *lba >= TEST_PARTITION_START && *lba < TEST_PARTITION_START + TEST_PARTITION_SECTORS
    }));
    assert_eq!(
        disk.sectors[&(TEST_PARTITION_START - 1)],
        [0xa5; SECTOR_SIZE]
    );
    assert_eq!(
        disk.sectors[&(TEST_PARTITION_START + TEST_PARTITION_SECTORS)],
        [0x5a; SECTOR_SIZE]
    );
    let mut restored = vec![0u8; payload.len()];
    assert_eq!(
        volume.read_file(&mut disk, "ROLLBACK.TXT", &mut restored),
        Ok(payload.len())
    );
    assert_eq!(restored, payload);
}

#[test]
fn rejects_mbr_partitions_that_exceed_device_or_bpb_length() {
    let mut disk = partitioned_disk(0x06);
    put_u32(
        disk.sectors.get_mut(&0).unwrap(),
        446 + 12,
        TEST_PARTITION_SECTORS + 2,
    );
    assert_eq!(Volume::mount(&mut disk), Err(Error::VolumeOutOfRange));
    assert_eq!(disk.requests, [0]);

    let mut disk = partitioned_disk(0x06);
    put_u32(
        disk.sectors.get_mut(&0).unwrap(),
        446 + 12,
        TEST_PARTITION_SECTORS - 1,
    );
    assert_eq!(Volume::mount(&mut disk), Err(Error::VolumeOutOfRange));
    assert_eq!(disk.requests, [0, TEST_PARTITION_START]);
}

#[test]
fn rejects_ambiguous_overlapping_and_unsupported_mbr_partition_tables() {
    let mut disk = partitioned_disk(0x06);
    write_mbr_entry(disk.sectors.get_mut(&0).unwrap(), 1, 0, 0x06, 8_000, 500);
    disk.count = 9_000;
    assert_eq!(
        Volume::mount(&mut disk),
        Err(Error::UnsupportedPartitionedVolume)
    );
    assert_eq!(disk.requests, [0]);

    let mut disk = partitioned_disk(0x06);
    write_mbr_entry(disk.sectors.get_mut(&0).unwrap(), 1, 0, 0x07, 3_000, 100);
    assert_eq!(Volume::mount(&mut disk), Err(Error::InvalidGeometry));
    assert_eq!(disk.requests, [0]);

    for partition_type in [0x05, 0x0f, 0x85, 0xee, 0x07] {
        let mut disk = partitioned_disk(partition_type);
        assert_eq!(
            Volume::mount(&mut disk),
            Err(Error::UnsupportedPartitionedVolume)
        );
        assert_eq!(disk.requests, [0]);
    }
}

#[test]
fn rejects_mbr_ranges_crossing_lba28_or_u32_boundary() {
    for (start_lba, sector_count) in [((1 << 28) - 2, 4), (u32::MAX - 1, 4)] {
        let mut disk = partitioned_disk(0x06);
        write_mbr_entry(
            disk.sectors.get_mut(&0).unwrap(),
            0,
            0x80,
            0x06,
            start_lba,
            sector_count,
        );
        disk.count = u32::MAX;
        assert_eq!(Volume::mount(&mut disk), Err(Error::VolumeOutOfRange));
        assert_eq!(disk.requests, [0]);
    }
}

#[test]
fn requires_at_most_one_active_primary_and_allows_other_nonoverlapping_types() {
    let mut disk = partitioned_disk(0x06);
    write_mbr_entry(disk.sectors.get_mut(&0).unwrap(), 1, 0, 0x07, 8_000, 500);
    disk.count = 9_000;
    let _volume = mounted(&mut disk);
    assert_eq!(disk.requests, [0, TEST_PARTITION_START]);

    let mut disk = partitioned_disk(0x06);
    write_mbr_entry(disk.sectors.get_mut(&0).unwrap(), 1, 0x80, 0x07, 8_000, 500);
    disk.count = 9_000;
    assert_eq!(
        Volume::mount(&mut disk),
        Err(Error::UnsupportedPartitionedVolume)
    );
    assert_eq!(disk.requests, [0]);
}

#[test]
fn rejects_bad_mbr_signature_flags_empty_entries_and_hidden_sector_mismatch() {
    let mut disk = partitioned_disk(0x06);
    disk.sectors.get_mut(&0).unwrap()[511] = 0;
    assert_eq!(Volume::mount(&mut disk), Err(Error::BadBootSector));
    assert_eq!(disk.requests, [0]);

    let mut disk = partitioned_disk(0x06);
    disk.sectors.get_mut(&0).unwrap()[446] = 0x7f;
    assert_eq!(Volume::mount(&mut disk), Err(Error::InvalidGeometry));
    assert_eq!(disk.requests, [0]);

    let mut disk = partitioned_disk(0x06);
    disk.sectors.get_mut(&0).unwrap()[446 + 16 + 8] = 1;
    assert_eq!(Volume::mount(&mut disk), Err(Error::InvalidGeometry));
    assert_eq!(disk.requests, [0]);

    let mut disk = partitioned_disk(0x06);
    put_u32(
        disk.sectors.get_mut(&TEST_PARTITION_START).unwrap(),
        28,
        TEST_PARTITION_START + 1,
    );
    assert_eq!(
        Volume::mount(&mut disk),
        Err(Error::UnsupportedPartitionedVolume)
    );
    assert_eq!(disk.requests, [0, TEST_PARTITION_START]);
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
fn chmod_toggles_only_the_readonly_bit_and_preserves_file_contents() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let before = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    let mut original = vec![0; before.len()];
    assert_eq!(
        volume.read_file_at(&mut disk, before, 0, &mut original),
        Ok(original.len())
    );

    volume
        .set_file_readonly(&mut disk, "INIT.ELF", true)
        .unwrap();
    assert_eq!(disk.sectors[&ROOT_START][11], 0x21);
    assert_eq!(
        volume.open_file_for_append(&mut disk, "INIT.ELF"),
        Err(Error::ReadOnly)
    );
    disk.clear_requests();
    volume
        .set_file_readonly(&mut disk, "INIT.ELF", true)
        .unwrap();
    assert!(disk.writes.is_empty(), "an idempotent chmod must not write");

    volume
        .set_file_readonly(&mut disk, "INIT.ELF", false)
        .unwrap();
    assert_eq!(disk.sectors[&ROOT_START][11], 0x20);
    let reopened = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    let mut readback = vec![0; reopened.len()];
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 0, &mut readback),
        Ok(readback.len())
    );
    assert_eq!(readback, original);
    assert!(volume.open_file_for_append(&mut disk, "INIT.ELF").is_ok());
    assert_eq!(disk.fat_value(0, 2), disk.fat_value(1, 2));
    assert_eq!(disk.fat_value(0, 3), disk.fat_value(1, 3));
}

#[test]
fn chmod_rejects_directories_special_entries_and_invalid_paths_without_writes() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    disk.set_root_entry_at(2, b"SYSTEM  TXT", 0x24, 0, 0);
    let volume = mounted(&mut disk);
    disk.clear_requests();
    assert_eq!(
        volume.set_file_readonly(&mut disk, "WEB", true),
        Err(Error::IsDirectory)
    );
    assert_eq!(
        volume.set_file_readonly(&mut disk, "SYSTEM.TXT", true),
        Err(Error::UnsupportedOperation)
    );
    assert_eq!(
        volume.set_file_readonly(&mut disk, "MISSING.TXT", true),
        Err(Error::FileNotFound)
    );
    assert_eq!(
        volume.set_file_readonly(&mut disk, "../INIT.ELF", true),
        Err(Error::InvalidPath)
    );
    assert!(disk.writes.is_empty());
}

#[test]
fn chmod_restores_the_directory_sector_when_the_attribute_write_fails() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let original = disk.sectors[&ROOT_START];
    disk.fail_write_once_lba = Some(ROOT_START);
    assert_eq!(
        volume.set_file_readonly(&mut disk, "INIT.ELF", true),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(disk.sectors[&ROOT_START], original);
    assert_eq!(disk.sectors[&ROOT_START][11], 0x20);
}

#[test]
fn truncates_a_multicluster_file_preserves_its_entry_and_reuses_its_clusters() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let mut file = volume.create_file(&mut disk, "truncate.txt").unwrap();
    let payload = (0..700).map(|index| (index * 7) as u8).collect::<Vec<_>>();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, &payload),
        Ok(payload.len())
    );
    assert_eq!(disk.fat_value(0, 4), 5);
    assert_eq!(disk.fat_value(0, 5), 0xffff);

    volume.truncate_file(&mut disk, "TRUNCATE.TXT").unwrap();
    let mut entries = [DirectoryEntry {
        name: [0; 11],
        attributes: 0,
        size: 0,
    }; 16];
    let count = volume.list_directory(&mut disk, "", &mut entries).unwrap();
    let truncated = entries[..count]
        .iter()
        .find(|entry| entry.name == *b"TRUNCATETXT")
        .expect("truncate preserves the directory entry");
    assert_eq!(truncated.size, 0);
    let empty = volume.open_file(&mut disk, "TRUNCATE.TXT").unwrap();
    assert!(empty.is_empty());
    assert_eq!(
        volume.read_file_at(&mut disk, empty, 0, &mut [0u8; 1]),
        Ok(0)
    );
    for cluster in 4..=5 {
        assert_eq!(disk.fat_value(0, cluster), 0);
        assert_eq!(disk.fat_value(1, cluster), 0);
    }

    let mut replacement = volume.create_file(&mut disk, "reuse.txt").unwrap();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut replacement, 0, b"reused"),
        Ok(6)
    );
    assert_eq!(disk.fat_value(0, 4), 0xffff);
    assert_eq!(disk.fat_value(1, 4), 0xffff);
    assert_eq!(disk.fat_value(0, 5), 0);
    assert_eq!(disk.fat_value(1, 5), 0);
}

#[test]
fn truncate_rejects_readonly_missing_directory_invalid_and_crosslinked_files_without_writes() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    disk.set_root_entry_at(2, b"READONLYTXT", 0x21, 0, 0);
    disk.set_root_entry_at(3, b"ALIAS   TXT", 0x20, 2, 600);
    let volume = mounted(&mut disk);
    disk.clear_requests();

    assert_eq!(
        volume.truncate_file(&mut disk, "READONLY.TXT"),
        Err(Error::ReadOnly)
    );
    assert_eq!(
        volume.truncate_file(&mut disk, "MISSING.TXT"),
        Err(Error::FileNotFound)
    );
    assert_eq!(
        volume.truncate_file(&mut disk, "WEB"),
        Err(Error::IsDirectory)
    );
    assert_eq!(
        volume.truncate_file(&mut disk, "../INIT.ELF"),
        Err(Error::InvalidPath)
    );
    assert_eq!(
        volume.truncate_file(&mut disk, "INIT.ELF"),
        Err(Error::CrossLinked)
    );
    assert!(
        disk.writes.is_empty(),
        "rejected truncate must not write sectors"
    );
}

#[test]
fn truncate_restores_the_original_chain_and_directory_entry_after_a_fat_write_error() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let mut file = volume.create_file(&mut disk, "rollback.txt").unwrap();
    let payload = (0..700).map(|index| (index * 11) as u8).collect::<Vec<_>>();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, &payload),
        Ok(payload.len())
    );
    disk.clear_requests();
    disk.fail_write_once_lba = Some(FAT_START + u32::from(FAT_SECTORS));

    assert_eq!(
        volume.truncate_file(&mut disk, "ROLLBACK.TXT"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(disk.fat_value(0, 4), 5);
    assert_eq!(disk.fat_value(1, 4), 5);
    assert_eq!(disk.fat_value(0, 5), 0xffff);
    assert_eq!(disk.fat_value(1, 5), 0xffff);
    let restored = volume.open_file(&mut disk, "ROLLBACK.TXT").unwrap();
    let mut readback = vec![0; payload.len()];
    assert_eq!(
        volume.read_file_at(&mut disk, restored, 0, &mut readback),
        Ok(payload.len())
    );
    assert_eq!(readback, payload);
}

#[test]
fn creates_and_appends_in_nested_and_chained_directories_without_touching_siblings() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    disk.set_cluster_entry_at(5, 3, b"DUP     TXT", 0x20, 0, 0);
    disk.set_cluster_entry_at(5, 4, b"DUP     TXT", 0x20, 0, 0);
    disk.sectors.get_mut(&(DATA_START + 3)).unwrap()[3 * 32] = 0xe5;
    let volume = mounted(&mut disk);

    disk.clear_requests();
    assert_eq!(
        volume.create_file(&mut disk, "WEB/ASSETS/DUP.TXT"),
        Err(Error::FileExists),
        "duplicate search must continue past a deleted slot"
    );
    assert!(disk.writes.is_empty());

    let mut created = volume
        .create_file(&mut disk, "web/assets/write.txt")
        .unwrap();
    assert!(created.is_empty());
    let first = (0..700).map(|n| (n * 13) as u8).collect::<Vec<_>>();
    let second = (0..300).map(|n| (255 - n) as u8).collect::<Vec<_>>();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut created, 0, &first),
        Ok(first.len())
    );
    assert_eq!(
        volume.write_file_at(&mut disk, &mut created, first.len(), &second),
        Ok(second.len())
    );

    let reopened = volume.open_file(&mut disk, "WEB/ASSETS/WRITE.TXT").unwrap();
    let mut readback = vec![0xa5; reopened.len()];
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 0, &mut readback),
        Ok(readback.len())
    );
    assert_eq!(&readback[..first.len()], first);
    assert_eq!(&readback[first.len()..], second);
    let mut read_open = reopened;
    assert_eq!(
        volume.write_file_at(&mut disk, &mut read_open, reopened.len(), b"denied"),
        Err(Error::UnsupportedOperation),
        "a read-open nested file must not inherit the create handle's write authority"
    );

    let mut chained = volume.create_file(&mut disk, "WEB/CHAIN.TXT").unwrap();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut chained, 0, b"chain"),
        Ok(5)
    );
    let chained_read = volume.open_file(&mut disk, "WEB/CHAIN.TXT").unwrap();
    let mut chain_bytes = [0; 5];
    assert_eq!(
        volume.read_file_at(&mut disk, chained_read, 0, &mut chain_bytes),
        Ok(5)
    );
    assert_eq!(&chain_bytes, b"chain");

    let note = volume.open_file(&mut disk, "WEB/ASSETS/NOTE.TXT").unwrap();
    let mut note_bytes = [0; 21];
    assert_eq!(
        volume.read_file_at(&mut disk, note, 0, &mut note_bytes),
        Ok(21)
    );
    assert_eq!(&note_bytes, b"nested directory data");
    let assets = disk.sectors.get(&(DATA_START + 3)).unwrap();
    assert_eq!(&assets[3 * 32..3 * 32 + 11], b"WRITE   TXT");
    assert_eq!(disk.fat_value(0, 8), disk.fat_value(1, 8));
    assert_eq!(disk.fat_value(0, 9), disk.fat_value(1, 9));
    assert!(disk.writes.iter().all(|lba| *lba < disk.count));
}

#[test]
fn creates_a_directory_in_an_existing_nested_parent_and_supports_nested_file_io() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let volume = mounted(&mut disk);

    assert_eq!(
        volume.create_directory(&mut disk, "WEB/ASSETS/CREATED"),
        Ok(())
    );
    let mut assets = [DirectoryEntry {
        name: [0; 11],
        attributes: 0,
        size: 0,
    }; 16];
    assert_eq!(
        volume.list_directory(&mut disk, "WEB/ASSETS", &mut assets),
        Ok(2)
    );
    assert_eq!(assets[1].name, *b"CREATED    ");
    assert_eq!(assets[1].attributes, 0x10);

    let assets_lba = DATA_START + 3;
    let assets_sector = disk.sectors.get(&assets_lba).unwrap();
    let child_cluster =
        u16::from_le_bytes([assets_sector[3 * 32 + 26], assets_sector[3 * 32 + 27]]);
    assert!(child_cluster >= 2);
    assert_eq!(disk.fat_value(0, child_cluster), 0xffff);
    assert_eq!(disk.fat_value(1, child_cluster), 0xffff);
    let child_lba = DATA_START + u32::from(child_cluster) - 2;
    let child_sector = disk.sectors.get(&child_lba).unwrap();
    assert_eq!(&child_sector[..11], b".          ");
    assert_eq!(child_sector[11], 0x10);
    assert_eq!(
        u16::from_le_bytes([child_sector[26], child_sector[27]]),
        child_cluster
    );
    assert_eq!(&child_sector[32..43], b"..         ");
    assert_eq!(child_sector[43], 0x10);
    assert_eq!(u16::from_le_bytes([child_sector[58], child_sector[59]]), 5);

    let mut created = volume
        .create_file(&mut disk, "WEB/ASSETS/CREATED/NOTE.TXT")
        .unwrap();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut created, 0, b"mkdir nested file"),
        Ok(17)
    );
    let reopened = volume
        .open_file(&mut disk, "WEB/ASSETS/CREATED/NOTE.TXT")
        .unwrap();
    let mut readback = [0u8; 32];
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 0, &mut readback),
        Ok(17)
    );
    assert_eq!(&readback[..17], b"mkdir nested file");

    let mut child_entries = [assets[0]; 4];
    assert_eq!(
        volume.list_directory(&mut disk, "WEB/ASSETS/CREATED", &mut child_entries),
        Ok(1),
        "dot and dotdot entries are hidden from visible directory listings"
    );
    assert_eq!(child_entries[0].name, *b"NOTE    TXT");
    assert_eq!(child_entries[0].attributes, 0x20);
    assert!(disk.writes.iter().all(|lba| *lba < disk.count));
}

#[test]
fn create_directories_builds_missing_components_and_is_idempotent() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let volume = mounted(&mut disk);
    let path = "WEB/ASSETS/PACK";
    let deep_path = "WEB/ASSETS/PACK/OBJ";

    assert_eq!(volume.create_directories(&mut disk, path), Ok(()));
    assert_eq!(volume.create_directories(&mut disk, path), Ok(()));
    assert_eq!(volume.create_directories(&mut disk, deep_path), Ok(()));
    assert_eq!(volume.create_directories(&mut disk, deep_path), Ok(()));
    assert_eq!(volume.create_directories(&mut disk, "WEB/ASSETS"), Ok(()));

    let mut entries = [DirectoryEntry {
        name: [0; 11],
        attributes: 0,
        size: 0,
    }; 4];
    assert_eq!(
        volume.list_directory(&mut disk, deep_path, &mut entries),
        Ok(0)
    );
    let mut created = volume
        .create_file(&mut disk, "WEB/ASSETS/PACK/NOTE.TXT")
        .unwrap();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut created, 0, b"created recursively"),
        Ok(19)
    );
    let reopened = volume
        .open_file(&mut disk, "WEB/ASSETS/PACK/NOTE.TXT")
        .unwrap();
    let mut content = [0; 19];
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 0, &mut content),
        Ok(19)
    );
    assert_eq!(&content, b"created recursively");

    disk.clear_requests();
    assert_eq!(
        volume.create_directories(&mut disk, "WEB/ASSETS/NOTE.TXT/CHILD"),
        Err(Error::NotDirectory)
    );
    assert!(
        disk.writes.is_empty(),
        "a file conflict must not create later components"
    );
    for invalid in [
        "",
        "/ABSOLUTE",
        "WEB//BAD",
        "WEB/./BAD",
        "WEB/../BAD",
        "A/B/C/D/E",
    ] {
        assert_eq!(
            volume.create_directories(&mut disk, invalid),
            Err(Error::InvalidPath)
        );
    }
    assert!(
        disk.writes.is_empty(),
        "invalid paths must be rejected before writes"
    );
}

#[test]
fn create_directories_returns_no_space_without_mutating_when_no_cluster_is_free() {
    let mut disk = MemoryDisk::new();
    let root_before = *disk.sectors.get(&ROOT_START).unwrap();
    for cluster in 2..=4_928 {
        disk.set_fat_entry(cluster, 0xfff7);
    }
    let volume = mounted(&mut disk);
    disk.clear_requests();

    assert_eq!(
        volume.create_directories(&mut disk, "FIRST/SECOND"),
        Err(Error::NoSpace)
    );
    assert!(disk.writes.is_empty());
    assert_eq!(*disk.sectors.get(&ROOT_START).unwrap(), root_before);
    assert_eq!(disk.fat_value(0, 4), 0xfff7);
    assert_eq!(disk.fat_value(1, 4), 0xfff7);
}

#[test]
fn directory_creation_rejects_bad_names_duplicates_missing_or_file_parents_before_writing() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let volume = mounted(&mut disk);
    disk.clear_requests();

    for path in [
        "",
        "/NEW",
        "WEB//NEW",
        "WEB/./NEW",
        "WEB/../NEW",
        "WEB/BAD?NAME",
        "WEB/NEW.BAD:NAME",
        "A/B/C/D/E",
        "WEB/NEW/",
    ] {
        assert_eq!(
            volume.create_directory(&mut disk, path),
            Err(Error::InvalidPath),
            "path={path}"
        );
    }
    assert!(
        disk.requests.is_empty(),
        "invalid paths must not read the disk"
    );
    assert_eq!(
        volume.create_directory(&mut disk, "WEB/ASSETS/NOTE.TXT"),
        Err(Error::FileExists)
    );
    assert_eq!(
        volume.create_directory(&mut disk, "WEB/ASSETS"),
        Err(Error::FileExists)
    );
    assert_eq!(
        volume.create_directory(&mut disk, "WEB/MISSING/CHILD"),
        Err(Error::FileNotFound)
    );
    assert_eq!(
        volume.create_directory(&mut disk, "WEB/ASSETS/NOTE.TXT/CHILD"),
        Err(Error::NotDirectory)
    );
    assert!(disk.writes.is_empty());
}

#[test]
fn creates_and_traverses_ascii_long_name_directories_through_long_names_and_aliases() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let volume = mounted(&mut disk);

    volume
        .create_directory(&mut disk, "WEB/Project Archive")
        .unwrap();
    volume
        .create_directories(
            &mut disk,
            "WEB/Project Archive/Quarterly Reports/Final Release",
        )
        .unwrap();
    volume
        .create_directories(
            &mut disk,
            "WEB/Project Archive/Quarterly Reports/Final Release",
        )
        .unwrap();

    let metadata = volume
        .stat_path(
            &mut disk,
            "WEB/Project Archive/Quarterly Reports/Final Release",
        )
        .unwrap();
    assert_eq!(metadata.attributes & 0x10, 0x10);
    assert_eq!(metadata.size, 0);
    assert_eq!(
        volume.open_file(&mut disk, "WEB/Project Archive"),
        Err(Error::IsDirectory)
    );

    let mut page = [fat16::LongDirectoryEntry {
        name: [0; fat16::MAX_LFN_NAME_BYTES + 1],
        short_name: [0; 11],
        attributes: 0,
        size: 0,
        has_long_name: 0,
    }; 32];
    let listing = volume
        .list_directory_long_page(&mut disk, "WEB", 0, &mut page)
        .unwrap();
    let project = page[..listing.count]
        .iter()
        .find(|entry| &entry.name[.."Project Archive".len()] == b"Project Archive")
        .expect("LFN-aware listing exposes the directory name");
    assert_eq!(project.has_long_name, 1);
    assert_eq!(project.attributes & 0x10, 0x10);

    let mut nested_page = [fat16::LongDirectoryEntry {
        name: [0; fat16::MAX_LFN_NAME_BYTES + 1],
        short_name: [0; 11],
        attributes: 0,
        size: 0,
        has_long_name: 0,
    }; 32];
    let nested_listing = volume
        .list_directory_long_page(
            &mut disk,
            "WEB/Project Archive/Quarterly Reports",
            0,
            &mut nested_page,
        )
        .unwrap();
    assert!(nested_page[..nested_listing.count]
        .iter()
        .any(|entry| { &entry.name[.."Final Release".len()] == b"Final Release" }));

    let alias = project.short_name;
    let base_end = alias[..8].iter().rposition(|byte| *byte != b' ').unwrap() + 1;
    let ext_end = alias[8..]
        .iter()
        .rposition(|byte| *byte != b' ')
        .map(|i| i + 1);
    let base = core::str::from_utf8(&alias[..base_end]).unwrap();
    let alias_path = if let Some(ext_end) = ext_end {
        format!(
            "WEB/{base}.{}",
            core::str::from_utf8(&alias[8..8 + ext_end]).unwrap()
        )
    } else {
        format!("WEB/{base}")
    };
    assert_eq!(
        volume.stat_path(&mut disk, &alias_path).unwrap().name,
        alias
    );
    assert_eq!(
        volume
            .stat_path(
                &mut disk,
                &format!("{alias_path}/Quarterly Reports/Final Release")
            )
            .unwrap()
            .attributes
            & 0x10,
        0x10
    );
}

#[test]
fn unlink_and_rmdir_remove_lfn_slots_and_restore_them_after_fat_failure() {
    let mut file_disk = MemoryDisk::new();
    let file_volume = mounted(&mut file_disk);
    file_volume
        .create_file(&mut file_disk, "Long Document.txt")
        .unwrap();
    assert_eq!(root_raw_entry(&file_disk, 1)[11], 0x0f);
    assert_eq!(root_raw_entry(&file_disk, 2)[11], 0x0f);
    file_volume
        .unlink_file(&mut file_disk, "Long Document.txt")
        .unwrap();
    for slot in 1..=3 {
        assert_eq!(root_raw_entry(&file_disk, slot)[0], 0xe5);
    }
    assert_eq!(
        file_volume.stat_path(&mut file_disk, "Long Document.txt"),
        Err(Error::FileNotFound)
    );

    let mut failure_disk = MemoryDisk::new();
    let failure_volume = mounted(&mut failure_disk);
    failure_volume
        .create_directory(&mut failure_disk, "Project Archive")
        .unwrap();
    let original_slots = [
        root_raw_entry(&failure_disk, 1),
        root_raw_entry(&failure_disk, 2),
        root_raw_entry(&failure_disk, 3),
    ];
    failure_disk.fail_write_once_lba = Some(FAT_START + FAT_SECTORS as u32);
    assert!(matches!(
        failure_volume.remove_directory(&mut failure_disk, "Project Archive"),
        Err(Error::DeviceWrite(DeviceError::Io))
    ));
    for (index, slot) in (1..=3).enumerate() {
        assert_eq!(root_raw_entry(&failure_disk, slot), original_slots[index]);
    }
    assert_eq!(
        failure_volume
            .stat_path(&mut failure_disk, "Project Archive")
            .unwrap()
            .attributes
            & 0x10,
        0x10
    );

    let mut directory_disk = MemoryDisk::new();
    let directory_volume = mounted(&mut directory_disk);
    directory_volume
        .create_directory(&mut directory_disk, "Project Archive")
        .unwrap();
    directory_volume
        .remove_directory(&mut directory_disk, "Project Archive")
        .unwrap();
    for slot in 1..=3 {
        assert_eq!(root_raw_entry(&directory_disk, slot)[0], 0xe5);
    }
}

#[test]
fn remove_tree_accepts_long_directory_paths_and_deletes_descendant_lfn_slots() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    volume
        .create_directories(&mut disk, "Research Archive/Quarterly Reports")
        .unwrap();
    volume
        .create_file(
            &mut disk,
            "Research Archive/Quarterly Reports/Long Document.txt",
        )
        .unwrap();

    volume
        .remove_tree(&mut disk, "Research Archive", |_| false)
        .unwrap();
    assert_eq!(
        volume.stat_path(&mut disk, "Research Archive"),
        Err(Error::FileNotFound)
    );
    assert_eq!(volume.open_file(&mut disk, "INIT.ELF").unwrap().len(), 600);
    assert!(
        (1..=3).all(|slot| root_raw_entry(&disk, slot)[0] == 0xe5),
        "the removed root directory's LFN and short slots are all marked deleted"
    );
}

#[test]
fn directory_creation_returns_enospc_or_parent_full_without_modifying_parent_or_fat() {
    let mut full_disk = MemoryDisk::new();
    let root_before = *full_disk.sectors.get(&ROOT_START).unwrap();
    for cluster in 2..=4_928 {
        full_disk.set_fat_entry(cluster, 0xfff7);
    }
    let full_volume = mounted(&mut full_disk);
    full_disk.clear_requests();
    assert_eq!(
        full_volume.create_directory(&mut full_disk, "NOSPACE"),
        Err(Error::NoSpace)
    );
    assert_eq!(
        full_volume.create_directory(&mut full_disk, "Long Directory Name"),
        Err(Error::NoSpace)
    );
    assert!(full_disk.writes.is_empty());
    assert_eq!(*full_disk.sectors.get(&ROOT_START).unwrap(), root_before);

    let mut parent_full_disk = MemoryDisk::new();
    for slot in 0..512usize {
        let name: [u8; 11] = format!("R{slot:07}TXT").into_bytes().try_into().unwrap();
        parent_full_disk.set_root_entry_at(slot, &name, 0x20, 0, 0);
    }
    let parent_before = *parent_full_disk.sectors.get(&ROOT_START).unwrap();
    let parent_full_volume = mounted(&mut parent_full_disk);
    parent_full_disk.clear_requests();
    assert_eq!(
        parent_full_volume.create_directory(&mut parent_full_disk, "FRESH"),
        Err(Error::RootDirectoryFull)
    );
    assert_eq!(
        parent_full_volume.create_directory(&mut parent_full_disk, "Fresh Long Directory"),
        Err(Error::RootDirectoryFull)
    );
    assert!(parent_full_disk.writes.is_empty());
    assert_eq!(
        *parent_full_disk.sectors.get(&ROOT_START).unwrap(),
        parent_before
    );
    assert_eq!(parent_full_disk.fat_value(0, 4), 0);
    assert_eq!(parent_full_disk.fat_value(1, 4), 0);
}

#[test]
fn long_directory_creation_accepts_255_bytes_grows_full_parent_and_rejects_256() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let volume = mounted(&mut disk);
    let component = "D".repeat(fat16::MAX_LFN_NAME_BYTES);
    let path = format!("WEB/{component}");
    let before = volume.free_space(&mut disk).unwrap().free_clusters;
    volume.create_directory(&mut disk, &path).unwrap();
    let after = volume.free_space(&mut disk).unwrap().free_clusters;
    assert_eq!(
        before - after,
        2,
        "one cluster grows WEB and one backs the new directory"
    );
    assert_eq!(
        volume.stat_path(&mut disk, &path).unwrap().attributes & 0x10,
        0x10
    );

    let too_long = "X".repeat(fat16::MAX_LFN_NAME_BYTES + 1);
    disk.clear_requests();
    assert_eq!(
        volume.create_directory(&mut disk, &format!("WEB/{too_long}")),
        Err(Error::InvalidPath)
    );
    assert!(disk.requests.is_empty());
    assert!(disk.writes.is_empty());
}

#[test]
fn directory_creation_rolls_back_fat_and_parent_on_cluster_or_metadata_write_failure() {
    for failed_lba in [DATA_START + 2, FAT_START + FAT_SECTORS as u32, ROOT_START] {
        let mut disk = MemoryDisk::new();
        let root_before = *disk.sectors.get(&ROOT_START).unwrap();
        disk.fail_write_once_lba = Some(failed_lba);
        let volume = mounted(&mut disk);
        assert_eq!(
            volume.create_directory(&mut disk, "NEW"),
            Err(Error::DeviceWrite(DeviceError::Io)),
            "failed_lba={failed_lba}"
        );
        assert_eq!(*disk.sectors.get(&ROOT_START).unwrap(), root_before);
        assert_eq!(disk.fat_value(0, 4), 0);
        assert_eq!(disk.fat_value(1, 4), 0);
        assert!(disk.writes.iter().all(|lba| *lba < disk.count));
    }

    for name in ["Long Release Directory", "目录🌟Release"] {
        for failed_lba in [DATA_START + 2, FAT_START + FAT_SECTORS as u32, ROOT_START] {
            let mut disk = MemoryDisk::new();
            let root_before = *disk.sectors.get(&ROOT_START).unwrap();
            disk.fail_write_once_lba = Some(failed_lba);
            let volume = mounted(&mut disk);
            assert_eq!(
                volume.create_directory(&mut disk, name),
                Err(Error::DeviceWrite(DeviceError::Io)),
                "LFN name={name} failed_lba={failed_lba}"
            );
            assert_eq!(*disk.sectors.get(&ROOT_START).unwrap(), root_before);
            assert_eq!(disk.fat_value(0, 4), 0);
            assert_eq!(disk.fat_value(1, 4), 0);
            assert!(disk.writes.iter().all(|lba| *lba < disk.count));
        }
    }
}

#[test]
fn directory_creation_accepts_a_four_component_path_with_existing_parents() {
    let mut disk = MemoryDisk::new();
    disk.set_root_entry_at(1, b"DIRNAME1EXT", 0x10, 8, 0);
    for cluster in 8..=10 {
        disk.set_fat_entry(cluster, 0xffff);
    }
    disk.set_cluster_entry_at(8, 0, b".          ", 0x10, 8, 0);
    disk.set_cluster_entry_at(8, 1, b"..         ", 0x10, 0, 0);
    disk.set_cluster_entry_at(8, 2, b"DIRNAME2EXT", 0x10, 9, 0);
    disk.set_cluster_entry_at(9, 0, b".          ", 0x10, 9, 0);
    disk.set_cluster_entry_at(9, 1, b"..         ", 0x10, 8, 0);
    disk.set_cluster_entry_at(9, 2, b"DIRNAME3EXT", 0x10, 10, 0);
    disk.set_cluster_entry_at(10, 0, b".          ", 0x10, 10, 0);
    disk.set_cluster_entry_at(10, 1, b"..         ", 0x10, 9, 0);
    let volume = mounted(&mut disk);
    let path = "DIRNAME1.EXT/DIRNAME2.EXT/DIRNAME3.EXT/DIRNAME4.EXT";
    assert_eq!(path.len(), 51);
    assert_eq!(volume.create_directory(&mut disk, path), Ok(()));
    let mut child = [DirectoryEntry {
        name: [0; 11],
        attributes: 0,
        size: 0,
    }; 2];
    assert_eq!(volume.list_directory(&mut disk, path, &mut child), Ok(0));
}

#[test]
fn nested_create_keeps_end_marker_ahead_of_stale_entries() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    disk.set_cluster_entry_at(5, 4, b"HIDDEN  TXT", 0x20, 0, 0);
    let volume = mounted(&mut disk);

    let _created = volume.create_file(&mut disk, "WEB/ASSETS/NEW.TXT").unwrap();
    let assets_lba = DATA_START + 3;
    assert_eq!(disk.sectors.get(&assets_lba).unwrap()[4 * 32], 0);
    assert!(matches!(
        volume.open_file(&mut disk, "WEB/ASSETS/HIDDEN.TXT"),
        Err(Error::FileNotFound)
    ));
    assert!(volume
        .create_file(&mut disk, "WEB/ASSETS/HIDDEN.TXT")
        .is_ok());
}

#[test]
fn nested_create_preserves_end_marker_across_directory_cluster_boundary() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let first_cluster_lba = DATA_START + 4 - 2;
    disk.sectors.get_mut(&first_cluster_lba).unwrap()[15 * 32] = 0;
    disk.set_cluster_entry_at(7, 0, b"HIDDEN  TXT", 0x20, 0, 0);
    let volume = mounted(&mut disk);

    let _created = volume.create_file(&mut disk, "WEB/NEW.TXT").unwrap();
    let following_cluster_lba = DATA_START + 7 - 2;
    assert_eq!(disk.sectors.get(&following_cluster_lba).unwrap()[0], 0);
    assert!(matches!(
        volume.open_file(&mut disk, "WEB/HIDDEN.TXT"),
        Err(Error::FileNotFound)
    ));
}

#[test]
fn creates_appends_and_reads_back_at_the_maximum_four_component_path_length() {
    let mut disk = MemoryDisk::new();
    disk.set_root_entry_at(1, b"DIRNAME1EXT", 0x10, 8, 0);
    for cluster in 8..=10 {
        disk.set_fat_entry(cluster, 0xffff);
    }
    disk.set_cluster_entry_at(8, 0, b".          ", 0x10, 8, 0);
    disk.set_cluster_entry_at(8, 1, b"..         ", 0x10, 0, 0);
    disk.set_cluster_entry_at(8, 2, b"DIRNAME2EXT", 0x10, 9, 0);
    disk.set_cluster_entry_at(9, 0, b".          ", 0x10, 9, 0);
    disk.set_cluster_entry_at(9, 1, b"..         ", 0x10, 8, 0);
    disk.set_cluster_entry_at(9, 2, b"DIRNAME3EXT", 0x10, 10, 0);
    disk.set_cluster_entry_at(10, 0, b".          ", 0x10, 10, 0);
    disk.set_cluster_entry_at(10, 1, b"..         ", 0x10, 9, 0);
    let volume = mounted(&mut disk);
    let path = "DIRNAME1.EXT/DIRNAME2.EXT/DIRNAME3.EXT/FILE1234.TXT";
    assert_eq!(path.len(), 51);

    let mut file = volume.create_file(&mut disk, path).unwrap();
    let first = b"four-level ";
    let second = b"append works";
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, first),
        Ok(first.len())
    );
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, first.len(), second),
        Ok(second.len())
    );
    let reopened = volume.open_file(&mut disk, path).unwrap();
    let mut contents = vec![0u8; first.len() + second.len()];
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 0, &mut contents),
        Ok(contents.len())
    );
    assert_eq!(&contents, b"four-level append works");
}

#[test]
fn nested_create_rejects_bad_paths_and_append_rejects_stale_parent_chain_locations() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let volume = mounted(&mut disk);
    disk.clear_requests();
    for path in [
        "/WEB/NEW.TXT",
        "WEB//NEW.TXT",
        "WEB/./NEW.TXT",
        "WEB/../NEW.TXT",
        "A/B/C/D/E.TXT",
        "WEB/NOTE.",
        "WEB/NEW.TXT/",
    ] {
        assert_eq!(
            volume.create_file(&mut disk, path),
            Err(Error::InvalidPath),
            "path={path}"
        );
    }
    assert!(
        disk.requests.is_empty(),
        "invalid paths must cause no disk I/O"
    );
    assert!(disk.writes.is_empty());
    assert_eq!(
        volume.create_file(&mut disk, "WEB/ASSETS/NOTE.TXT/CHILD.TXT"),
        Err(Error::NotDirectory)
    );

    let mut file = volume.create_file(&mut disk, "WEB/CHAIN.TXT").unwrap();
    disk.set_fat_entry(4, 0xffff);
    disk.clear_requests();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, b"stale"),
        Err(Error::UnsupportedOperation),
        "a recorded entry in a detached continuation cluster must not be writable"
    );
    assert!(disk.writes.is_empty());
    assert!(disk.requests.iter().all(|lba| *lba < disk.count));

    let mut looping_disk = MemoryDisk::new();
    install_nested_fixture(&mut looping_disk);
    looping_disk.set_fat_entry(4, 4);
    let looping_volume = mounted(&mut looping_disk);
    looping_disk.clear_requests();
    assert_eq!(
        looping_volume.create_file(&mut looping_disk, "WEB/LOOP.TXT"),
        Err(Error::ClusterLoop)
    );
    assert!(looping_disk.writes.is_empty());
}

#[test]
fn nested_create_and_append_reject_a_free_parent_directory_cluster() {
    let mut create_disk = MemoryDisk::new();
    install_nested_fixture(&mut create_disk);
    create_disk.set_fat_entry(5, 0);
    let create_volume = mounted(&mut create_disk);
    create_disk.clear_requests();
    assert_eq!(
        create_volume.create_file(&mut create_disk, "WEB/ASSETS/NEW.TXT"),
        Err(Error::FreeCluster)
    );
    assert!(create_disk.writes.is_empty());

    let mut append_disk = MemoryDisk::new();
    install_nested_fixture(&mut append_disk);
    let append_volume = mounted(&mut append_disk);
    let mut file = append_volume
        .create_file(&mut append_disk, "WEB/ASSETS/APPEND.TXT")
        .unwrap();
    append_disk.set_fat_entry(5, 0);
    append_disk.clear_requests();
    assert_eq!(
        append_volume.write_file_at(&mut append_disk, &mut file, 0, b"must not overwrite"),
        Err(Error::FreeCluster)
    );
    assert!(append_disk.writes.is_empty());
    assert!(file.is_empty());
}

#[test]
fn full_nested_directory_grows_for_file_creation_and_missing_parent_stays_read_only() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    for slot in 3..16 {
        let name: [u8; 11] = format!("F{:07}TXT", slot).into_bytes().try_into().unwrap();
        disk.set_cluster_entry_at(5, slot, &name, 0x20, 0, 0);
    }
    let volume = mounted(&mut disk);
    disk.clear_requests();
    let created = volume
        .create_file(&mut disk, "WEB/ASSETS/EXTRA.TXT")
        .expect("a full nested directory should append a cluster");
    assert!(created.is_empty());
    assert!(volume.open_file(&mut disk, "WEB/ASSETS/EXTRA.TXT").is_ok());
    assert_eq!(disk.fat_value(0, 5), 8);
    assert_eq!(disk.fat_value(1, 5), 8);
    assert!(disk.fat_value(0, 8) >= 0xfff8);
    assert!(disk.fat_value(1, 8) >= 0xfff8);
    let writes_after_create = disk.writes.len();
    assert_eq!(
        volume.create_file(&mut disk, "WEB/MISSING/EXTRA.TXT"),
        Err(Error::FileNotFound)
    );
    assert_eq!(disk.writes.len(), writes_after_create);
}

#[test]
fn nested_directory_growth_respects_scan_limit_with_multisector_clusters() {
    let mut disk = MemoryDisk::new();
    disk.boot_mut()[13] = 2;
    disk.count = 9_000;
    put_u16(disk.boot_mut(), 19, 9_000);
    let entries_per_cluster = 2 * (SECTOR_SIZE / 32);
    let cluster_count = 4_096 / entries_per_cluster;
    install_empty_root_directory(&mut disk, b"FULLDIR    ", 4);

    for cluster_index in 0..cluster_count {
        let cluster = 4 + cluster_index as u16;
        let next = if cluster_index + 1 == cluster_count {
            0xffff
        } else {
            cluster + 1
        };
        disk.set_fat_entry(cluster, next);
        for slot in 0..entries_per_cluster {
            let entry_index = cluster_index * entries_per_cluster + slot;
            if entry_index == 0 {
                disk.set_cluster_entry_at(cluster, slot, b".          ", 0x10, 4, 0);
            } else if entry_index == 1 {
                disk.set_cluster_entry_at(cluster, slot, b"..         ", 0x10, 0, 0);
            } else {
                let name: [u8; 11] = format!("F{:07}TXT", entry_index - 2)
                    .into_bytes()
                    .try_into()
                    .unwrap();
                disk.set_cluster_entry_at(cluster, slot, &name, 0x20, 0, 0);
            }
        }
    }

    let volume = mounted(&mut disk);
    volume.create_directory(&mut disk, "SOURCE").unwrap();
    volume.create_file(&mut disk, "SOURCE/FILE.TXT").unwrap();
    disk.clear_requests();
    assert_eq!(
        volume.create_file(&mut disk, "FULLDIR/EXTRA.TXT"),
        Err(Error::DirectoryTooLarge)
    );
    assert_eq!(
        volume.create_directory(&mut disk, "FULLDIR/NEW"),
        Err(Error::DirectoryTooLarge)
    );
    assert_eq!(
        volume.copy_tree(&mut disk, "SOURCE", "FULLDIR/CLONE", |_| false),
        Err(Error::DirectoryTooLarge)
    );
    assert!(disk.writes.is_empty());
}

#[test]
fn full_nested_directory_growth_rolls_back_failed_cluster_and_tail_writes() {
    for failure in 0..3 {
        let mut disk = MemoryDisk::new();
        let volume = mounted(&mut disk);
        volume.create_directory(&mut disk, "TREE").unwrap();
        for index in 0..14 {
            volume
                .create_file(&mut disk, &format!("TREE/F{index:02}.TXT"))
                .unwrap();
        }
        assert!(volume.open_file(&mut disk, "TREE/F13.TXT").is_ok());
        match failure {
            0 => disk.fail_write_once_lba = Some(DATA_START + 3),
            1 => disk.fail_write_once_lba = Some(FAT_START + FAT_SECTORS as u32),
            _ => {
                let lba = FAT_START + FAT_SECTORS as u32;
                let next_attempt = disk.write_counts.get(&lba).copied().unwrap_or(0) + 2;
                disk.fail_write_at_nth_lba = Some((lba, next_attempt));
            }
        }

        assert_eq!(
            volume.create_file(&mut disk, "TREE/F14.TXT"),
            Err(Error::DeviceWrite(DeviceError::Io)),
            "failure case {failure}"
        );
        assert_eq!(disk.fat_value(0, 4), 0xffff, "failure case {failure}");
        assert_eq!(disk.fat_value(1, 4), 0xffff, "failure case {failure}");
        assert_eq!(disk.fat_value(0, 5), 0, "failure case {failure}");
        assert_eq!(disk.fat_value(1, 5), 0, "failure case {failure}");
        assert_eq!(
            volume.open_file(&mut disk, "TREE/F14.TXT"),
            Err(Error::FileNotFound),
            "failure case {failure}"
        );
        assert!(volume.open_file(&mut disk, "TREE/F13.TXT").is_ok());
    }
}

#[test]
fn full_nested_directory_without_free_clusters_returns_nospace_without_writes() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    volume.create_directory(&mut disk, "TREE").unwrap();
    for index in 0..14 {
        volume
            .create_file(&mut disk, &format!("TREE/F{index:02}.TXT"))
            .unwrap();
    }
    for cluster in 2..=4_928u16 {
        if disk.fat_value(0, cluster) == 0 && disk.fat_value(1, cluster) == 0 {
            disk.set_fat_entry(cluster, 0xfff7);
        }
    }
    disk.clear_requests();

    assert_eq!(
        volume.create_file(&mut disk, "TREE/F14.TXT"),
        Err(Error::NoSpace)
    );
    assert!(disk.writes.is_empty());
    assert_eq!(
        volume.open_file(&mut disk, "TREE/F14.TXT"),
        Err(Error::FileNotFound)
    );
    assert!(volume.open_file(&mut disk, "TREE/F13.TXT").is_ok());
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
        volume.read_file_at(&mut disk, reopened, MAX_FILE_BYTES - SECTOR_SIZE, &mut tail),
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
fn nested_writes_preserve_size_limit_enospc_and_parent_sector_rollback() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let volume = mounted(&mut disk);
    let mut file = volume
        .create_file(&mut disk, "WEB/ASSETS/LIMIT.TXT")
        .unwrap();
    let chunk = vec![0x35; MAX_WRITE_BYTES];
    for offset in (0..MAX_FILE_BYTES).step_by(MAX_WRITE_BYTES) {
        assert_eq!(
            volume.write_file_at(&mut disk, &mut file, offset, &chunk),
            Ok(MAX_WRITE_BYTES)
        );
    }
    assert_eq!(file.len(), MAX_FILE_BYTES);
    let reopened = volume.open_file(&mut disk, "WEB/ASSETS/LIMIT.TXT").unwrap();
    let mut readback = vec![0; MAX_FILE_BYTES];
    assert_eq!(
        volume.read_file_at(&mut disk, reopened, 0, &mut readback),
        Ok(MAX_FILE_BYTES)
    );
    assert!(readback.iter().all(|byte| *byte == 0x35));
    disk.clear_requests();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, MAX_FILE_BYTES, b"x"),
        Err(Error::FileTooLarge)
    );
    assert!(disk.writes.is_empty());
    assert!(disk.requests.is_empty());

    let mut full_disk = MemoryDisk::new();
    install_nested_fixture(&mut full_disk);
    let full_volume = mounted(&mut full_disk);
    let mut empty = full_volume
        .create_file(&mut full_disk, "WEB/ASSETS/FULL.TXT")
        .unwrap();
    for cluster in 8..=4_928 {
        full_disk.set_fat_entry(cluster, 0xfff8);
    }
    full_disk.clear_requests();
    assert_eq!(
        full_volume.write_file_at(&mut full_disk, &mut empty, 0, b"no space"),
        Err(Error::NoSpace)
    );
    assert!(full_disk.writes.is_empty());
    assert!(full_volume
        .open_file(&mut full_disk, "WEB/ASSETS/FULL.TXT")
        .unwrap()
        .is_empty());

    let mut failure_disk = MemoryDisk::new();
    install_nested_fixture(&mut failure_disk);
    let failure_volume = mounted(&mut failure_disk);
    let mut rollback = failure_volume
        .create_file(&mut failure_disk, "WEB/ASSETS/ROLLBACK.TXT")
        .unwrap();
    let original_parent = *failure_disk.sectors.get(&(DATA_START + 3)).unwrap();
    failure_disk.fail_write_once_lba = Some(DATA_START + 3);
    assert_eq!(
        failure_volume.write_file_at(&mut failure_disk, &mut rollback, 0, b"not published"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(
        *failure_disk.sectors.get(&(DATA_START + 3)).unwrap(),
        original_parent
    );
    assert_eq!(failure_disk.fat_value(0, 8), 0);
    assert_eq!(failure_disk.fat_value(1, 8), 0);
    assert!(failure_volume
        .open_file(&mut failure_disk, "WEB/ASSETS/ROLLBACK.TXT")
        .unwrap()
        .is_empty());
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
        volume.open_file_for_append(&mut disk, "INIT.ELF"),
        Err(Error::ReadOnly)
    );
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
    for bad_name in ["../BAD.TXT", "BAD.", "BAD/../FILE.TXT", "BAD?.TXT"] {
        assert_eq!(
            volume.create_file(&mut disk, bad_name),
            Err(Error::InvalidPath),
            "name={bad_name}"
        );
    }
    assert!(disk.requests.is_empty());
    assert!(disk.writes.is_empty());
    assert_eq!(
        volume.create_file(&mut disk, "INIT.ELF"),
        Err(Error::FileExists)
    );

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
    assert_eq!(
        full_volume.create_file(&mut full_disk, "A long name.txt"),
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
    disk.fail_write_from_nth_lba = Some((FAT_START + u32::from(FAT_SECTORS), 2));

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
    let readonly_handle = table.open(2, readonly, false).unwrap();
    let writable_handle = table.open(2, writable, true).unwrap();
    assert!(readonly_handle > 0);
    assert!(writable_handle > readonly_handle);
    assert!(!table.get(2, readonly_handle).unwrap().writable);
    assert!(table.get(2, writable_handle).unwrap().writable);
    assert_eq!(
        table.complete_write(2, readonly_handle, writable, 0),
        Err(file_abi::TableError::NotWritable)
    );
    assert_eq!(
        table.complete_write(2, writable_handle, writable, 0),
        Ok(())
    );
    let mut append_target = volume.create_file(&mut disk, "APPEND.TXT").unwrap();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut append_target, 0, b"base"),
        Ok(4)
    );
    let append_file = volume
        .open_file_for_append(&mut disk, "APPEND.TXT")
        .unwrap();
    let append_handle = table.open_append(2, append_file).unwrap();
    assert!(table.get(2, append_handle).unwrap().writable);
    assert_eq!(table.get(2, append_handle).unwrap().offset, 4);
    assert_eq!(
        file_abi::checked_write_count(MAX_WRITE_BYTES as u64),
        Ok(MAX_WRITE_BYTES)
    );
    assert_eq!(
        file_abi::checked_write_count((MAX_WRITE_BYTES + 1) as u64),
        Err(file_abi::TableError::WriteTooLarge)
    );
    assert_eq!(table.get(2, writable_handle).unwrap().offset, 0);
    assert_eq!(table.close(2, readonly_handle), Ok(()));
    assert_eq!(table.get(2, writable_handle).unwrap().writable, true);
}

#[test]
fn file_table_handles_are_task_bound_and_stale_generations_are_rejected() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let file = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    let mut root_table = file_abi::FileTable::EMPTY;
    let mut other_table = file_abi::FileTable::EMPTY;
    let root_handle = root_table.open(2, file, false).unwrap();
    let other_handle = other_table.open(3, file, false).unwrap();
    assert_ne!(root_handle, other_handle);
    assert_eq!(
        root_table.get(3, root_handle),
        Err(file_abi::TableError::BadDescriptor)
    );
    assert_eq!(
        other_table.get(3, root_handle),
        Err(file_abi::TableError::BadDescriptor)
    );
    assert_eq!(
        root_table.get(2, other_handle),
        Err(file_abi::TableError::BadDescriptor)
    );
    assert_eq!(root_table.close(2, root_handle), Ok(()));
    let replacement = root_table.open(2, file, false).unwrap();
    assert_ne!(root_handle, replacement);
    assert_eq!(
        root_table.get(2, root_handle),
        Err(file_abi::TableError::BadDescriptor)
    );
    root_table.clear();
    let after_cleanup = root_table.open(2, file, false).unwrap();
    assert_ne!(replacement, after_cleanup);
}

#[test]
fn bounds_a_directory_scan_to_4096_entries() {
    let mut disk = MemoryDisk::new();
    disk.set_root_entry_at(1, b"WEB        ", 0x10, 4, 0);
    for cluster in 4u16..260 {
        for slot in 0..16 {
            disk.set_cluster_entry_at(cluster, slot, b"OTHER   TXT", 0x20, 0, 0);
        }
        disk.set_fat_entry(cluster, cluster + 1);
    }
    let volume = mounted(&mut disk);
    disk.clear_requests();

    assert_eq!(
        volume.open_file(&mut disk, "WEB/MISSING.TXT"),
        Err(Error::DirectoryTooLarge)
    );
    let empty = DirectoryEntry {
        name: [0; 11],
        attributes: 0,
        size: 0,
    };
    let mut output = vec![empty; 4_097];
    disk.clear_requests();
    assert_eq!(
        volume.list_directory(&mut disk, "WEB", &mut output),
        Err(Error::DirectoryTooLarge)
    );
    assert!(disk.requests.iter().all(|lba| *lba < disk.count));
    assert!(disk.writes.is_empty());
}

#[test]
fn unlinks_a_multicluster_file_hides_it_and_reuses_its_clusters() {
    let mut disk = MemoryDisk::new();
    disk.set_root_entry_at(1, b"KEEP    TXT", 0x20, 4, 18);
    disk.set_fat_entry(4, 0xffff);
    let mut keep_data = [0u8; SECTOR_SIZE];
    keep_data[..18].copy_from_slice(b"other file is safe");
    disk.sectors.insert(DATA_START + 2, keep_data);
    let volume = mounted(&mut disk);

    volume.unlink_file(&mut disk, "INIT.ELF").unwrap();
    for cluster in [2, 3] {
        assert_eq!(disk.fat_value(0, cluster), 0);
        assert_eq!(disk.fat_value(1, cluster), 0);
    }
    assert_eq!(disk.sectors[&ROOT_START][0], 0xe5);
    let empty = DirectoryEntry {
        name: [0; 11],
        attributes: 0,
        size: 0,
    };
    let mut entries = [empty; 4];
    assert_eq!(volume.list_directory(&mut disk, "", &mut entries), Ok(1));
    assert_eq!(&entries[0].name, b"KEEP    TXT");
    assert_eq!(
        volume.open_file(&mut disk, "INIT.ELF"),
        Err(Error::FileNotFound)
    );

    let mut replacement = volume.create_file(&mut disk, "NEW.TXT").unwrap();
    let replacement_data = [0x5a; 600];
    assert_eq!(
        volume.write_file_at(&mut disk, &mut replacement, 0, &replacement_data),
        Ok(replacement_data.len())
    );
    assert_eq!(volume.open_file(&mut disk, "NEW.TXT").unwrap().len(), 600);
    assert_eq!(disk.fat_value(0, 2), 3);
    assert_eq!(disk.fat_value(1, 2), 3);
    assert_eq!(disk.fat_value(0, 3), 0xffff);
    assert_eq!(disk.fat_value(1, 3), 0xffff);
    let mut keep_readback = [0u8; 32];
    assert_eq!(
        volume.read_file(&mut disk, "KEEP.TXT", &mut keep_readback),
        Ok(18)
    );
    assert_eq!(&keep_readback[..18], b"other file is safe");
}

#[test]
fn unlinks_empty_files_and_rejects_invalid_missing_directory_and_readonly_targets() {
    let mut empty_disk = MemoryDisk::new();
    empty_disk.set_root_entry_at(1, b"EMPTY   TXT", 0x20, 0, 0);
    let empty_volume = mounted(&mut empty_disk);
    empty_volume
        .unlink_file(&mut empty_disk, "EMPTY.TXT")
        .unwrap();
    assert_eq!(empty_disk.sectors[&ROOT_START][32], 0xe5);

    for path in ["../INIT.ELF", "INIT/../ELF", "", "BAD?NAME"] {
        let mut disk = MemoryDisk::new();
        let volume = mounted(&mut disk);
        disk.clear_requests();
        assert_eq!(
            volume.unlink_file(&mut disk, path),
            Err(Error::InvalidPath),
            "{path}"
        );
        assert!(disk.requests.is_empty());
        assert!(disk.writes.is_empty());
    }

    let mut missing_disk = MemoryDisk::new();
    let missing_volume = mounted(&mut missing_disk);
    assert_eq!(
        missing_volume.unlink_file(&mut missing_disk, "MISSING.TXT"),
        Err(Error::FileNotFound)
    );
    assert!(missing_disk.writes.is_empty());

    let mut directory_disk = MemoryDisk::new();
    directory_disk.set_root_entry_at(1, b"SUBDIR     ", 0x10, 4, 0);
    directory_disk.set_fat_entry(4, 0xffff);
    let directory_volume = mounted(&mut directory_disk);
    assert_eq!(
        directory_volume.unlink_file(&mut directory_disk, "SUBDIR"),
        Err(Error::IsDirectory)
    );
    assert!(directory_disk.writes.is_empty());

    let mut readonly_disk = MemoryDisk::new();
    readonly_disk.set_root_entry_at(1, b"LOCKED  TXT", 0x21, 4, 0);
    readonly_disk.set_fat_entry(4, 0xffff);
    let readonly_volume = mounted(&mut readonly_disk);
    assert_eq!(
        readonly_volume.unlink_file(&mut readonly_disk, "LOCKED.TXT"),
        Err(Error::ReadOnly)
    );
    assert!(readonly_disk.writes.is_empty());
}

#[test]
fn refuses_duplicate_entries_malformed_chains_fat_mismatch_and_crosslinks() {
    let mut duplicate_disk = MemoryDisk::new();
    duplicate_disk.set_root_entry_at(1, b"DUP     TXT", 0x20, 4, 0);
    duplicate_disk.set_root_entry_at(2, b"DUP     TXT", 0x20, 5, 0);
    duplicate_disk.set_fat_entry(4, 0xffff);
    duplicate_disk.set_fat_entry(5, 0xffff);
    let duplicate_volume = mounted(&mut duplicate_disk);
    assert_eq!(
        duplicate_volume.unlink_file(&mut duplicate_disk, "DUP.TXT"),
        Err(Error::FileExists)
    );
    assert!(duplicate_disk.writes.is_empty());

    let mut free_disk = MemoryDisk::new();
    free_disk.set_fat_entry(2, 0);
    let free_volume = mounted(&mut free_disk);
    assert_eq!(
        free_volume.unlink_file(&mut free_disk, "INIT.ELF"),
        Err(Error::FreeCluster)
    );
    assert!(free_disk.writes.is_empty());

    let mut loop_disk = MemoryDisk::new();
    loop_disk.set_fat_entry(3, 2);
    let loop_volume = mounted(&mut loop_disk);
    assert_eq!(
        loop_volume.unlink_file(&mut loop_disk, "INIT.ELF"),
        Err(Error::ClusterLoop)
    );
    assert!(loop_disk.writes.is_empty());

    let mut short_disk = MemoryDisk::new();
    short_disk.set_root_entry(b"INIT    ELF", 0x20, 2, 1024);
    short_disk.set_fat_entry(2, 0xffff);
    let short_volume = mounted(&mut short_disk);
    assert_eq!(
        short_volume.unlink_file(&mut short_disk, "INIT.ELF"),
        Err(Error::ChainTooShort)
    );
    assert!(short_disk.writes.is_empty());

    let mut mirror_disk = MemoryDisk::new();
    mirror_disk.set_fat_entry_copy(1, 2, 0xffff);
    let mirror_volume = mounted(&mut mirror_disk);
    assert_eq!(
        mirror_volume.unlink_file(&mut mirror_disk, "INIT.ELF"),
        Err(Error::InvalidFatTable)
    );
    assert!(mirror_disk.writes.is_empty());

    let mut entry_link_disk = MemoryDisk::new();
    entry_link_disk.set_root_entry_at(1, b"ALIAS   TXT", 0x20, 2, 100);
    let entry_link_volume = mounted(&mut entry_link_disk);
    assert_eq!(
        entry_link_volume.unlink_file(&mut entry_link_disk, "INIT.ELF"),
        Err(Error::CrossLinked)
    );
    assert!(entry_link_disk.writes.is_empty());

    let mut fat_link_disk = MemoryDisk::new();
    fat_link_disk.set_root_entry_at(1, b"OTHER   TXT", 0x20, 4, 100);
    fat_link_disk.set_fat_entry(4, 2);
    let fat_link_volume = mounted(&mut fat_link_disk);
    assert_eq!(
        fat_link_volume.unlink_file(&mut fat_link_disk, "INIT.ELF"),
        Err(Error::CrossLinked)
    );
    assert!(fat_link_disk.writes.is_empty());
}

#[test]
fn failed_directory_and_fat_writes_restore_the_file_when_rollback_succeeds() {
    let mut directory_disk = MemoryDisk::new();
    let volume = mounted(&mut directory_disk);
    let original_directory = directory_disk.sectors[&ROOT_START];
    let original_fat = [
        directory_disk.fat_value(0, 2),
        directory_disk.fat_value(0, 3),
    ];
    directory_disk.fail_write_once_lba = Some(ROOT_START);
    assert_eq!(
        volume.unlink_file(&mut directory_disk, "INIT.ELF"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(directory_disk.sectors[&ROOT_START], original_directory);
    assert_eq!(directory_disk.fat_value(0, 2), original_fat[0]);
    assert_eq!(directory_disk.fat_value(0, 3), original_fat[1]);

    let mut fat_disk = MemoryDisk::new();
    let volume = mounted(&mut fat_disk);
    let original_directory = fat_disk.sectors[&ROOT_START];
    let original_fat = [
        fat_disk.fat_value(0, 2),
        fat_disk.fat_value(1, 2),
        fat_disk.fat_value(0, 3),
        fat_disk.fat_value(1, 3),
    ];
    fat_disk.fail_write_once_lba = Some(FAT_START + u32::from(FAT_SECTORS));
    assert_eq!(
        volume.unlink_file(&mut fat_disk, "INIT.ELF"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(fat_disk.sectors[&ROOT_START], original_directory);
    assert_eq!(
        [
            fat_disk.fat_value(0, 2),
            fat_disk.fat_value(1, 2),
            fat_disk.fat_value(0, 3),
            fat_disk.fat_value(1, 3)
        ],
        original_fat
    );
}

#[test]
fn bounds_unlink_directory_reference_scans_before_any_mutation() {
    let mut disk = MemoryDisk::new();
    for index in 0..257usize {
        let cluster = 10 + index as u16;
        let name = format!("D{index:07}").into_bytes();
        let mut short_name = [b' '; 11];
        short_name[..8].copy_from_slice(&name);
        disk.set_root_entry_at(index + 1, &short_name, 0x10, cluster, 0);
        disk.set_fat_entry(cluster, 0xffff);
    }
    let volume = mounted(&mut disk);
    disk.clear_requests();
    assert_eq!(
        volume.unlink_file(&mut disk, "INIT.ELF"),
        Err(Error::DirectoryTooLarge)
    );
    assert!(disk.writes.is_empty());
    assert!(disk.requests.iter().all(|lba| *lba < disk.count));
}

#[test]
fn removes_empty_root_nested_and_multicluster_directories_and_reuses_clusters() {
    let mut root_disk = MemoryDisk::new();
    let root_volume = mounted(&mut root_disk);
    root_volume
        .create_directory(&mut root_disk, "EMPTY")
        .unwrap();
    assert_eq!(root_disk.fat_value(0, 4), 0xffff);
    root_volume
        .remove_directory(&mut root_disk, "EMPTY")
        .unwrap();
    assert_eq!(root_disk.sectors[&ROOT_START][32], 0xe5);
    assert_eq!(root_disk.fat_value(0, 4), 0);
    assert_eq!(root_disk.fat_value(1, 4), 0);
    assert_eq!(
        root_volume.open_file(&mut root_disk, "EMPTY"),
        Err(Error::FileNotFound)
    );
    root_volume
        .create_directory(&mut root_disk, "REUSE")
        .unwrap();
    assert_eq!(root_disk.fat_value(0, 4), 0xffff);
    assert_eq!(root_disk.fat_value(1, 4), 0xffff);

    let mut nested_disk = MemoryDisk::new();
    install_nested_fixture(&mut nested_disk);
    let nested_volume = mounted(&mut nested_disk);
    nested_volume
        .create_directory(&mut nested_disk, "WEB/ASSETS/EMPTY")
        .unwrap();
    assert_eq!(nested_disk.fat_value(0, 8), 0xffff);
    nested_volume
        .remove_directory(&mut nested_disk, "WEB/ASSETS/EMPTY")
        .unwrap();
    assert_eq!(nested_disk.fat_value(0, 8), 0);
    assert_eq!(nested_disk.fat_value(1, 8), 0);

    let mut multicluster_disk = MemoryDisk::new();
    install_empty_root_directory(&mut multicluster_disk, b"LONG       ", 8);
    multicluster_disk.set_fat_entry(8, 9);
    multicluster_disk.set_fat_entry(9, 0xffff);
    let multicluster_volume = mounted(&mut multicluster_disk);
    multicluster_volume
        .remove_directory(&mut multicluster_disk, "LONG")
        .unwrap();
    for cluster in [8, 9] {
        assert_eq!(multicluster_disk.fat_value(0, cluster), 0);
        assert_eq!(multicluster_disk.fat_value(1, cluster), 0);
    }
}

#[test]
fn rmdir_rejects_nonempty_files_bad_paths_missing_targets_and_readonly_directories() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    volume.create_directory(&mut disk, "EMPTY").unwrap();
    volume.create_file(&mut disk, "EMPTY/CHILD.TXT").unwrap();
    disk.clear_requests();
    assert_eq!(
        volume.remove_directory(&mut disk, "EMPTY"),
        Err(Error::DirectoryNotEmpty)
    );
    assert_eq!(
        volume.remove_directory(&mut disk, "INIT.ELF"),
        Err(Error::NotDirectory)
    );
    assert_eq!(
        volume.remove_directory(&mut disk, "MISSING"),
        Err(Error::FileNotFound)
    );
    for path in ["", "/", "../EMPTY", "EMPTY/../INIT.ELF", "BAD?NAME"] {
        assert_eq!(
            volume.remove_directory(&mut disk, path),
            Err(Error::InvalidPath),
            "{path}"
        );
    }
    assert!(disk.writes.is_empty());

    let mut readonly_disk = MemoryDisk::new();
    let readonly_volume = mounted(&mut readonly_disk);
    readonly_volume
        .create_directory(&mut readonly_disk, "LOCKED")
        .unwrap();
    readonly_disk.sectors.get_mut(&ROOT_START).unwrap()[32 + 11] |= 0x01;
    readonly_disk.clear_requests();
    assert_eq!(
        readonly_volume.remove_directory(&mut readonly_disk, "LOCKED"),
        Err(Error::ReadOnly)
    );
    assert!(readonly_disk.writes.is_empty());
}

#[test]
fn rmdir_rejects_malformed_chains_fat_mismatch_duplicate_and_crosslinks_before_writes() {
    let mut malformed_disk = MemoryDisk::new();
    install_empty_root_directory(&mut malformed_disk, b"BROKEN     ", 4);
    malformed_disk.sectors.get_mut(&(DATA_START + 2)).unwrap()[..32].fill(0);
    let malformed_volume = mounted(&mut malformed_disk);
    assert_eq!(
        malformed_volume.remove_directory(&mut malformed_disk, "BROKEN"),
        Err(Error::UnsupportedOperation)
    );
    assert!(malformed_disk.writes.is_empty());

    let mut loop_disk = MemoryDisk::new();
    install_empty_root_directory(&mut loop_disk, b"LOOP       ", 4);
    loop_disk.set_fat_entry(4, 4);
    let loop_volume = mounted(&mut loop_disk);
    assert_eq!(
        loop_volume.remove_directory(&mut loop_disk, "LOOP"),
        Err(Error::ClusterLoop)
    );
    assert!(loop_disk.writes.is_empty());

    let mut mirror_disk = MemoryDisk::new();
    install_empty_root_directory(&mut mirror_disk, b"MIRROR     ", 4);
    mirror_disk.set_fat_entry_copy(1, 4, 0xfff8);
    let mirror_volume = mounted(&mut mirror_disk);
    assert_eq!(
        mirror_volume.remove_directory(&mut mirror_disk, "MIRROR"),
        Err(Error::InvalidFatTable)
    );
    assert!(mirror_disk.writes.is_empty());

    let mut duplicate_disk = MemoryDisk::new();
    install_empty_root_directory(&mut duplicate_disk, b"DUP        ", 4);
    duplicate_disk.set_root_entry_at(2, b"DUP        ", 0x10, 5, 0);
    duplicate_disk.set_fat_entry(5, 0xffff);
    let duplicate_volume = mounted(&mut duplicate_disk);
    assert_eq!(
        duplicate_volume.remove_directory(&mut duplicate_disk, "DUP"),
        Err(Error::FileExists)
    );
    assert!(duplicate_disk.writes.is_empty());

    let mut entry_link_disk = MemoryDisk::new();
    install_empty_root_directory(&mut entry_link_disk, b"TARGET     ", 4);
    entry_link_disk.set_root_entry_at(2, b"ALIAS      ", 0x10, 4, 0);
    let entry_link_volume = mounted(&mut entry_link_disk);
    assert_eq!(
        entry_link_volume.remove_directory(&mut entry_link_disk, "TARGET"),
        Err(Error::CrossLinked)
    );
    assert!(entry_link_disk.writes.is_empty());

    let mut fat_link_disk = MemoryDisk::new();
    install_empty_root_directory(&mut fat_link_disk, b"TARGET     ", 4);
    fat_link_disk.set_fat_entry(5, 4);
    let fat_link_volume = mounted(&mut fat_link_disk);
    assert_eq!(
        fat_link_volume.remove_directory(&mut fat_link_disk, "TARGET"),
        Err(Error::CrossLinked)
    );
    assert!(fat_link_disk.writes.is_empty());

    let mut oversized_disk = MemoryDisk::new();
    install_empty_root_directory(&mut oversized_disk, b"LONG       ", 4);
    for cluster in 4..260 {
        oversized_disk.set_fat_entry(cluster, cluster + 1);
    }
    oversized_disk.set_fat_entry(260, 0xffff);
    let oversized_volume = mounted(&mut oversized_disk);
    assert_eq!(
        oversized_volume.remove_directory(&mut oversized_disk, "LONG"),
        Err(Error::DirectoryTooLarge)
    );
    assert!(oversized_disk.writes.is_empty());
}

#[test]
fn rmdir_write_failures_restore_or_safely_leave_the_directory_hidden() {
    let mut directory_disk = MemoryDisk::new();
    install_empty_root_directory(&mut directory_disk, b"EMPTY      ", 4);
    let directory_volume = mounted(&mut directory_disk);
    let original_directory = directory_disk.sectors[&ROOT_START];
    directory_disk.fail_write_once_lba = Some(ROOT_START);
    assert_eq!(
        directory_volume.remove_directory(&mut directory_disk, "EMPTY"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(directory_disk.sectors[&ROOT_START], original_directory);
    assert_eq!(directory_disk.fat_value(0, 4), 0xffff);
    assert_eq!(directory_disk.fat_value(1, 4), 0xffff);

    let mut transient_fat_disk = MemoryDisk::new();
    install_empty_root_directory(&mut transient_fat_disk, b"EMPTY      ", 4);
    let transient_volume = mounted(&mut transient_fat_disk);
    let original_directory = transient_fat_disk.sectors[&ROOT_START];
    transient_fat_disk.fail_write_once_lba = Some(FAT_START + u32::from(FAT_SECTORS));
    assert_eq!(
        transient_volume.remove_directory(&mut transient_fat_disk, "EMPTY"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(transient_fat_disk.sectors[&ROOT_START], original_directory);
    assert_eq!(transient_fat_disk.fat_value(0, 4), 0xffff);
    assert_eq!(transient_fat_disk.fat_value(1, 4), 0xffff);

    let mut persistent_fat_disk = MemoryDisk::new();
    install_empty_root_directory(&mut persistent_fat_disk, b"EMPTY      ", 4);
    let persistent_volume = mounted(&mut persistent_fat_disk);
    persistent_fat_disk.fail_write_lba = Some(FAT_START + u32::from(FAT_SECTORS));
    assert_eq!(
        persistent_volume.remove_directory(&mut persistent_fat_disk, "EMPTY"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(persistent_fat_disk.sectors[&ROOT_START][32], 0xe5);
    assert_eq!(persistent_fat_disk.fat_value(0, 4), 0xffff);
    assert_eq!(persistent_fat_disk.fat_value(1, 4), 0xffff);
}

#[test]
fn rmdir_bounds_entry_scans_with_multisector_clusters_before_writing() {
    let mut disk = MemoryDisk::new();
    disk.count = 10_000;
    put_u16(disk.boot_mut(), 19, 10_000);
    disk.boot_mut()[13] = 2;

    let mut root = [0u8; SECTOR_SIZE];
    root[..11].copy_from_slice(b"LONG       ");
    root[11] = 0x10;
    put_u16(&mut root, 26, 4);
    disk.sectors.insert(ROOT_START, root);

    for cluster in 4..=132u16 {
        let next = if cluster == 132 { 0xffff } else { cluster + 1 };
        disk.set_fat_entry(cluster, next);
        for sector_index in 0..2u32 {
            let lba = DATA_START + (u32::from(cluster) - 2) * 2 + sector_index;
            let mut sector = [0xe5; SECTOR_SIZE];
            if cluster == 4 && sector_index == 0 {
                sector[..11].copy_from_slice(b".          ");
                sector[11] = 0x10;
                put_u16(&mut sector, 26, 4);
                put_u32(&mut sector, 28, 0);
                sector[32..43].copy_from_slice(b"..         ");
                sector[43] = 0x10;
                put_u16(&mut sector, 58, 0);
                put_u32(&mut sector, 60, 0);
            }
            disk.sectors.insert(lba, sector);
        }
    }

    let volume = mounted(&mut disk);
    disk.clear_requests();
    assert_eq!(
        volume.remove_directory(&mut disk, "LONG"),
        Err(Error::DirectoryTooLarge)
    );
    assert!(disk.writes.is_empty());
}

#[test]
fn renames_root_and_nested_files_without_changing_clusters_or_contents() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let original_entry = disk.sectors[&ROOT_START][..32].to_vec();
    let original_fat = [
        disk.fat_value(0, 2),
        disk.fat_value(1, 2),
        disk.fat_value(0, 3),
        disk.fat_value(1, 3),
    ];
    let original = volume.open_file(&mut disk, "INIT.ELF").unwrap();

    volume
        .rename_path(&mut disk, "INIT.ELF", "renamed.elf")
        .unwrap();

    let renamed_entry = &disk.sectors[&ROOT_START][..32];
    assert_eq!(&renamed_entry[..11], b"RENAMED ELF");
    assert_eq!(&renamed_entry[11..], &original_entry[11..]);
    assert_eq!(
        [
            disk.fat_value(0, 2),
            disk.fat_value(1, 2),
            disk.fat_value(0, 3),
            disk.fat_value(1, 3)
        ],
        original_fat
    );
    assert_eq!(disk.writes, [ROOT_START]);
    assert_eq!(
        volume.open_file(&mut disk, "INIT.ELF"),
        Err(Error::FileNotFound)
    );
    let renamed = volume.open_file(&mut disk, "RENAMED.ELF").unwrap();
    assert!(renamed.same_directory_entry(original));
    let mut bytes = [0u8; 600];
    assert_eq!(
        volume.read_file_at(&mut disk, renamed, 0, &mut bytes),
        Ok(600)
    );
    for (index, byte) in bytes.iter().enumerate() {
        assert_eq!(*byte, index.wrapping_mul(17) as u8);
    }

    let mut nested_disk = MemoryDisk::new();
    install_nested_fixture(&mut nested_disk);
    let nested_volume = mounted(&mut nested_disk);
    nested_volume
        .rename_path(
            &mut nested_disk,
            "WEB/ASSETS/NOTE.TXT",
            "WEB/ASSETS/RENAMED.TXT",
        )
        .unwrap();
    let mut nested_bytes = [0u8; 21];
    let nested_file = nested_volume
        .open_file(&mut nested_disk, "WEB/ASSETS/RENAMED.TXT")
        .unwrap();
    assert_eq!(
        nested_volume.read_file_at(&mut nested_disk, nested_file, 0, &mut nested_bytes),
        Ok(21)
    );
    assert_eq!(&nested_bytes, b"nested directory data");
}

#[test]
fn moves_files_between_existing_directories_without_changing_metadata_or_clusters() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let volume = mounted(&mut disk);
    let original_entry = disk.sectors[&ROOT_START][..32].to_vec();
    let original_fat = [
        disk.fat_value(0, 2),
        disk.fat_value(1, 2),
        disk.fat_value(0, 3),
    ];

    volume
        .rename_path(&mut disk, "INIT.ELF", "WEB/ASSETS/MOVED.ELF")
        .unwrap();

    assert_eq!(disk.sectors[&ROOT_START][0], 0xe5);
    let assets_lba = DATA_START + 3;
    let moved_entry = &disk.sectors[&assets_lba][3 * 32..4 * 32];
    assert_eq!(&moved_entry[..11], b"MOVED   ELF");
    assert_eq!(&moved_entry[11..], &original_entry[11..]);
    assert_eq!(
        [
            disk.fat_value(0, 2),
            disk.fat_value(1, 2),
            disk.fat_value(0, 3)
        ],
        original_fat
    );
    assert_eq!(
        volume.open_file(&mut disk, "INIT.ELF"),
        Err(Error::FileNotFound)
    );
    let moved = volume.open_file(&mut disk, "WEB/ASSETS/MOVED.ELF").unwrap();
    assert_eq!(moved.len(), 600);
    let mut bytes = [0u8; 600];
    assert_eq!(
        volume.read_file_at(&mut disk, moved, 0, &mut bytes),
        Ok(600)
    );
    for (index, byte) in bytes.iter().enumerate() {
        assert_eq!(*byte, index.wrapping_mul(17) as u8);
    }

    volume
        .rename_path(&mut disk, "WEB/ASSETS/MOVED.ELF", "RETURN.ELF")
        .unwrap();
    assert_eq!(
        volume.open_file(&mut disk, "WEB/ASSETS/MOVED.ELF"),
        Err(Error::FileNotFound)
    );
    assert_eq!(
        volume.open_file(&mut disk, "RETURN.ELF").unwrap().len(),
        600
    );
}

#[test]
fn moves_and_renames_directories_while_preserving_contents_and_parent_links() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    disk.set_root_entry_at(2, b"TARGET     ", 0x10, 8, 0);
    disk.set_fat_entry(8, 0xffff);
    disk.set_cluster_entry_at(8, 0, b".          ", 0x10, 8, 0);
    disk.set_cluster_entry_at(8, 1, b"..         ", 0x10, 0, 0);
    let volume = mounted(&mut disk);
    let source_fat = [disk.fat_value(0, 5), disk.fat_value(1, 5)];

    volume
        .rename_path(&mut disk, "WEB/ASSETS", "TARGET/ASSETS")
        .unwrap();
    assert_eq!(
        volume.open_file(&mut disk, "WEB/ASSETS/NOTE.TXT"),
        Err(Error::FileNotFound)
    );
    let source_dotdot = &disk.sectors[&(DATA_START + 3)][58..60];
    assert_eq!(u16::from_le_bytes([source_dotdot[0], source_dotdot[1]]), 8);
    assert_eq!([disk.fat_value(0, 5), disk.fat_value(1, 5)], source_fat);
    let moved = volume
        .open_file(&mut disk, "TARGET/ASSETS/NOTE.TXT")
        .unwrap();
    let mut bytes = [0; 21];
    assert_eq!(volume.read_file_at(&mut disk, moved, 0, &mut bytes), Ok(21));
    assert_eq!(&bytes, b"nested directory data");

    volume
        .rename_path(&mut disk, "TARGET/ASSETS", "ASSETS")
        .unwrap();
    let root_dotdot = &disk.sectors[&(DATA_START + 3)][58..60];
    assert_eq!(u16::from_le_bytes([root_dotdot[0], root_dotdot[1]]), 0);
    volume.rename_path(&mut disk, "ASSETS", "RENAMED").unwrap();
    let renamed = volume.open_file(&mut disk, "RENAMED/NOTE.TXT").unwrap();
    assert_eq!(
        volume.read_file_at(&mut disk, renamed, 0, &mut bytes),
        Ok(21)
    );
    assert_eq!(&bytes, b"nested directory data");
}

#[test]
fn directory_moves_reject_cycles_existing_targets_and_readonly_directories_without_writes() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    disk.set_root_entry_at(2, b"READONLY   ", 0x11, 8, 0);
    disk.set_fat_entry(8, 0xffff);
    disk.set_cluster_entry_at(8, 0, b".          ", 0x10, 8, 0);
    disk.set_cluster_entry_at(8, 1, b"..         ", 0x10, 0, 0);
    let volume = mounted(&mut disk);
    disk.clear_requests();

    assert_eq!(
        volume.rename_path(&mut disk, "WEB/ASSETS", "WEB/ASSETS/CHILD"),
        Err(Error::DirectoryCycle)
    );
    assert_eq!(
        volume.rename_path(&mut disk, "WEB/ASSETS", "WEB/OTHER.TXT"),
        Err(Error::FileExists)
    );
    assert_eq!(
        volume.rename_path(&mut disk, "READONLY", "RENAMED"),
        Err(Error::UnsupportedOperation)
    );
    assert!(disk.writes.is_empty());
    assert!(volume.open_file(&mut disk, "WEB/ASSETS/NOTE.TXT").is_ok());
}

#[test]
fn failed_directory_move_publication_restores_source_and_original_parent_link() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    disk.set_root_entry_at(2, b"TARGET     ", 0x10, 8, 0);
    disk.set_fat_entry(8, 0xffff);
    disk.set_cluster_entry_at(8, 0, b".          ", 0x10, 8, 0);
    disk.set_cluster_entry_at(8, 1, b"..         ", 0x10, 0, 0);
    disk.fail_write_at_nth_lba = Some((DATA_START + 6, 2));
    let volume = mounted(&mut disk);

    assert_eq!(
        volume.rename_path(&mut disk, "WEB/ASSETS", "TARGET/ASSETS"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(
        volume
            .open_file(&mut disk, "WEB/ASSETS/NOTE.TXT")
            .unwrap()
            .len(),
        21
    );
    assert_eq!(
        volume.open_file(&mut disk, "TARGET/ASSETS/NOTE.TXT"),
        Err(Error::FileNotFound)
    );
    let source_dotdot = &disk.sectors[&(DATA_START + 3)][58..60];
    assert_eq!(u16::from_le_bytes([source_dotdot[0], source_dotdot[1]]), 4);
}

#[test]
fn cross_directory_move_rejects_existing_targets_and_grows_full_directories() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let volume = mounted(&mut disk);
    disk.set_cluster_entry_at(5, 3, b"EXISTS  TXT", 0x20, 0, 0);
    disk.clear_requests();

    assert_eq!(
        volume.rename_path(&mut disk, "INIT.ELF", "WEB/ASSETS/EXISTS.TXT"),
        Err(Error::FileExists)
    );
    assert_eq!(
        volume.rename_path(&mut disk, "INIT.ELF", "MISSING/MOVED.ELF"),
        Err(Error::FileNotFound)
    );
    assert_eq!(
        volume.rename_path(&mut disk, "INIT.ELF", "WEB/ASSETS/../MOVED.ELF"),
        Err(Error::InvalidPath)
    );
    assert!(disk.writes.is_empty());
    assert_eq!(volume.open_file(&mut disk, "INIT.ELF").unwrap().len(), 600);

    let mut full_disk = MemoryDisk::new();
    full_disk.set_root_entry_at(1, b"FULL       ", 0x10, 4, 0);
    full_disk.set_fat_entry(4, 0xffff);
    full_disk.set_cluster_entry_at(4, 0, b".          ", 0x10, 4, 0);
    full_disk.set_cluster_entry_at(4, 1, b"..         ", 0x10, 0, 0);
    for slot in 2..16 {
        let name = format!("F{:07}TXT", slot).into_bytes();
        let mut short_name = [b' '; 11];
        short_name.copy_from_slice(&name);
        full_disk.set_cluster_entry_at(4, slot, &short_name, 0x20, 0, 0);
    }
    let full_volume = mounted(&mut full_disk);
    full_disk.clear_requests();
    full_volume
        .rename_path(&mut full_disk, "INIT.ELF", "FULL/MOVED.ELF")
        .expect("cross-directory rename should grow the destination directory");
    assert_eq!(
        full_volume
            .open_file(&mut full_disk, "FULL/MOVED.ELF")
            .unwrap()
            .len(),
        600
    );
    assert_eq!(
        full_volume.open_file(&mut full_disk, "INIT.ELF"),
        Err(Error::FileNotFound)
    );
    assert_eq!(full_disk.fat_value(0, 4), 5);
    assert_eq!(full_disk.fat_value(1, 4), 5);
    assert!(full_disk.fat_value(0, 5) >= 0xfff8);
    assert!(full_disk.fat_value(1, 5) >= 0xfff8);
}

#[test]
fn failed_cross_directory_move_restores_source_when_destination_stays_unwritten() {
    let mut disk = MemoryDisk::new();
    install_nested_fixture(&mut disk);
    let assets_lba = DATA_START + 3;
    disk.set_cluster_entry_at(5, 3, b"DELETED TXT", 0x20, 0, 0);
    disk.sectors.get_mut(&assets_lba).unwrap()[3 * 32] = 0xe5;
    disk.fail_write_lba = Some(assets_lba);
    let volume = mounted(&mut disk);

    assert_eq!(
        volume.rename_path(&mut disk, "INIT.ELF", "WEB/ASSETS/MOVED.ELF"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(volume.open_file(&mut disk, "INIT.ELF").unwrap().len(), 600);
    assert_eq!(
        volume.open_file(&mut disk, "WEB/ASSETS/MOVED.ELF"),
        Err(Error::FileNotFound)
    );
    assert_eq!(disk.sectors[&ROOT_START][0], b'I');
    assert_eq!(disk.sectors[&assets_lba][3 * 32], 0xe5);
}

#[test]
fn rename_rejects_overwrite_malformed_directory_readonly_cross_directory_and_bad_paths() {
    let mut disk = MemoryDisk::new();
    disk.set_root_entry_at(1, b"EXISTS  TXT", 0x20, 0, 0);
    disk.set_root_entry_at(2, b"LOCKED  TXT", 0x21, 0, 0);
    disk.set_root_entry_at(3, b"SUBDIR     ", 0x10, 4, 0);
    disk.set_fat_entry(4, 0xffff);
    let volume = mounted(&mut disk);
    disk.clear_requests();

    assert_eq!(
        volume.rename_path(&mut disk, "INIT.ELF", "EXISTS.TXT"),
        Err(Error::FileExists)
    );
    assert_eq!(
        volume.rename_path(&mut disk, "SUBDIR", "RENAMED"),
        Err(Error::UnsupportedOperation)
    );
    assert_eq!(
        volume.rename_path(&mut disk, "LOCKED.TXT", "UNLOCKED.TXT"),
        Err(Error::ReadOnly)
    );
    assert_eq!(
        volume.rename_path(&mut disk, "INIT.ELF", "MISSING/RENAMED.ELF"),
        Err(Error::FileNotFound)
    );
    assert_eq!(
        volume.rename_path(&mut disk, "MISSING.TXT", "RENAMED.TXT"),
        Err(Error::FileNotFound)
    );
    for path in ["", "../INIT.ELF", "INIT/../ELF", "BAD?NAME"] {
        assert_eq!(
            volume.rename_path(&mut disk, "INIT.ELF", path),
            Err(Error::InvalidPath),
            "destination={path}"
        );
    }
    assert!(disk.writes.is_empty());
    assert!(disk.requests.iter().all(|lba| *lba < disk.count));
}

#[test]
fn failed_rename_write_restores_the_original_directory_sector() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let original_directory = disk.sectors[&ROOT_START];
    let original_fat = [disk.fat_value(0, 2), disk.fat_value(1, 2)];
    disk.fail_write_once_lba = Some(ROOT_START);

    assert_eq!(
        volume.rename_path(&mut disk, "INIT.ELF", "RENAMED.ELF"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(disk.sectors[&ROOT_START], original_directory);
    assert_eq!([disk.fat_value(0, 2), disk.fat_value(1, 2)], original_fat);
    assert_eq!(volume.open_file(&mut disk, "INIT.ELF").unwrap().len(), 600);
    assert_eq!(
        volume.open_file(&mut disk, "RENAMED.ELF"),
        Err(Error::FileNotFound)
    );
}

#[test]
fn file_table_detects_and_releases_the_same_unlink_target_identity() {
    let mut disk = MemoryDisk::new();
    disk.set_root_entry_at(1, b"OTHER   TXT", 0x20, 4, 0);
    disk.set_fat_entry(4, 0xffff);
    let volume = mounted(&mut disk);
    let target = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    let other = volume.open_file(&mut disk, "OTHER.TXT").unwrap();
    let mut table = file_abi::FileTable::EMPTY;
    let handle = table.open(2, target, false).unwrap();
    assert!(table.has_open_file(target));
    assert!(!table.has_open_file(other));
    table.close(2, handle).unwrap();
    assert!(!table.has_open_file(target));
}
#[test]
fn remove_tree_deletes_nested_files_and_directories_but_preserves_siblings() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    volume
        .create_directories(&mut disk, "TREE/SUB/LEAF")
        .unwrap();
    volume.create_directory(&mut disk, "KEEP").unwrap();

    let mut root_file = volume.create_file(&mut disk, "TREE/ROOT.TXT").unwrap();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut root_file, 0, b"root payload"),
        Ok(12)
    );
    let mut deep_file = volume
        .create_file(&mut disk, "TREE/SUB/LEAF/DEEP.TXT")
        .unwrap();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut deep_file, 0, b"deep payload"),
        Ok(12)
    );
    let mut safe_file = volume.create_file(&mut disk, "KEEP/SAFE.TXT").unwrap();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut safe_file, 0, b"keep me"),
        Ok(7)
    );

    volume
        .remove_tree(&mut disk, "TREE", |_| false)
        .expect("the validated subtree should be removed");
    assert_eq!(
        volume.open_file(&mut disk, "TREE/ROOT.TXT"),
        Err(Error::FileNotFound)
    );
    assert_eq!(
        volume.open_file(&mut disk, "TREE/SUB/LEAF/DEEP.TXT"),
        Err(Error::FileNotFound)
    );
    assert_eq!(
        volume.open_file(&mut disk, "KEEP/SAFE.TXT").unwrap().len(),
        7
    );
    let mut root_entries = [DirectoryEntry {
        name: [0; 11],
        attributes: 0,
        size: 0,
    }; 8];
    assert_eq!(
        volume.list_directory(&mut disk, "", &mut root_entries),
        Ok(2)
    );
    assert_eq!(root_entries[0].name, *b"INIT    ELF");
    assert_eq!(root_entries[1].name, *b"KEEP       ");
    assert!(disk.writes.iter().all(|lba| *lba < disk.count));
}

#[test]
fn remove_tree_preflights_open_and_readonly_descendants_before_writing() {
    let mut open_disk = MemoryDisk::new();
    let open_volume = mounted(&mut open_disk);
    open_volume
        .create_directory(&mut open_disk, "TREE")
        .unwrap();
    open_volume
        .create_file(&mut open_disk, "TREE/OPEN.TXT")
        .unwrap();
    open_disk.clear_requests();
    assert_eq!(
        open_volume.remove_tree(&mut open_disk, "TREE", |_| true),
        Err(Error::Busy)
    );
    assert!(open_disk.writes.is_empty());
    assert!(open_volume
        .open_file(&mut open_disk, "TREE/OPEN.TXT")
        .is_ok());

    let mut readonly_disk = MemoryDisk::new();
    let readonly_volume = mounted(&mut readonly_disk);
    readonly_volume
        .create_directories(&mut readonly_disk, "TREE/SUB")
        .unwrap();
    readonly_volume
        .create_file(&mut readonly_disk, "TREE/SAFE.TXT")
        .unwrap();
    readonly_volume
        .create_file(&mut readonly_disk, "TREE/SUB/LOCKED.TXT")
        .unwrap();
    readonly_volume
        .set_file_readonly(&mut readonly_disk, "TREE/SUB/LOCKED.TXT", true)
        .unwrap();
    readonly_disk.clear_requests();
    assert_eq!(
        readonly_volume.remove_tree(&mut readonly_disk, "TREE", |_| false),
        Err(Error::ReadOnly)
    );
    assert!(readonly_disk.writes.is_empty());
    assert!(readonly_volume
        .open_file(&mut readonly_disk, "TREE/SAFE.TXT")
        .is_ok());
    assert!(readonly_volume
        .open_file(&mut readonly_disk, "TREE/SUB/LOCKED.TXT")
        .is_ok());
}

#[test]
fn remove_tree_rejects_invalid_targets_and_enforces_its_entry_bound_without_writes() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    volume.create_directory(&mut disk, "TREE").unwrap();
    disk.clear_requests();
    assert_eq!(
        volume.remove_tree(&mut disk, "", |_| false),
        Err(Error::InvalidPath)
    );
    assert_eq!(
        volume.remove_tree(&mut disk, "INIT.ELF/CHILD", |_| false),
        Err(Error::NotDirectory)
    );
    for cluster in 4..=20u16 {
        disk.set_fat_entry(cluster, if cluster == 20 { 0xffff } else { cluster + 1 });
    }
    for index in 0..256 {
        let slot = index + 2;
        let cluster = 4 + (slot / 16) as u16;
        let slot_in_cluster = slot % 16;
        let name = format!("F{index:07}TXT");
        assert_eq!(name.len(), 11);
        let mut short_name = [b' '; 11];
        short_name.copy_from_slice(name.as_bytes());
        disk.set_cluster_entry_at(cluster, slot_in_cluster, &short_name, 0x20, 0, 0);
    }
    disk.clear_requests();
    assert_eq!(
        volume.remove_tree(&mut disk, "TREE", |_| false),
        Err(Error::DirectoryTooLarge)
    );
    assert!(disk.writes.is_empty());
}

#[test]
fn copy_tree_duplicates_nested_files_and_directories_without_touching_source_or_siblings() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    volume
        .create_directories(&mut disk, "TREE/SUB/LEAF")
        .unwrap();
    volume.create_directory(&mut disk, "KEEP").unwrap();
    let root_payload = b"root payload";
    let mut root_file = volume.create_file(&mut disk, "TREE/ROOT.TXT").unwrap();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut root_file, 0, root_payload),
        Ok(root_payload.len())
    );
    let deep_payload: Vec<u8> = (0..700).map(|index| (index * 13) as u8).collect();
    let mut deep_file = volume
        .create_file(&mut disk, "TREE/SUB/LEAF/DEEP.TXT")
        .unwrap();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut deep_file, 0, &deep_payload),
        Ok(deep_payload.len())
    );
    volume
        .create_file(&mut disk, "TREE/SUB/LEAF/EMPTY.TXT")
        .unwrap();
    let mut safe_file = volume.create_file(&mut disk, "KEEP/SAFE.TXT").unwrap();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut safe_file, 0, b"keep me"),
        Ok(7)
    );

    volume
        .copy_tree(&mut disk, "TREE", "CLONE", |_| false)
        .expect("validated tree should be copied");

    for (path, expected) in [
        ("CLONE/ROOT.TXT", &root_payload[..]),
        ("CLONE/SUB/LEAF/DEEP.TXT", &deep_payload[..]),
        ("TREE/ROOT.TXT", &root_payload[..]),
        ("TREE/SUB/LEAF/DEEP.TXT", &deep_payload[..]),
        ("KEEP/SAFE.TXT", &b"keep me"[..]),
    ] {
        let file = volume.open_file(&mut disk, path).unwrap();
        assert_eq!(file.len(), expected.len(), "path={path}");
        let mut contents = vec![0; expected.len()];
        assert_eq!(
            volume.read_file_at(&mut disk, file, 0, &mut contents),
            Ok(expected.len()),
            "path={path}"
        );
        assert_eq!(contents, expected, "path={path}");
    }
    assert!(volume
        .open_file(&mut disk, "CLONE/SUB/LEAF/EMPTY.TXT")
        .unwrap()
        .is_empty());

    let mut cloned_root = [DirectoryEntry {
        name: [0; 11],
        attributes: 0,
        size: 0,
    }; 8];
    let count = volume
        .list_directory(&mut disk, "CLONE", &mut cloned_root)
        .unwrap();
    assert_eq!(count, 2);
    assert!(cloned_root[..count]
        .iter()
        .any(|entry| entry.name == *b"ROOT    TXT"));
    assert!(cloned_root[..count]
        .iter()
        .any(|entry| entry.name == *b"SUB        " && entry.attributes & 0x10 != 0));
}

#[test]
fn copy_tree_grows_destination_for_more_entries_than_one_cluster_holds() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    volume.create_directory(&mut disk, "TREE").unwrap();
    let mut last_file = None;
    for index in 0..20 {
        let mut file = volume
            .create_file(&mut disk, &format!("TREE/F{index:02}.TXT"))
            .unwrap();
        if index == 19 {
            assert_eq!(
                volume.write_file_at(&mut disk, &mut file, 0, b"expanded directory payload"),
                Ok(26)
            );
            last_file = Some(file);
        }
    }
    assert!(last_file.is_some());

    volume
        .copy_tree(&mut disk, "TREE", "CLONE", |_| false)
        .expect("recursive copy should extend the destination directory");

    for directory in ["TREE", "CLONE"] {
        let mut entries = [DirectoryEntry {
            name: [0; 11],
            attributes: 0,
            size: 0,
        }; 32];
        assert_eq!(
            volume.list_directory(&mut disk, directory, &mut entries),
            Ok(20),
            "directory={directory}"
        );
        let path = format!("{directory}/F19.TXT");
        let file = volume.open_file(&mut disk, &path).unwrap();
        assert_eq!(file.len(), 26, "path={path}");
        let mut payload = [0; 26];
        assert_eq!(
            volume.read_file_at(&mut disk, file, 0, &mut payload),
            Ok(payload.len())
        );
        assert_eq!(&payload, b"expanded directory payload");
    }
}

#[test]
fn copy_tree_preflights_open_files_and_insufficient_clusters_without_writes() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    volume.create_directory(&mut disk, "TREE").unwrap();
    let mut file = volume.create_file(&mut disk, "TREE/FILE.TXT").unwrap();
    volume
        .write_file_at(&mut disk, &mut file, 0, b"payload")
        .unwrap();

    disk.clear_requests();
    assert_eq!(
        volume.copy_tree(&mut disk, "TREE", "OPCLONE", |_| true),
        Err(Error::Busy)
    );
    assert!(disk.writes.is_empty());

    for cluster in 2..=5_000u16 {
        if disk.fat_value(0, cluster) == 0 && disk.fat_value(1, cluster) == 0 {
            disk.set_fat_entry(cluster, 0xfff7);
        }
    }
    disk.clear_requests();
    assert_eq!(
        volume.copy_tree(&mut disk, "TREE", "FULLCLON", |_| false),
        Err(Error::NoSpace)
    );
    assert!(disk.writes.is_empty());
    assert_eq!(
        volume.open_file(&mut disk, "FULLCLON"),
        Err(Error::FileNotFound)
    );
    assert!(volume.open_file(&mut disk, "TREE/FILE.TXT").is_ok());
}

#[test]
fn copy_tree_preflights_the_additional_cluster_for_a_large_destination_directory() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    volume.create_directory(&mut disk, "TREE").unwrap();
    for index in 0..15 {
        volume
            .create_file(&mut disk, &format!("TREE/F{index:02}.TXT"))
            .unwrap();
    }
    let only_free_cluster = 6;
    for cluster in 2..=4_928u16 {
        if cluster != only_free_cluster
            && disk.fat_value(0, cluster) == 0
            && disk.fat_value(1, cluster) == 0
        {
            disk.set_fat_entry(cluster, 0xfff7);
        }
    }
    disk.clear_requests();

    assert_eq!(
        volume.copy_tree(&mut disk, "TREE", "CLONE", |_| false),
        Err(Error::NoSpace)
    );
    assert!(disk.writes.is_empty());
    assert_eq!(
        volume.open_file(&mut disk, "CLONE"),
        Err(Error::FileNotFound)
    );
    assert!(volume.open_file(&mut disk, "TREE/F14.TXT").is_ok());
}

#[test]
fn copy_tree_rejects_existing_targets_self_nesting_files_and_invalid_paths_without_writes() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    volume.create_directories(&mut disk, "TREE/SUB").unwrap();
    volume.create_directory(&mut disk, "EXISTS").unwrap();
    disk.clear_requests();

    assert_eq!(
        volume.copy_tree(&mut disk, "TREE", "EXISTS", |_| false),
        Err(Error::FileExists)
    );
    assert_eq!(
        volume.copy_tree(&mut disk, "TREE", "TREE/CHILD", |_| false),
        Err(Error::UnsupportedOperation)
    );
    assert_eq!(
        volume.copy_tree(&mut disk, "INIT.ELF", "CLONE", |_| false),
        Err(Error::NotDirectory)
    );
    assert_eq!(
        volume.copy_tree(&mut disk, "MISSING", "CLONE", |_| false),
        Err(Error::FileNotFound)
    );
    assert_eq!(
        volume.copy_tree(&mut disk, "TREE", "BAD//NAME", |_| false),
        Err(Error::InvalidPath)
    );
    assert!(disk.writes.is_empty());
}

#[test]
fn copy_tree_removes_partial_destination_after_write_failure_and_reports_failed_cleanup() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    volume.create_directory(&mut disk, "TREE").unwrap();
    let mut file = volume.create_file(&mut disk, "TREE/FILE.TXT").unwrap();
    volume
        .write_file_at(&mut disk, &mut file, 0, b"payload")
        .unwrap();
    disk.fail_write_once_lba = Some(DATA_START + 5);

    assert_eq!(
        volume.copy_tree(&mut disk, "TREE", "CLONE", |_| false),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(
        volume.open_file(&mut disk, "CLONE"),
        Err(Error::FileNotFound)
    );
    let source = volume.open_file(&mut disk, "TREE/FILE.TXT").unwrap();
    let mut source_bytes = [0; 7];
    assert_eq!(
        volume.read_file_at(&mut disk, source, 0, &mut source_bytes),
        Ok(7)
    );
    assert_eq!(&source_bytes, b"payload");

    let mut cleanup_failure = MemoryDisk::new();
    let volume = mounted(&mut cleanup_failure);
    volume
        .create_directory(&mut cleanup_failure, "TREE")
        .unwrap();
    let mut file = volume
        .create_file(&mut cleanup_failure, "TREE/FILE.TXT")
        .unwrap();
    volume
        .write_file_at(&mut cleanup_failure, &mut file, 0, b"payload")
        .unwrap();
    cleanup_failure.fail_write_once_lba = Some(DATA_START + 5);
    cleanup_failure.fail_write_from_nth_lba = Some((DATA_START + 4, 3));

    assert_eq!(
        volume.copy_tree(&mut cleanup_failure, "TREE", "CLONE", |_| false),
        Err(Error::PartialCopy),
        "writes by LBA: {:?}",
        cleanup_failure.write_counts
    );
    assert!(volume
        .open_file(&mut cleanup_failure, "TREE/FILE.TXT")
        .is_ok());
}

#[test]
fn copy_tree_preserves_nested_ascii_lfn_names_and_alias_traversal() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    volume
        .create_directories(&mut disk, "Source Archive/Quarterly Reports")
        .unwrap();
    let mut source = volume
        .create_file(
            &mut disk,
            "Source Archive/Quarterly Reports/Long Document.txt",
        )
        .unwrap();
    volume
        .write_file_at(&mut disk, &mut source, 0, b"copied LFN payload")
        .unwrap();

    volume
        .copy_tree(&mut disk, "Source Archive", "Copied Archive", |_| false)
        .unwrap();

    assert_eq!(
        volume
            .stat_path(&mut disk, "Copied Archive/Quarterly Reports")
            .unwrap()
            .attributes
            & 0x10,
        0x10
    );
    let copied = volume
        .open_file(
            &mut disk,
            "Copied Archive/Quarterly Reports/Long Document.txt",
        )
        .unwrap();
    let mut bytes = [0; 18];
    assert_eq!(
        volume.read_file_at(&mut disk, copied, 0, &mut bytes),
        Ok(18)
    );
    assert_eq!(&bytes, b"copied LFN payload");

    let mut page = [fat16::LongDirectoryEntry {
        name: [0; fat16::MAX_LFN_NAME_BYTES + 1],
        short_name: [0; 11],
        attributes: 0,
        size: 0,
        has_long_name: 0,
    }; 32];
    let listing = volume
        .list_directory_long_page(&mut disk, "", 0, &mut page)
        .unwrap();
    let copied_directory = page[..listing.count]
        .iter()
        .find(|entry| &entry.name[.."Copied Archive".len()] == b"Copied Archive")
        .expect("copied root directory keeps its LFN");
    assert_eq!(copied_directory.has_long_name, 1);
    let alias = copied_directory.short_name;
    let base_end = alias[..8].iter().rposition(|byte| *byte != b' ').unwrap() + 1;
    let ext_end = alias[8..]
        .iter()
        .rposition(|byte| *byte != b' ')
        .map(|index| index + 1);
    let base = core::str::from_utf8(&alias[..base_end]).unwrap();
    let alias_path = if let Some(ext_end) = ext_end {
        format!(
            "{base}.{}",
            core::str::from_utf8(&alias[8..8 + ext_end]).unwrap()
        )
    } else {
        base.to_string()
    };
    let via_alias = volume
        .open_file(
            &mut disk,
            &format!("{alias_path}/Quarterly Reports/Long Document.txt"),
        )
        .unwrap();
    assert_eq!(via_alias.len(), 18);
    assert_eq!(root_raw_entry(&disk, 4)[11], 0x0f);
    assert_eq!(root_raw_entry(&disk, 5)[11], 0x0f);
    assert_eq!(root_raw_entry(&disk, 6)[11], 0x10);
}

#[test]
fn renames_long_files_and_directories_across_lfn_parents() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    volume
        .create_directories(&mut disk, "Parent One/Origin Archive/Nested Reports")
        .unwrap();
    volume.create_directory(&mut disk, "Parent Two").unwrap();
    let mut file = volume
        .create_file(
            &mut disk,
            "Parent One/Origin Archive/Nested Reports/Long Source.txt",
        )
        .unwrap();
    volume
        .write_file_at(&mut disk, &mut file, 0, b"rename keeps this data")
        .unwrap();
    let mut retained = volume
        .create_file(
            &mut disk,
            "Parent One/Origin Archive/Nested Reports/Retained File.txt",
        )
        .unwrap();
    volume
        .write_file_at(&mut disk, &mut retained, 0, b"inside moved directory")
        .unwrap();

    volume
        .rename_path(
            &mut disk,
            "Parent One/Origin Archive/Nested Reports/Long Source.txt",
            "Parent Two/Renamed Document.txt",
        )
        .unwrap();
    assert_eq!(
        volume.open_file(
            &mut disk,
            "Parent One/Origin Archive/Nested Reports/Long Source.txt"
        ),
        Err(Error::FileNotFound)
    );
    let renamed = volume
        .open_file(&mut disk, "Parent Two/Renamed Document.txt")
        .unwrap();
    let mut bytes = [0; 22];
    assert_eq!(
        volume.read_file_at(&mut disk, renamed, 0, &mut bytes),
        Ok(22)
    );
    assert_eq!(&bytes, b"rename keeps this data");

    volume
        .rename_path(
            &mut disk,
            "Parent One/Origin Archive",
            "Parent Two/Imported Archive",
        )
        .unwrap();
    assert_eq!(
        volume
            .stat_path(&mut disk, "Parent Two/Imported Archive/Nested Reports")
            .unwrap()
            .attributes
            & 0x10,
        0x10
    );
    let retained = volume
        .open_file(
            &mut disk,
            "Parent Two/Imported Archive/Nested Reports/Retained File.txt",
        )
        .unwrap();
    let mut moved_bytes = [0; 22];
    assert_eq!(
        volume.read_file_at(&mut disk, retained, 0, &mut moved_bytes),
        Ok(22)
    );
    assert_eq!(&moved_bytes, b"inside moved directory");
}

#[test]
fn failed_lfn_rename_source_removal_restores_source_and_cleans_destination() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let mut file = volume
        .create_file(&mut disk, "Original Long Name.txt")
        .unwrap();
    volume
        .write_file_at(&mut disk, &mut file, 0, b"source remains intact")
        .unwrap();
    let source_slots = [
        root_raw_entry(&disk, 1),
        root_raw_entry(&disk, 2),
        root_raw_entry(&disk, 3),
    ];
    disk.clear_requests();
    disk.fail_write_at_nth_lba = Some((ROOT_START, 2));

    assert_eq!(
        volume.rename_path(&mut disk, "Original Long Name.txt", "Renamed Long Name.txt"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    for (index, slot) in (1..=3).enumerate() {
        assert_eq!(root_raw_entry(&disk, slot), source_slots[index]);
    }
    for slot in 4..=6 {
        assert_eq!(root_raw_entry(&disk, slot)[0], 0xe5);
    }
    assert_eq!(
        volume.open_file(&mut disk, "Renamed Long Name.txt"),
        Err(Error::FileNotFound)
    );
    let source = volume
        .open_file(&mut disk, "Original Long Name.txt")
        .unwrap();
    let mut bytes = [0; 21];
    assert_eq!(
        volume.read_file_at(&mut disk, source, 0, &mut bytes),
        Ok(21)
    );
    assert_eq!(&bytes, b"source remains intact");
}

#[test]
fn free_space_counts_allocatable_clusters_and_tracks_write_and_unlink() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.clear_requests();

    let initial = volume.free_space(&mut disk).unwrap();
    assert_eq!(initial.total_clusters, 4_927);
    assert_eq!(initial.free_clusters, 4_925);
    assert_eq!(initial.cluster_bytes, 512);
    assert_eq!(initial.total_bytes, 4_927 * 512);
    assert_eq!(initial.free_bytes, 4_925 * 512);
    assert_eq!(disk.requests.len(), usize::from(FAT_SECTORS) * 2);
    for sector in 0..u32::from(FAT_SECTORS) {
        assert!(disk.requests.contains(&(FAT_START + sector)));
        assert!(disk
            .requests
            .contains(&(FAT_START + u32::from(FAT_SECTORS) + sector)));
    }

    let mut file = volume.create_file(&mut disk, "SPACE.TXT").unwrap();
    volume.write_file_at(&mut disk, &mut file, 0, b"x").unwrap();
    let allocated = volume.free_space(&mut disk).unwrap();
    assert_eq!(allocated.free_clusters, initial.free_clusters - 1);
    assert_eq!(
        allocated.free_bytes,
        initial.free_bytes - u64::from(initial.cluster_bytes)
    );

    volume.unlink_file(&mut disk, "SPACE.TXT").unwrap();
    let released = volume.free_space(&mut disk).unwrap();
    assert_eq!(released, initial);
}

#[test]
fn free_space_rejects_disagreeing_fat_mirrors_without_writing() {
    let mut disk = MemoryDisk::new();
    disk.set_fat_entry_copy(1, 4, 0xfff7);
    let volume = mounted(&mut disk);
    disk.clear_requests();

    assert_eq!(volume.free_space(&mut disk), Err(Error::InvalidFatTable));
    assert!(disk.writes.is_empty());
}

#[test]
fn free_space_propagates_fat_sector_read_errors() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.fail_lba = Some(FAT_START + 3);

    assert_eq!(
        volume.free_space(&mut disk),
        Err(Error::Device(DeviceError::Io))
    );
}

#[test]
fn positioned_writes_overwrite_extend_at_eof_and_reject_file_holes() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let mut file = volume.create_file(&mut disk, "PWRITE.TXT").unwrap();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut file, 0, b"abcdef"),
        Ok(6)
    );

    assert_eq!(
        volume.write_file_positioned(&mut disk, &mut file, 1, b"XY"),
        Ok(2)
    );
    assert_eq!(file.len(), 6);
    let mut readback = [0u8; 8];
    assert_eq!(
        volume.read_file_at(&mut disk, file, 0, &mut readback),
        Ok(6)
    );
    assert_eq!(&readback[..6], b"aXYdef");

    disk.clear_requests();
    assert_eq!(
        volume.write_file_positioned(&mut disk, &mut file, 7, b"hole"),
        Err(Error::InvalidOffset)
    );
    assert!(disk.requests.is_empty());
    assert!(disk.writes.is_empty());

    assert_eq!(
        volume.write_file_positioned(&mut disk, &mut file, 6, b"GH"),
        Ok(2)
    );
    assert_eq!(file.len(), 8);
    assert_eq!(
        volume.read_file_at(&mut disk, file, 0, &mut readback),
        Ok(8)
    );
    assert_eq!(&readback, b"aXYdefGH");

    disk.clear_requests();
    assert_eq!(
        volume.write_file_positioned(&mut disk, &mut file, 8, &[]),
        Ok(0)
    );
    assert!(disk.requests.is_empty());
    assert!(disk.writes.is_empty());
}

#[test]
fn positioned_writes_enforce_permissions_and_both_size_limits() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let mut readonly = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    disk.clear_requests();
    assert_eq!(
        volume.write_file_positioned(&mut disk, &mut readonly, 0, b"denied"),
        Err(Error::ReadOnly)
    );
    assert!(disk.writes.is_empty());

    let mut file = volume.create_file(&mut disk, "LIMIT.TXT").unwrap();
    let oversized = vec![0x5a; MAX_WRITE_BYTES + 1];
    disk.clear_requests();
    assert_eq!(
        volume.write_file_positioned(&mut disk, &mut file, 0, &oversized),
        Err(Error::WriteTooLarge)
    );
    assert!(disk.requests.is_empty());
    assert!(disk.writes.is_empty());

    let chunk = vec![0x35; MAX_WRITE_BYTES];
    for offset in (0..MAX_FILE_BYTES).step_by(MAX_WRITE_BYTES) {
        assert_eq!(
            volume.write_file_at(&mut disk, &mut file, offset, &chunk),
            Ok(MAX_WRITE_BYTES)
        );
    }
    assert_eq!(file.len(), MAX_FILE_BYTES);
    disk.clear_requests();
    assert_eq!(
        volume.write_file_positioned(&mut disk, &mut file, MAX_FILE_BYTES - 1, b"xy"),
        Err(Error::FileTooLarge)
    );
    assert_eq!(
        volume.write_file_positioned(&mut disk, &mut file, MAX_FILE_BYTES, b"x"),
        Err(Error::FileTooLarge)
    );
    assert!(disk.writes.is_empty());
    assert_eq!(
        volume.open_file(&mut disk, "LIMIT.TXT").unwrap().len(),
        MAX_FILE_BYTES
    );
}

#[test]
fn positioned_write_data_and_fat_commit_failures_restore_visible_file_contents() {
    let mut data_failure = MemoryDisk::new();
    let volume = mounted(&mut data_failure);
    let mut file = volume
        .create_file(&mut data_failure, "DATAFAIL.TXT")
        .unwrap();
    assert_eq!(
        volume.write_file_at(&mut data_failure, &mut file, 0, b"original"),
        Ok(8)
    );
    data_failure.fail_write_once_lba = Some(DATA_START + 2);
    assert_eq!(
        volume.write_file_positioned(&mut data_failure, &mut file, 0, b"replacement"),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    let reopened = volume.open_file(&mut data_failure, "DATAFAIL.TXT").unwrap();
    let mut readback = [0u8; 16];
    assert_eq!(
        volume.read_file_at(&mut data_failure, reopened, 0, &mut readback),
        Ok(8)
    );
    assert_eq!(&readback[..8], b"original");

    let mut fat_failure = MemoryDisk::new();
    let volume = mounted(&mut fat_failure);
    let mut file = volume.create_file(&mut fat_failure, "FATFAIL.TXT").unwrap();
    let original = [0x31; SECTOR_SIZE];
    assert_eq!(
        volume.write_file_at(&mut fat_failure, &mut file, 0, &original),
        Ok(SECTOR_SIZE)
    );
    fat_failure.fail_write_once_lba = Some(FAT_START + u32::from(FAT_SECTORS));
    assert_eq!(
        volume.write_file_positioned(&mut fat_failure, &mut file, 500, &[0x77; 20]),
        Err(Error::DeviceWrite(DeviceError::Io))
    );
    assert_eq!(file.len(), SECTOR_SIZE);
    assert_eq!(fat_failure.fat_value(0, 4), 0xffff);
    assert_eq!(fat_failure.fat_value(1, 4), 0xffff);
    assert_eq!(fat_failure.fat_value(0, 5), 0);
    assert_eq!(fat_failure.fat_value(1, 5), 0);
    let reopened = volume.open_file(&mut fat_failure, "FATFAIL.TXT").unwrap();
    let mut readback = [0u8; SECTOR_SIZE];
    assert_eq!(
        volume.read_file_at(&mut fat_failure, reopened, 0, &mut readback),
        Ok(SECTOR_SIZE)
    );
    assert_eq!(readback, original);
}

#[test]
fn positioned_write_updates_file_metadata_without_moving_handle_offset() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let created = volume.create_file(&mut disk, "CURSOR.TXT").unwrap();
    let readonly = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    let mut table = file_abi::FileTable::EMPTY;
    let handle = table.open(2, created, true).unwrap();
    let readonly_handle = table.open(2, readonly, false).unwrap();

    let mut appended = table.get(2, handle).unwrap().file;
    assert_eq!(
        volume.write_file_at(&mut disk, &mut appended, 0, b"base"),
        Ok(4)
    );
    table.complete_write(2, handle, appended, 4).unwrap();
    let mut positioned = table.get(2, handle).unwrap().file;
    assert_eq!(
        volume.write_file_positioned(&mut disk, &mut positioned, 1, b"XY"),
        Ok(2)
    );
    table
        .complete_positioned_write(2, handle, positioned)
        .unwrap();
    assert_eq!(table.get(2, handle).unwrap().offset, 4);
    assert_eq!(table.get(2, handle).unwrap().file.len(), 4);

    let mut positioned = table.get(2, handle).unwrap().file;
    assert_eq!(
        volume.write_file_positioned(&mut disk, &mut positioned, 4, b"!"),
        Ok(1)
    );
    table
        .complete_positioned_write(2, handle, positioned)
        .unwrap();
    assert_eq!(table.get(2, handle).unwrap().offset, 4);
    assert_eq!(table.get(2, handle).unwrap().file.len(), 5);
    assert_eq!(
        table.complete_positioned_write(2, readonly_handle, readonly),
        Err(file_abi::TableError::NotWritable)
    );

    let mut appended = table.get(2, handle).unwrap().file;
    let latest_eof = appended.len();
    assert_eq!(
        volume.write_file_at(&mut disk, &mut appended, latest_eof, b"Z"),
        Ok(1)
    );
    table.complete_write(2, handle, appended, 6).unwrap();
    assert_eq!(table.get(2, handle).unwrap().offset, 6);
    let mut readback = [0u8; 6];
    assert_eq!(
        volume.read_file_at(
            &mut disk,
            table.get(2, handle).unwrap().file,
            0,
            &mut readback
        ),
        Ok(6)
    );
    assert_eq!(&readback, b"bXYe!Z");
}

#[test]
fn metadata_cache_hits_repeated_directory_reads_inside_one_public_operation() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    disk.clear_requests();

    let file = volume
        .open_file_for_append(&mut disk, "INIT.ELF")
        .expect("the existing root file is writable for append");

    assert_eq!(file.len(), 600);
    assert_eq!(
        disk.requests
            .iter()
            .filter(|lba| **lba == ROOT_START)
            .count(),
        1,
        "the second metadata read of the root sector must hit the bounded cache"
    );
    assert!(disk.writes.is_empty());
}

#[test]
fn separate_public_operations_observe_external_metadata_changes() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);

    let first = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    assert_eq!(first.len(), 600);
    disk.set_root_entry(b"INIT    ELF", 0x20, 2, 400);

    let second = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    assert_eq!(second.len(), 400);
    assert!(disk.requests.contains(&ROOT_START));
}

#[test]
fn file_payload_sectors_are_read_from_device_on_each_call_not_cached() {
    let mut disk = MemoryDisk::new();
    let volume = mounted(&mut disk);
    let file = volume.open_file(&mut disk, "INIT.ELF").unwrap();
    disk.clear_requests();

    for _ in 0..2 {
        let mut payload = [0u8; SECTOR_SIZE];
        assert_eq!(
            volume.read_file_at(&mut disk, file, 0, &mut payload),
            Ok(SECTOR_SIZE)
        );
        assert_eq!(payload, disk.sectors[&DATA_START]);
    }

    assert_eq!(
        disk.requests
            .iter()
            .filter(|lba| **lba == DATA_START)
            .count(),
        2,
        "file payload reads must bypass the metadata-sector cache"
    );
}
