#![allow(dead_code)]
#[path = "../src/fat16.rs"]
mod fat16;

use fat16::fat32::Volume;
use fat16::{Error, SectorDevice, SECTOR_SIZE};
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{catch_unwind, AssertUnwindSafe};

const RESERVED: u32 = 32;
const FAT_SECTORS: u32 = 513;
const FAT_COUNT: u32 = 2;
const DATA_START: u32 = RESERVED + FAT_SECTORS * FAT_COUNT;
const CLUSTERS: u32 = 65_525;
const TOTAL_SECTORS: u32 = DATA_START + CLUSTERS;
const MAX_CLUSTER: u32 = CLUSTERS + 1;
const ROOT_CLUSTER: u32 = 2;
const FSINFO_LEAD: u32 = 0x4161_5252;
const FSINFO_STRUCT: u32 = 0x6141_7272;
const FSINFO_TRAIL: u32 = 0xaa55_0000;
const EOC: u32 = 0x0fff_fff8;
const EOC_MIN: u32 = 0x0fff_fff8;
const EOC_MAX: u32 = 0x0fff_ffff;
const BAD_CLUSTER: u32 = 0x0fff_fff7;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DiskError {
    OutOfRange,
    ReportedDroppedWrite,
    FlushFailed,
}
#[derive(Debug)]
struct PowerCut;
fn cut_power() -> ! {
    std::panic::resume_unwind(Box::new(PowerCut))
}

#[derive(Clone, Default)]
struct Disk {
    sectors: BTreeMap<u32, [u8; SECTOR_SIZE]>,
}
impl Disk {
    fn sector(&self, lba: u32) -> [u8; SECTOR_SIZE] {
        self.sectors.get(&lba).copied().unwrap_or([0; SECTOR_SIZE])
    }
    fn set_sector(&mut self, lba: u32, data: [u8; SECTOR_SIZE]) {
        self.sectors.insert(lba, data);
    }
    fn set_fat(&mut self, copy: u32, cluster: u32, value: u32) {
        let byte_offset = cluster as usize * 4;
        let lba = RESERVED + copy * FAT_SECTORS + (byte_offset / SECTOR_SIZE) as u32;
        let offset = byte_offset % SECTOR_SIZE;
        let mut sector = self.sector(lba);
        sector[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        self.set_sector(lba, sector);
    }
    fn cluster_lba(cluster: u32) -> u32 {
        DATA_START + cluster - 2
    }
}
impl SectorDevice for Disk {
    type Error = DiskError;
    fn sector_count(&self) -> u32 {
        TOTAL_SECTORS
    }
    fn read_sector(&mut self, lba: u32, sector: &mut [u8; SECTOR_SIZE]) -> Result<(), Self::Error> {
        if lba >= TOTAL_SECTORS {
            return Err(DiskError::OutOfRange);
        }
        *sector = self.sector(lba);
        Ok(())
    }
    fn write_sector(&mut self, lba: u32, sector: &[u8; SECTOR_SIZE]) -> Result<(), Self::Error> {
        if lba >= TOTAL_SECTORS {
            return Err(DiskError::OutOfRange);
        }
        self.set_sector(lba, *sector);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Injection {
    None,
    CrashAfter(usize),
    TearAfter { write: usize, prefix_bytes: usize },
    ReportDrop(usize),
    SilentDrop(usize),
}
struct InjectedDisk {
    disk: Disk,
    injection: Injection,
    writes: usize,
    fired: bool,
}
impl InjectedDisk {
    fn new(disk: Disk, injection: Injection) -> Self {
        Self {
            disk,
            injection,
            writes: 0,
            fired: false,
        }
    }
}
impl SectorDevice for InjectedDisk {
    type Error = DiskError;
    fn sector_count(&self) -> u32 {
        self.disk.sector_count()
    }
    fn read_sector(&mut self, lba: u32, sector: &mut [u8; SECTOR_SIZE]) -> Result<(), Self::Error> {
        self.disk.read_sector(lba, sector)
    }
    fn write_sector(&mut self, lba: u32, sector: &[u8; SECTOR_SIZE]) -> Result<(), Self::Error> {
        self.writes += 1;
        if !self.fired && matches!(self.injection, Injection::ReportDrop(n) if n == self.writes) {
            self.fired = true;
            return Err(DiskError::ReportedDroppedWrite);
        }
        if !self.fired && matches!(self.injection, Injection::SilentDrop(n) if n == self.writes) {
            self.fired = true;
            return Ok(());
        }
        if !self.fired
            && matches!(self.injection, Injection::TearAfter { write, .. } if write == self.writes)
        {
            let Injection::TearAfter { prefix_bytes, .. } = self.injection else {
                unreachable!()
            };
            let mut torn = self.disk.sector(lba);
            let prefix = prefix_bytes.min(SECTOR_SIZE);
            torn[..prefix].copy_from_slice(&sector[..prefix]);
            self.disk.set_sector(lba, torn);
            self.fired = true;
            cut_power();
        }
        self.disk.write_sector(lba, sector)?;
        if !self.fired && matches!(self.injection, Injection::CrashAfter(n) if n == self.writes) {
            self.fired = true;
            cut_power();
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        self.disk.flush()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum BufferedEvent {
    Write { lba: u32, signature: [u8; 8] },
    Flush,
}

/// Device model whose read path sees volatile writes but whose durable image
/// changes only when flush completes. A cut discards `pending` writes.
struct BufferedDisk {
    durable: Disk,
    pending: BTreeMap<u32, [u8; SECTOR_SIZE]>,
    events: Vec<BufferedEvent>,
    cut_after_event: Option<usize>,
    flush_count: usize,
    fail_flush_at: Option<usize>,
    persist_failed_flush: bool,
}

impl BufferedDisk {
    fn new(durable: Disk) -> Self {
        Self {
            durable,
            pending: BTreeMap::new(),
            events: Vec::new(),
            cut_after_event: None,
            flush_count: 0,
            fail_flush_at: None,
            persist_failed_flush: false,
        }
    }

    fn reset_events(&mut self) {
        self.events.clear();
        self.cut_after_event = None;
        self.flush_count = 0;
        self.fail_flush_at = None;
        self.persist_failed_flush = false;
    }

    fn record_event(&mut self, event: BufferedEvent) {
        self.events.push(event);
        if self.cut_after_event == Some(self.events.len()) {
            cut_power();
        }
    }

    fn persist_pending(&mut self) {
        for (lba, sector) in core::mem::take(&mut self.pending) {
            self.durable.set_sector(lba, sector);
        }
    }
}

impl SectorDevice for BufferedDisk {
    type Error = DiskError;

    fn sector_count(&self) -> u32 {
        TOTAL_SECTORS
    }

    fn read_sector(&mut self, lba: u32, sector: &mut [u8; SECTOR_SIZE]) -> Result<(), Self::Error> {
        if lba >= TOTAL_SECTORS {
            return Err(DiskError::OutOfRange);
        }
        *sector = self
            .pending
            .get(&lba)
            .copied()
            .unwrap_or_else(|| self.durable.sector(lba));
        Ok(())
    }

    fn write_sector(&mut self, lba: u32, sector: &[u8; SECTOR_SIZE]) -> Result<(), Self::Error> {
        if lba >= TOTAL_SECTORS {
            return Err(DiskError::OutOfRange);
        }
        self.pending.insert(lba, *sector);
        let mut signature = [0; 8];
        signature.copy_from_slice(&sector[..8]);
        self.record_event(BufferedEvent::Write { lba, signature });
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        self.flush_count += 1;
        let failed = self.fail_flush_at == Some(self.flush_count);
        if !failed || self.persist_failed_flush {
            self.persist_pending();
        }
        self.record_event(BufferedEvent::Flush);
        if failed {
            Err(DiskError::FlushFailed)
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Operation {
    Create,
    CreateLongName,
    Write,
    Copy,
    Unlink,
    Rmdir,
    RemoveTree,
    Rename,
}
impl Operation {
    fn label(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::CreateLongName => "create-lfn",
            Self::Write => "write",
            Self::Copy => "cp-syscall-sequence",
            Self::Unlink => "unlink",
            Self::Rmdir => "rmdir",
            Self::RemoveTree => "remove-tree",
            Self::Rename => "rename",
        }
    }
}

fn put_fsinfo(disk: &mut Disk, lba: u32, free: u32, next: u32) {
    let mut sector = [0u8; SECTOR_SIZE];
    sector[0..4].copy_from_slice(&FSINFO_LEAD.to_le_bytes());
    sector[484..488].copy_from_slice(&FSINFO_STRUCT.to_le_bytes());
    sector[488..492].copy_from_slice(&free.to_le_bytes());
    sector[492..496].copy_from_slice(&next.to_le_bytes());
    sector[508..512].copy_from_slice(&FSINFO_TRAIL.to_le_bytes());
    disk.set_sector(lba, sector);
}
fn journal_crc32(bytes: &[u8]) -> u32 {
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
fn journal_marker() -> [u8; SECTOR_SIZE] {
    let mut marker = [0u8; SECTOR_SIZE];
    marker[..8].copy_from_slice(b"NSFATJNL");
    marker[8..10].copy_from_slice(&1u16.to_le_bytes());
    marker[10..12].copy_from_slice(&4u16.to_le_bytes());
    let checksum = journal_crc32(&marker[..SECTOR_SIZE - 4]);
    marker[SECTOR_SIZE - 4..].copy_from_slice(&checksum.to_le_bytes());
    marker
}
fn journal_v2_marker() -> [u8; SECTOR_SIZE] {
    let mut marker = [0u8; SECTOR_SIZE];
    marker[..8].copy_from_slice(b"NSFATJNL");
    marker[8..10].copy_from_slice(&2u16.to_le_bytes());
    marker[10..12].copy_from_slice(&4u16.to_le_bytes());
    marker[12..14].copy_from_slice(&8u16.to_le_bytes());
    marker[14..16].copy_from_slice(&8u16.to_le_bytes());
    marker[16..18].copy_from_slice(&8u16.to_le_bytes());
    let checksum = journal_crc32(&marker[..SECTOR_SIZE - 4]);
    marker[SECTOR_SIZE - 4..].copy_from_slice(&checksum.to_le_bytes());
    marker
}
fn journal_redo_record(
    fat_sector_index: u32,
    entry_offset: usize,
    value: u32,
) -> [u8; SECTOR_SIZE] {
    let mut record = [0u8; SECTOR_SIZE];
    record[..8].copy_from_slice(b"NSJREC01");
    record[8..10].copy_from_slice(&1u16.to_le_bytes());
    record[10..12].copy_from_slice(&1u16.to_le_bytes());
    record[12..16].copy_from_slice(&fat_sector_index.to_le_bytes());
    record[16..18].copy_from_slice(&(entry_offset as u16).to_le_bytes());
    record[20..24].copy_from_slice(&value.to_le_bytes());
    let checksum = journal_crc32(&record[..SECTOR_SIZE - 4]);
    record[SECTOR_SIZE - 4..].copy_from_slice(&checksum.to_le_bytes());
    record
}
fn format_disk() -> Disk {
    let mut disk = Disk::default();
    let mut boot = [0u8; SECTOR_SIZE];
    boot[0..3].copy_from_slice(&[0xeb, 0x58, 0x90]);
    boot[3..11].copy_from_slice(b"NORTHSTR");
    boot[11..13].copy_from_slice(&(SECTOR_SIZE as u16).to_le_bytes());
    boot[13] = 1;
    boot[14..16].copy_from_slice(&(RESERVED as u16).to_le_bytes());
    boot[16] = FAT_COUNT as u8;
    boot[28..32].copy_from_slice(&0u32.to_le_bytes());
    boot[32..36].copy_from_slice(&TOTAL_SECTORS.to_le_bytes());
    boot[36..40].copy_from_slice(&FAT_SECTORS.to_le_bytes());
    boot[44..48].copy_from_slice(&ROOT_CLUSTER.to_le_bytes());
    boot[48..50].copy_from_slice(&1u16.to_le_bytes());
    boot[50..52].copy_from_slice(&6u16.to_le_bytes());
    boot[510..512].copy_from_slice(&[0x55, 0xaa]);
    disk.set_sector(0, boot);
    disk.set_fat(0, 0, 0x0fff_fff8);
    disk.set_fat(0, 1, 0x0fff_ffff);
    disk.set_fat(0, ROOT_CLUSTER, EOC_MAX);
    disk.set_fat(1, 0, 0x0fff_fff8);
    disk.set_fat(1, 1, 0x0fff_ffff);
    disk.set_fat(1, ROOT_CLUSTER, EOC_MAX);
    put_fsinfo(&mut disk, 1, CLUSTERS - 1, 3);
    put_fsinfo(&mut disk, 7, CLUSTERS - 1, 3);
    disk.set_sector(2, journal_marker());
    disk.set_sector(3, journal_marker());
    disk
}
fn format_v2_disk() -> Disk {
    let mut disk = format_disk();
    let marker = journal_v2_marker();
    disk.set_sector(2, marker);
    disk.set_sector(3, marker);
    disk
}
fn prepare(operation: Operation) -> Disk {
    let mut disk = if operation == Operation::Rename {
        format_v2_disk()
    } else {
        format_disk()
    };
    let volume = Volume::mount(&mut disk).expect("mount formatted FAT32 fixture");
    match operation {
        Operation::Create | Operation::CreateLongName => {}
        Operation::Write => {
            volume.create_file(&mut disk, "WRITE.BIN").unwrap();
            let mut old = [0xd7; SECTOR_SIZE];
            old[0..4].copy_from_slice(b"old!");
            disk.set_sector(Disk::cluster_lba(3), old);
        }
        Operation::Copy => {
            volume.create_file(&mut disk, "SOURCE.BIN").unwrap();
            let content = payload(700);
            assert_eq!(
                volume.write_file_at(&mut disk, "SOURCE.BIN", 0, &content),
                Ok(content.len())
            );
        }
        Operation::Unlink => {
            volume.create_file(&mut disk, "DELETE.BIN").unwrap();
            let content = payload(700);
            assert_eq!(
                volume.write_file_at(&mut disk, "DELETE.BIN", 0, &content),
                Ok(content.len())
            );
        }
        Operation::Rmdir => {
            volume.create_directories(&mut disk, "EMPTY").unwrap();
        }
        Operation::RemoveTree => {
            volume.create_directories(&mut disk, "TREE/SUB").unwrap();
            volume.create_file(&mut disk, "TREE/FILE.BIN").unwrap();
            let content = payload(700);
            assert_eq!(
                volume.write_file_at(&mut disk, "TREE/FILE.BIN", 0, &content),
                Ok(content.len())
            );
            volume.create_file(&mut disk, "TREE/SUB/NOTE.BIN").unwrap();
            assert_eq!(
                volume.write_file_at(&mut disk, "TREE/SUB/NOTE.BIN", 0, b"note"),
                Ok(4)
            );
        }
        Operation::Rename => {
            volume.create_file(&mut disk, "OLD.BIN").unwrap();
            assert_eq!(
                volume.write_file_at(&mut disk, "OLD.BIN", 0, b"rename payload"),
                Ok(14)
            );
        }
    }
    disk
}
fn payload(length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| ((index * 37 + 11) & 0xff) as u8)
        .collect()
}
fn assert_file_data<D: SectorDevice>(
    volume: &Volume,
    disk: &mut D,
    path: &str,
    expected: &[u8],
    allowed_sizes: &[usize],
) where
    D::Error: core::fmt::Debug + PartialEq,
{
    let stat = volume
        .stat_path(disk, path)
        .expect("expected file to be visible");
    let size = stat.size as usize;
    assert!(
        allowed_sizes.contains(&size),
        "{path} has unexpected visible size {size}"
    );
    let mut actual = vec![0; size];
    assert_eq!(volume.read_file(disk, path, &mut actual), Ok(size));
    assert_eq!(actual, expected[..size], "{path} exposed unexpected data");
}
fn perform<D: SectorDevice>(
    operation: Operation,
    volume: &Volume,
    disk: &mut D,
) -> Result<(), Error<D::Error>> {
    match operation {
        Operation::Create => volume.create_file(disk, "NEW.BIN"),
        Operation::CreateLongName => volume.create_file(disk, "Long New Name.txt"),
        Operation::Write => volume
            .write_file_at(disk, "WRITE.BIN", 0, &payload(700))
            .map(|_| ()),
        Operation::Copy => {
            let stat = volume.stat_path(disk, "SOURCE.BIN")?;
            let mut content = vec![0; stat.size as usize];
            volume.read_file(disk, "SOURCE.BIN", &mut content)?;
            volume.create_file(disk, "COPY.BIN")?;
            volume
                .write_file_at(disk, "COPY.BIN", 0, &content)
                .map(|_| ())
        }
        Operation::Unlink => volume.unlink_file(disk, "DELETE.BIN"),
        Operation::Rmdir => volume.remove_directory(disk, "EMPTY"),
        Operation::RemoveTree => volume.remove_tree(disk, "TREE"),
        Operation::Rename => volume.rename_path(disk, "OLD.BIN", "NEW.BIN"),
    }
}

fn assert_operation_completed<D: SectorDevice>(operation: Operation, volume: &Volume, disk: &mut D)
where
    D::Error: core::fmt::Debug + PartialEq,
{
    match operation {
        Operation::Create => assert!(volume.stat_path(disk, "NEW.BIN").is_ok()),
        Operation::CreateLongName => {
            assert!(volume.stat_path(disk, "Long New Name.txt").is_ok())
        }
        Operation::Write => assert_file_data(volume, disk, "WRITE.BIN", &payload(700), &[700]),
        Operation::Copy => assert_file_data(volume, disk, "COPY.BIN", &payload(700), &[700]),
        Operation::Unlink => {
            assert_eq!(
                volume.stat_path(disk, "DELETE.BIN"),
                Err(Error::FileNotFound)
            );
        }
        Operation::Rmdir => {
            assert_eq!(volume.stat_path(disk, "EMPTY"), Err(Error::FileNotFound));
        }
        Operation::RemoveTree => {
            assert_eq!(volume.stat_path(disk, "TREE"), Err(Error::FileNotFound));
        }
        Operation::Rename => {
            assert_eq!(volume.stat_path(disk, "OLD.BIN"), Err(Error::FileNotFound));
            assert!(volume.stat_path(disk, "NEW.BIN").is_ok());
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd)]
enum Violation {
    FatMirrorMismatch {
        sector: u32,
    },
    InvalidFatValue {
        copy: usize,
        cluster: u32,
        value: u32,
    },
    BrokenChain {
        copy: usize,
        path: String,
    },
    CrossLink {
        copy: usize,
        first: String,
        second: String,
    },
    InvalidDirectoryRecord {
        copy: usize,
        path: String,
    },
    InvalidShortName {
        copy: usize,
        path: String,
    },
    OrphanOrMalformedLfn {
        copy: usize,
        path: String,
    },
    InvalidDotEntries {
        copy: usize,
        path: String,
    },
    InvalidFsInfo {
        lba: u32,
    },
}
#[derive(Default, Debug)]
struct Audit {
    violations: BTreeSet<Violation>,
    differing_fat_sectors: usize,
    differing_fsinfo: bool,
}
fn read_fat(disk: &Disk, copy: usize) -> Vec<u32> {
    let entries = (FAT_SECTORS as usize * SECTOR_SIZE) / 4;
    let mut fat = vec![0; entries];
    for sector_index in 0..FAT_SECTORS {
        let lba = RESERVED + copy as u32 * FAT_SECTORS + sector_index;
        let bytes = disk.sector(lba);
        let first = sector_index as usize * (SECTOR_SIZE / 4);
        for index in 0..(SECTOR_SIZE / 4) {
            let offset = index * 4;
            fat[first + index] =
                u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) & 0x0fff_ffff;
        }
    }
    fat
}
fn fat_next(fat: &[u32], cluster: u32) -> Option<u32> {
    fat.get(cluster as usize).copied()
}
fn chain(
    fat: &[u32],
    start: u32,
    minimum: usize,
    copy: usize,
    path: &str,
    violations: &mut BTreeSet<Violation>,
) -> Vec<u32> {
    if !(2..=MAX_CLUSTER).contains(&start) {
        violations.insert(Violation::BrokenChain {
            copy,
            path: path.to_owned(),
        });
        return Vec::new();
    }
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    let mut current = start;
    loop {
        if !(2..=MAX_CLUSTER).contains(&current) || !seen.insert(current) {
            violations.insert(Violation::BrokenChain {
                copy,
                path: path.to_owned(),
            });
            break;
        }
        result.push(current);
        let Some(next) = fat_next(fat, current) else {
            violations.insert(Violation::BrokenChain {
                copy,
                path: path.to_owned(),
            });
            break;
        };
        if (EOC_MIN..=EOC_MAX).contains(&next) {
            break;
        }
        if !(2..=MAX_CLUSTER).contains(&next) {
            violations.insert(Violation::BrokenChain {
                copy,
                path: path.to_owned(),
            });
            break;
        }
        current = next;
        if result.len() > CLUSTERS as usize {
            violations.insert(Violation::BrokenChain {
                copy,
                path: path.to_owned(),
            });
            break;
        }
    }
    if result.len() < minimum {
        violations.insert(Violation::BrokenChain {
            copy,
            path: path.to_owned(),
        });
    }
    result
}
fn lfn_checksum(alias: &[u8]) -> u8 {
    alias
        .iter()
        .fold(0u8, |sum, byte| sum.rotate_right(1).wrapping_add(*byte))
}
fn audit_one_fat(disk: &Disk, fat: &[u32], copy: usize, violations: &mut BTreeSet<Violation>) {
    for cluster in 2..=MAX_CLUSTER {
        let value = fat[cluster as usize];
        if value != 0
            && value != BAD_CLUSTER
            && !(2..=MAX_CLUSTER).contains(&value)
            && !(EOC_MIN..=EOC_MAX).contains(&value)
        {
            violations.insert(Violation::InvalidFatValue {
                copy,
                cluster,
                value,
            });
        }
    }
    let mut state = vec![0u8; fat.len()];
    for start in 2..=MAX_CLUSTER {
        if fat[start as usize] == 0
            || fat[start as usize] == BAD_CLUSTER
            || state[start as usize] == 2
        {
            continue;
        }
        let mut path = Vec::new();
        let mut current = start;
        let mut broken = false;
        loop {
            if !(2..=MAX_CLUSTER).contains(&current) || state[current as usize] == 1 {
                broken = true;
                break;
            }
            if state[current as usize] == 2 {
                break;
            }
            if fat[current as usize] == BAD_CLUSTER {
                broken = true;
                break;
            }
            state[current as usize] = 1;
            path.push(current);
            let next = fat[current as usize];
            if (EOC_MIN..=EOC_MAX).contains(&next) {
                break;
            }
            if next == 0 || next == BAD_CLUSTER || !(2..=MAX_CLUSTER).contains(&next) {
                broken = true;
                break;
            }
            current = next;
        }
        if broken {
            violations.insert(Violation::BrokenChain {
                copy,
                path: format!("orphan@{start}"),
            });
        }
        for cluster in path {
            state[cluster as usize] = 2;
        }
    }
    let mut owner = BTreeMap::<u32, String>::new();
    let mut pending_dirs = vec![(ROOT_CLUSTER, 0u32, String::from("/"), 0usize)];
    let mut visited_dirs = BTreeSet::new();
    while let Some((dir_cluster, parent_cluster, path, depth)) = pending_dirs.pop() {
        if depth > 16 || !visited_dirs.insert(dir_cluster) {
            violations.insert(Violation::InvalidDirectoryRecord { copy, path });
            continue;
        }
        let dir_chain = chain(fat, dir_cluster, 1, copy, &path, violations);
        for cluster in &dir_chain {
            if let Some(first) = owner.insert(*cluster, path.clone()) {
                if first != path {
                    violations.insert(Violation::CrossLink {
                        copy,
                        first,
                        second: path.clone(),
                    });
                }
            }
        }
        let mut lfn_entries: Vec<[u8; 32]> = Vec::new();
        let mut saw_end = false;
        let mut saw_dot = dir_cluster == ROOT_CLUSTER;
        let mut saw_dotdot = dir_cluster == ROOT_CLUSTER;
        let mut children = Vec::new();
        'sectors: for cluster in &dir_chain {
            let lba = Disk::cluster_lba(*cluster);
            let sector = disk.sector(lba);
            for (slot, raw) in sector.chunks_exact(32).enumerate() {
                let record: &[u8; 32] = raw.try_into().unwrap();
                if record[0] == 0 {
                    if !lfn_entries.is_empty() {
                        violations.insert(Violation::OrphanOrMalformedLfn {
                            copy,
                            path: path.clone(),
                        });
                        lfn_entries.clear();
                    }
                    saw_end = true;
                    break 'sectors;
                }
                if record[0] == 0xe5 {
                    lfn_entries.clear();
                    continue;
                }
                if record[11] == 0x0f {
                    lfn_entries.push(*record);
                    if lfn_entries.len() > 20 {
                        violations.insert(Violation::OrphanOrMalformedLfn {
                            copy,
                            path: path.clone(),
                        });
                        lfn_entries.clear();
                    }
                    continue;
                }
                let alias = &record[..11];
                if !lfn_entries.is_empty() {
                    let n = lfn_entries.len();
                    let checksum = lfn_checksum(alias);
                    let coherent = lfn_entries.iter().enumerate().all(|(index, lfn)| {
                        let expected_ord = (n - index) as u8 | if index == 0 { 0x40 } else { 0 };
                        lfn[0] == expected_ord
                            && lfn[11] == 0x0f
                            && lfn[12] == 0
                            && lfn[13] == checksum
                            && lfn[26] == 0
                            && lfn[27] == 0
                    });
                    if !coherent {
                        violations.insert(Violation::OrphanOrMalformedLfn {
                            copy,
                            path: path.clone(),
                        });
                    }
                    lfn_entries.clear();
                }
                if alias.iter().any(|byte| *byte == 0) {
                    violations.insert(Violation::InvalidShortName {
                        copy,
                        path: path.clone(),
                    });
                }
                if record[11] & 0x08 != 0 {
                    continue;
                }
                let cluster = (u32::from(u16::from_le_bytes([record[20], record[21]])) << 16)
                    | u32::from(u16::from_le_bytes([record[26], record[27]]));
                let is_directory = record[11] & 0x10 != 0;
                let name = String::from_utf8_lossy(alias).trim().to_owned();
                if alias == b".          " {
                    saw_dot = is_directory && cluster == dir_cluster;
                    continue;
                }
                if alias == b"..         " {
                    saw_dotdot = is_directory
                        && (cluster == parent_cluster
                            || (parent_cluster == ROOT_CLUSTER && cluster == 0));
                    continue;
                }
                let child_path = if path == "/" {
                    format!("/{name}")
                } else {
                    format!("{path}/{name}")
                };
                let size = u32::from_le_bytes(record[28..32].try_into().unwrap()) as usize;
                if is_directory {
                    if cluster < 2 || cluster > MAX_CLUSTER || size != 0 {
                        violations.insert(Violation::InvalidDirectoryRecord {
                            copy,
                            path: child_path.clone(),
                        });
                    } else {
                        children.push((cluster, dir_cluster, child_path, depth + 1));
                    }
                } else if size != 0 {
                    let required = size.div_ceil(SECTOR_SIZE);
                    let file_chain = chain(fat, cluster, required, copy, &child_path, violations);
                    for data_cluster in file_chain {
                        if let Some(first) = owner.insert(data_cluster, child_path.clone()) {
                            if first != child_path {
                                violations.insert(Violation::CrossLink {
                                    copy,
                                    first,
                                    second: child_path.clone(),
                                });
                            }
                        }
                    }
                } else if cluster != 0 {
                    let file_chain = chain(fat, cluster, 1, copy, &child_path, violations);
                    for data_cluster in file_chain {
                        if let Some(first) = owner.insert(data_cluster, child_path.clone()) {
                            if first != child_path {
                                violations.insert(Violation::CrossLink {
                                    copy,
                                    first,
                                    second: child_path.clone(),
                                });
                            }
                        }
                    }
                }
                let _ = slot;
            }
        }
        if !lfn_entries.is_empty() && !saw_end {
            violations.insert(Violation::OrphanOrMalformedLfn {
                copy,
                path: path.clone(),
            });
        }
        if dir_cluster != ROOT_CLUSTER && (!saw_dot || !saw_dotdot) {
            violations.insert(Violation::InvalidDotEntries {
                copy,
                path: path.clone(),
            });
        }
        pending_dirs.extend(children);
    }
}
fn audit(disk: &Disk) -> Audit {
    let mut report = Audit::default();
    let mut fats = Vec::new();
    for copy in 0..FAT_COUNT as usize {
        fats.push(read_fat(disk, copy));
    }
    for sector in 0..FAT_SECTORS as usize {
        let first = &fats[0][sector * (SECTOR_SIZE / 4)..(sector + 1) * (SECTOR_SIZE / 4)];
        let second = &fats[1][sector * (SECTOR_SIZE / 4)..(sector + 1) * (SECTOR_SIZE / 4)];
        if first != second {
            report.differing_fat_sectors += 1;
            report.violations.insert(Violation::FatMirrorMismatch {
                sector: sector as u32,
            });
        }
    }
    for (copy, fat) in fats.iter().enumerate() {
        audit_one_fat(disk, fat, copy, &mut report.violations);
    }
    let primary = disk.sector(1);
    let backup = disk.sector(7);
    for (lba, sector) in [(1, primary), (7, backup)] {
        let lead = u32::from_le_bytes(sector[0..4].try_into().unwrap());
        let structure = u32::from_le_bytes(sector[484..488].try_into().unwrap());
        let free = u32::from_le_bytes(sector[488..492].try_into().unwrap());
        let next = u32::from_le_bytes(sector[492..496].try_into().unwrap());
        let trail = u32::from_le_bytes(sector[508..512].try_into().unwrap());
        if lead != FSINFO_LEAD
            || structure != FSINFO_STRUCT
            || trail != FSINFO_TRAIL
            || (free != u32::MAX && free > CLUSTERS)
            || (next != u32::MAX && !(2..=MAX_CLUSTER).contains(&next))
        {
            report.violations.insert(Violation::InvalidFsInfo { lba });
        }
    }
    report.differing_fsinfo = primary[488..496] != backup[488..496];
    report
}
fn remount_and_audit(disk: &Disk) -> (Volume, Disk, Audit) {
    let mut independently_loaded = disk.clone();
    let volume = Volume::mount(&mut independently_loaded).expect("crash snapshot must remount");
    let report = audit(&independently_loaded);
    (volume, independently_loaded, report)
}
fn crash_snapshot(operation: Operation, base: &Disk, after_write: usize) -> (Disk, usize) {
    let mut device = InjectedDisk::new(base.clone(), Injection::CrashAfter(after_write));
    let volume = Volume::mount(&mut device).unwrap();
    let result = catch_unwind(AssertUnwindSafe(|| {
        perform(operation, &volume, &mut device)
    }));
    assert!(
        result.is_err(),
        "{} write {after_write} did not cut power",
        operation.label()
    );
    (device.disk, device.writes)
}

#[test]
fn crash_cut_matrix_remounts_and_audits_every_mutation_write() {
    let operations = [
        Operation::Create,
        Operation::Write,
        Operation::Copy,
        Operation::Unlink,
        Operation::Rmdir,
        Operation::RemoveTree,
        Operation::Rename,
    ];
    let mut cuts = 0usize;
    let mut mirror_divergence_cuts = 0usize;
    let mut recovered_journal_cuts = 0usize;
    let mut fsinfo_mismatch_cuts = 0usize;
    for operation in operations {
        let base = prepare(operation);
        let mut successful = InjectedDisk::new(base.clone(), Injection::None);
        let volume = Volume::mount(&mut successful).unwrap();
        perform(operation, &volume, &mut successful).unwrap();
        let write_count = successful.writes;
        assert!(
            write_count > 0,
            "{} should issue sector writes",
            operation.label()
        );
        for cut in 1..=write_count {
            let (snapshot, observed) = crash_snapshot(operation, &base, cut);
            assert_eq!(observed, cut);
            let pending_before_remount = snapshot.sector(4) != [0; SECTOR_SIZE];
            let (volume, mut disk, report) = remount_and_audit(&snapshot);
            cuts += 1;
            if pending_before_remount {
                recovered_journal_cuts += 1;
            }
            assert_eq!(
                disk.sector(4),
                [0; SECTOR_SIZE],
                "{} cut {cut} left a journal record after remount",
                operation.label()
            );
            if report.differing_fat_sectors > 0 {
                mirror_divergence_cuts += 1;
                assert!(
                    report.differing_fat_sectors <= 1,
                    "{} cut {cut}: more than one FAT sector diverged: {report:?}",
                    operation.label()
                );
            }
            if report.differing_fsinfo {
                fsinfo_mismatch_cuts += 1;
            }
            if operation == Operation::Rename {
                let old = volume.stat_path(&mut disk, "OLD.BIN").is_ok();
                let new = volume.stat_path(&mut disk, "NEW.BIN").is_ok();
                if old && new {
                    panic!("supported v2 rename cut {cut} exposed both names: {report:?}");
                }
                assert_ne!(
                    old, new,
                    "rename cut {cut} exposed neither name: {report:?}"
                );
            }
            if report.differing_fat_sectors > 0 {
                assert_eq!(
                    report.violations.len(),
                    report.differing_fat_sectors,
                    "{} cut {cut} has violations beyond the mirrored-FAT window: {report:?}",
                    operation.label()
                );
                assert!(
                    report
                        .violations
                        .iter()
                        .all(|issue| matches!(issue, Violation::FatMirrorMismatch { .. })),
                    "{} cut {cut} has non-mirror structural damage: {report:?}",
                    operation.label()
                );
            } else {
                assert!(
                    report.violations.is_empty(),
                    "{} cut {cut} violated a structural invariant: {report:?}",
                    operation.label()
                );
            }
            match operation {
                Operation::Create => match volume.stat_path(&mut disk, "NEW.BIN") {
                    Ok(stat) => {
                        assert_eq!(stat.size, 0, "create exposed a non-empty file at cut {cut}")
                    }
                    Err(Error::FileNotFound) => {}
                    other => {
                        panic!("create cut {cut} returned unexpected lookup result: {other:?}")
                    }
                },
                Operation::Write => {
                    assert_file_data(&volume, &mut disk, "WRITE.BIN", &payload(700), &[0, 700]);
                }
                Operation::Copy => {
                    let expected = payload(700);
                    assert_file_data(&volume, &mut disk, "SOURCE.BIN", &expected, &[700]);
                    assert_file_data(&volume, &mut disk, "COPY.BIN", &expected, &[0, 700]);
                }
                Operation::Unlink => match volume.stat_path(&mut disk, "DELETE.BIN") {
                    Ok(_) => {
                        assert_file_data(&volume, &mut disk, "DELETE.BIN", &payload(700), &[700])
                    }
                    Err(Error::FileNotFound) => {}
                    other => {
                        panic!("unlink cut {cut} returned unexpected lookup result: {other:?}")
                    }
                },
                Operation::Rmdir => match volume.stat_path(&mut disk, "EMPTY") {
                    Ok(_) => {}
                    Err(Error::FileNotFound) => {}
                    other => panic!("rmdir cut {cut} returned unexpected lookup result: {other:?}"),
                },
                Operation::RemoveTree => match volume.stat_path(&mut disk, "TREE") {
                    Ok(_) => {
                        assert_file_data(
                            &volume,
                            &mut disk,
                            "TREE/FILE.BIN",
                            &payload(700),
                            &[700],
                        );
                        assert_file_data(&volume, &mut disk, "TREE/SUB/NOTE.BIN", b"note", &[4]);
                    }
                    Err(Error::FileNotFound) => {}
                    other => {
                        panic!("remove-tree cut {cut} returned unexpected lookup result: {other:?}")
                    }
                },
                Operation::Rename => {
                    let path = if volume.stat_path(&mut disk, "OLD.BIN").is_ok() {
                        "OLD.BIN"
                    } else {
                        "NEW.BIN"
                    };
                    assert_file_data(&volume, &mut disk, path, b"rename payload", &[14]);
                }
                Operation::CreateLongName => unreachable!(),
            }
        }
    }
    assert_eq!(
        mirror_divergence_cuts, 0,
        "journal recovery must eliminate every mirrored-FAT mismatch after remount"
    );
    assert_eq!(
        fsinfo_mismatch_cuts, 0,
        "mount recovery must rebuild every configured FSInfo copy from the FAT"
    );
    assert!(
        recovered_journal_cuts > 0,
        "the crash matrix must cut after at least one durable redo record"
    );
    println!("NORTHSTAR_FAT32_CRASH_MATRIX operations=7 sector_cutpoints={cuts} journal_replayed_cutpoints={recovered_journal_cuts} fat_mirror_divergence_cutpoints={mirror_divergence_cuts} fsinfo_primary_backup_mismatch_cutpoints={fsinfo_mismatch_cuts} rename_both_names_cutpoints=0 cp_syscall_sequence=covered structural_invariants=checked");
}

#[test]
fn v2_rename_recovery_is_idempotent_when_power_fails_during_replay() {
    let base = prepare(Operation::Rename);
    let mut successful = InjectedDisk::new(base.clone(), Injection::None);
    let volume = Volume::mount(&mut successful).unwrap();
    perform(Operation::Rename, &volume, &mut successful).unwrap();
    let mut pending = None;
    for cut in 1..=successful.writes {
        let (snapshot, _) = crash_snapshot(Operation::Rename, &base, cut);
        if &snapshot.sector(4)[..8] == b"NSJDIR02" {
            let descriptor = snapshot.sector(4);
            let relative = u32::from_le_bytes(descriptor[32..36].try_into().unwrap());
            let image_index = u16::from_le_bytes(descriptor[36..38].try_into().unwrap()) as u32;
            let target = snapshot.sector(relative);
            let image = snapshot.sector(8 + image_index);
            if target == image {
                pending = Some(snapshot);
                break;
            }
        }
    }
    let pending = pending.expect("find cut after commit and one home-sector application");
    let mut replay_success = InjectedDisk::new(pending.clone(), Injection::None);
    Volume::mount(&mut replay_success).expect("pending transaction replays");
    let replay_writes = replay_success.writes;
    assert!(
        replay_writes >= 1,
        "descriptor clear must be replayed or verified"
    );

    for cut in 1..=replay_writes {
        let mut interrupted = InjectedDisk::new(pending.clone(), Injection::CrashAfter(cut));
        let result = catch_unwind(AssertUnwindSafe(|| Volume::mount(&mut interrupted)));
        assert!(result.is_err(), "recovery write {cut} must cut power");
        let (volume, mut recovered, report) = remount_and_audit(&interrupted.disk);
        assert!(report.violations.is_empty(), "replay cut {cut}: {report:?}");
        let old = volume.stat_path(&mut recovered, "OLD.BIN").is_ok();
        let new = volume.stat_path(&mut recovered, "NEW.BIN").is_ok();
        assert_ne!(old, new, "replay cut {cut} exposed both or neither name");
        assert_eq!(recovered.sector(4), [0; SECTOR_SIZE]);
    }
}

#[test]
fn v2_rename_flush_barriers_order_images_commit_home_and_clear() {
    let base = prepare(Operation::Rename);
    let mut successful = BufferedDisk::new(base.clone());
    let volume = Volume::mount(&mut successful).unwrap();
    successful.flush().unwrap();
    successful.reset_events();
    perform(Operation::Rename, &volume, &mut successful).unwrap();

    assert_eq!(
        successful.flush_count, 4,
        "V2 rename has four durability barriers"
    );
    let commit = successful
        .events
        .iter()
        .position(|event| {
            matches!(event, BufferedEvent::Write { lba: 4, signature } if signature == b"NSJDIR02")
        })
        .expect("descriptor commit write");
    let clear = successful
        .events
        .iter()
        .position(|event| {
            matches!(event, BufferedEvent::Write { lba: 4, signature } if *signature == [0; 8])
        })
        .expect("descriptor clear write");
    let flush_positions: Vec<_> = successful
        .events
        .iter()
        .enumerate()
        .filter_map(|(index, event)| (*event == BufferedEvent::Flush).then_some(index))
        .collect();
    assert_eq!(flush_positions.len(), 4);
    assert!(
        flush_positions[0] < commit,
        "redo images flush before commit record"
    );
    assert_eq!(
        flush_positions[1],
        commit + 1,
        "commit record flushes before replay"
    );
    assert_eq!(
        flush_positions[2] + 1,
        clear,
        "home sectors flush before clear"
    );
    assert_eq!(
        flush_positions[3],
        clear + 1,
        "clear record flushes before success"
    );
    assert!(successful.events[..flush_positions[0]].iter().all(|event| {
        matches!(event, BufferedEvent::Write { lba, .. } if (8..16).contains(lba))
    }));

    let event_count = successful.events.len();
    for cut in 1..=event_count {
        let mut interrupted = BufferedDisk::new(base.clone());
        let volume = Volume::mount(&mut interrupted).unwrap();
        interrupted.flush().unwrap();
        interrupted.reset_events();
        interrupted.cut_after_event = Some(cut);
        let result = catch_unwind(AssertUnwindSafe(|| {
            perform(Operation::Rename, &volume, &mut interrupted)
        }));
        assert!(result.is_err(), "durability event {cut} did not cut power");

        let (recovered_volume, mut recovered, report) = remount_and_audit(&interrupted.durable);
        assert!(report.violations.is_empty(), "event cut {cut}: {report:?}");
        let old = recovered_volume
            .stat_path(&mut recovered, "OLD.BIN")
            .is_ok();
        let new = recovered_volume
            .stat_path(&mut recovered, "NEW.BIN")
            .is_ok();
        assert_ne!(old, new, "event cut {cut} exposed both or neither name");
        let path = if old { "OLD.BIN" } else { "NEW.BIN" };
        assert_file_data(
            &recovered_volume,
            &mut recovered,
            path,
            b"rename payload",
            &[14],
        );
        assert_eq!(recovered.sector(4), [0; SECTOR_SIZE]);
    }
    println!(
        "NORTHSTAR_FAT32_FLUSH_BARRIER event_cutpoints={event_count} barriers=4 order=images,commit,home,clear old_new_ambiguities=0"
    );
}

#[test]
fn v2_rename_stops_on_each_ambiguous_flush_error() {
    let base = prepare(Operation::Rename);
    let mut checked = 0usize;
    for failed_flush in 1..=4 {
        for persist_failed_flush in [false, true] {
            let mut device = BufferedDisk::new(base.clone());
            let volume = Volume::mount(&mut device).unwrap();
            device.flush().unwrap();
            device.reset_events();
            device.fail_flush_at = Some(failed_flush);
            device.persist_failed_flush = persist_failed_flush;

            assert_eq!(
                perform(Operation::Rename, &volume, &mut device),
                Err(Error::DeviceFlush(DiskError::FlushFailed)),
                "flush {failed_flush}, persist={persist_failed_flush}"
            );
            assert_eq!(
                device.flush_count, failed_flush,
                "must not pass failed barrier"
            );
            assert_eq!(device.events.last(), Some(&BufferedEvent::Flush));
            if failed_flush == 1 {
                assert!(!device.events.iter().any(|event| {
                    matches!(event, BufferedEvent::Write { lba: 4, signature } if signature == b"NSJDIR02")
                }));
            }
            if failed_flush == 2 || failed_flush == 3 {
                assert!(!device.events.iter().any(|event| {
                    matches!(event, BufferedEvent::Write { lba: 4, signature } if *signature == [0; 8])
                }));
            }

            let (recovered_volume, mut recovered, report) = remount_and_audit(&device.durable);
            assert!(
                report.violations.is_empty(),
                "flush {failed_flush}: {report:?}"
            );
            let old = recovered_volume
                .stat_path(&mut recovered, "OLD.BIN")
                .is_ok();
            let new = recovered_volume
                .stat_path(&mut recovered, "NEW.BIN")
                .is_ok();
            assert_ne!(
                old, new,
                "flush {failed_flush} exposed both or neither name"
            );
            let path = if old { "OLD.BIN" } else { "NEW.BIN" };
            assert_file_data(
                &recovered_volume,
                &mut recovered,
                path,
                b"rename payload",
                &[14],
            );
            assert_eq!(recovered.sector(4), [0; SECTOR_SIZE]);
            checked += 1;
        }
    }
    println!(
        "NORTHSTAR_FAT32_FLUSH_ERROR_MATRIX checked={checked} flushes=4 persistent_and_dropped_error_outcomes=verified"
    );
}

#[test]
fn v1_pending_fat_redo_flushes_mirrors_before_clearing_record() {
    let mut base = format_disk();
    for copy in 0..FAT_COUNT {
        base.set_fat(copy, 3, EOC_MAX);
    }
    put_fsinfo(&mut base, 1, CLUSTERS - 2, 4);
    put_fsinfo(&mut base, 7, CLUSTERS - 2, 4);
    base.set_sector(4, journal_redo_record(0, 12, 0));

    let mut device = BufferedDisk::new(base);
    let _volume = Volume::mount(&mut device).expect("pending V1 FAT redo recovers");
    assert_eq!(
        device.flush_count, 2,
        "flush FAT copies, then flush record clear"
    );
    let flush_positions: Vec<_> = device
        .events
        .iter()
        .enumerate()
        .filter_map(|(index, event)| (*event == BufferedEvent::Flush).then_some(index))
        .collect();
    let clear = device
        .events
        .iter()
        .position(|event| {
            matches!(event, BufferedEvent::Write { lba: 4, signature } if *signature == [0; 8])
        })
        .expect("V1 descriptor clear");
    assert_eq!(flush_positions.len(), 2);
    assert!(
        flush_positions[0] < clear,
        "mirrored FAT homes flush before record clear"
    );
    assert_eq!(
        flush_positions[1],
        clear + 1,
        "record clear flushes before mount succeeds"
    );
    for lba in [RESERVED, RESERVED + FAT_SECTORS] {
        let sector = device.durable.sector(lba);
        assert_eq!(
            u32::from_le_bytes(sector[12..16].try_into().unwrap()) & 0x0fff_ffff,
            0
        );
    }
    assert_eq!(device.durable.sector(4), [0; SECTOR_SIZE]);
}

#[test]
fn optionally_export_v2_rename_recovery_snapshot_for_bios_qemu() {
    let Ok(path) = std::env::var("NORTHSTAR_FAT32_RENAME_CUT_IMAGE") else {
        return;
    };
    use std::io::Write;
    let base = prepare(Operation::Rename);
    let mut successful = InjectedDisk::new(base.clone(), Injection::None);
    let volume = Volume::mount(&mut successful).unwrap();
    perform(Operation::Rename, &volume, &mut successful).unwrap();
    let mut fixture = None;
    for cut in 1..=successful.writes {
        let (snapshot, _) = crash_snapshot(Operation::Rename, &base, cut);
        let descriptor = snapshot.sector(4);
        if &descriptor[..8] != b"NSJDIR02" {
            continue;
        }
        let relative = u32::from_le_bytes(descriptor[32..36].try_into().unwrap());
        let image_index = u16::from_le_bytes(descriptor[36..38].try_into().unwrap()) as u32;
        if snapshot.sector(relative) != snapshot.sector(8 + image_index) {
            fixture = Some(snapshot);
            break;
        }
    }
    let snapshot = fixture.expect("find committed rename cut before home-sector replay");
    let mut image = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
    for lba in 0..TOTAL_SECTORS {
        image.write_all(&snapshot.sector(lba)).unwrap();
    }
    image.flush().unwrap();
    let descriptor = snapshot.sector(4);
    let count = u16::from_le_bytes(descriptor[12..14].try_into().unwrap()) as usize;
    let mut expected = format!(
        "Expected after recovery: OLD.BIN absent; NEW.BIN present; descriptor sector 4 zero.\n"
    );
    for index in 0..count {
        let at = 32 + index * 12;
        let relative = u32::from_le_bytes(descriptor[at..at + 4].try_into().unwrap());
        let payload = u16::from_le_bytes(descriptor[at + 4..at + 6].try_into().unwrap());
        expected.push_str(&format!(
            "relative target {relative}: image sector {} (CRC32 {:08x})\n",
            8 + payload as u32,
            u32::from_le_bytes(descriptor[at + 8..at + 12].try_into().unwrap())
        ));
    }
    std::fs::write(format!("{path}.expected.txt"), expected).unwrap();
}

#[test]
fn v2_cross_directory_directory_move_recovers_every_multisector_lfn_write_cut() {
    let source_name = "s".repeat(240);
    let destination_name = "d".repeat(240);
    let source_path = format!("A/{source_name}");
    let destination_path = format!("B/{destination_name}");
    let mut base = format_v2_disk();
    let volume = Volume::mount(&mut base).unwrap();
    volume.create_directories(&mut base, "A").unwrap();
    volume.create_directories(&mut base, "B").unwrap();
    // A and B occupy clusters 3 and 4. Extend each once so a 20-slot VFAT
    // sequence can be contiguous across sector/cluster boundaries.
    for (tail, extension) in [(3, 5), (4, 6)] {
        for copy in 0..FAT_COUNT {
            base.set_fat(copy, tail, extension);
            base.set_fat(copy, extension, EOC_MAX);
        }
        base.set_sector(Disk::cluster_lba(extension), [0; SECTOR_SIZE]);
    }
    volume.create_directories(&mut base, &source_path).unwrap();

    let mut successful = InjectedDisk::new(base.clone(), Injection::None);
    let volume = Volume::mount(&mut successful).unwrap();
    volume
        .rename_path(&mut successful, &source_path, &destination_path)
        .unwrap();
    let writes = successful.writes;
    assert!(
        writes >= 8,
        "multi-sector source/destination LFNs plus dotdot must be journaled"
    );

    for cut in 1..=writes {
        let mut device = InjectedDisk::new(base.clone(), Injection::CrashAfter(cut));
        let volume = Volume::mount(&mut device).unwrap();
        let result = catch_unwind(AssertUnwindSafe(|| {
            volume.rename_path(&mut device, &source_path, &destination_path)
        }));
        assert!(result.is_err(), "rename write {cut} did not cut power");
        let (volume, mut recovered, report) = remount_and_audit(&device.disk);
        assert!(
            report.violations.is_empty(),
            "directory move cut {cut}: {report:?}"
        );
        let old = volume.stat_path(&mut recovered, &source_path).is_ok();
        let new = volume.stat_path(&mut recovered, &destination_path).is_ok();
        assert_ne!(
            old, new,
            "directory move cut {cut} exposed both/neither path"
        );
        assert_eq!(recovered.sector(4), [0; SECTOR_SIZE]);
    }
}

#[test]
fn v2_journal_rejects_corruption_invalid_targets_and_reserved_sector_collisions() {
    let base = prepare(Operation::Rename);
    let mut successful = InjectedDisk::new(base.clone(), Injection::None);
    let volume = Volume::mount(&mut successful).unwrap();
    perform(Operation::Rename, &volume, &mut successful).unwrap();
    let mut pending = None;
    for cut in 1..=successful.writes {
        let (snapshot, _) = crash_snapshot(Operation::Rename, &base, cut);
        if &snapshot.sector(4)[..8] == b"NSJDIR02" {
            pending = Some(snapshot);
            break;
        }
    }
    let pending = pending.expect("descriptor publication cut");

    let mut bad_image = pending.clone();
    let mut payload_sector = bad_image.sector(8);
    payload_sector[100] ^= 1;
    bad_image.set_sector(8, payload_sector);
    let before = bad_image.clone();
    assert!(matches!(
        Volume::mount(&mut bad_image),
        Err(Error::Fat32JournalCorrupt)
    ));
    assert_eq!(
        bad_image.sectors, before.sectors,
        "payload corruption must fail before home writes"
    );

    let mut invalid_target = pending.clone();
    let mut descriptor = invalid_target.sector(4);
    descriptor[32..36].copy_from_slice(&1u32.to_le_bytes());
    let checksum = journal_crc32(&descriptor[..SECTOR_SIZE - 4]);
    descriptor[SECTOR_SIZE - 4..].copy_from_slice(&checksum.to_le_bytes());
    invalid_target.set_sector(4, descriptor);
    let before = invalid_target.clone();
    assert!(matches!(
        Volume::mount(&mut invalid_target),
        Err(Error::Fat32JournalCorrupt)
    ));
    assert_eq!(
        invalid_target.sectors, before.sectors,
        "invalid target must fail before home writes"
    );

    let mut file_data_target = pending.clone();
    let mut descriptor = file_data_target.sector(4);
    descriptor[32..36].copy_from_slice(&Disk::cluster_lba(3).to_le_bytes());
    let checksum = journal_crc32(&descriptor[..SECTOR_SIZE - 4]);
    descriptor[SECTOR_SIZE - 4..].copy_from_slice(&checksum.to_le_bytes());
    file_data_target.set_sector(4, descriptor);
    let before = file_data_target.clone();
    assert!(matches!(
        Volume::mount(&mut file_data_target),
        Err(Error::Fat32JournalCorrupt)
    ));
    assert_eq!(
        file_data_target.sectors, before.sectors,
        "in-range file-data target must fail before overwriting ordinary data"
    );

    for (fsinfo, backup_boot) in [(2u16, 6u16), (1u16, 4u16)] {
        let mut collision = format_v2_disk();
        let mut boot = collision.sector(0);
        boot[48..50].copy_from_slice(&fsinfo.to_le_bytes());
        boot[50..52].copy_from_slice(&backup_boot.to_le_bytes());
        collision.set_sector(0, boot);
        let before = collision.clone();
        assert!(matches!(
            Volume::mount(&mut collision),
            Err(Error::Fat32JournalCorrupt)
        ));
        assert_eq!(
            collision.sectors, before.sectors,
            "reserved overlap must be rejected without writes"
        );
    }
}

#[test]
fn v2_rejects_every_too_small_reserved_area_before_any_write() {
    for reserved in 5u16..16 {
        let mut disk = format_v2_disk();
        let mut boot = disk.sector(0);
        boot[14..16].copy_from_slice(&reserved.to_le_bytes());
        let total = u32::from(reserved) + FAT_COUNT * FAT_SECTORS + CLUSTERS;
        boot[32..36].copy_from_slice(&total.to_le_bytes());
        boot[50..52].copy_from_slice(&0u16.to_le_bytes());
        disk.set_sector(0, boot);
        let before = disk.clone();
        assert!(
            matches!(Volume::mount(&mut disk), Err(Error::Fat32JournalCorrupt)),
            "reserved area of {reserved} sectors was not rejected"
        );
        assert_eq!(
            disk.sectors, before.sectors,
            "reserved area {reserved} changed the disk"
        );
    }
}

#[test]
fn legacy_v1_matching_markers_with_reserved_bytes_remain_compatible() {
    let mut disk = format_disk();
    let mut marker = journal_marker();
    marker[24] = 0x52;
    let checksum = journal_crc32(&marker[..SECTOR_SIZE - 4]);
    marker[SECTOR_SIZE - 4..].copy_from_slice(&checksum.to_le_bytes());
    disk.set_sector(2, marker);
    disk.set_sector(3, marker);
    Volume::mount(&mut disk).expect("matching valid legacy v1 markers must still mount");

    let mut different = marker;
    different[24] ^= 1;
    let checksum = journal_crc32(&different[..SECTOR_SIZE - 4]);
    different[SECTOR_SIZE - 4..].copy_from_slice(&checksum.to_le_bytes());
    disk.set_sector(3, different);
    let before = disk.clone();
    assert!(matches!(
        Volume::mount(&mut disk),
        Err(Error::Fat32JournalCorrupt)
    ));
    assert_eq!(
        disk.sectors, before.sectors,
        "mismatched markers must fail closed"
    );
}

#[test]
fn live_reads_replay_after_every_reported_cross_directory_rename_write_failure() {
    let mut base = format_v2_disk();
    let volume = Volume::mount(&mut base).unwrap();
    volume.create_directories(&mut base, "A").unwrap();
    volume.create_directories(&mut base, "B").unwrap();
    volume.create_file(&mut base, "A/OLD.BIN").unwrap();
    volume
        .write_file_at(&mut base, "A/OLD.BIN", 0, b"live recovery")
        .unwrap();
    Volume::mount(&mut base).unwrap();

    let mut successful = InjectedDisk::new(base.clone(), Injection::None);
    let volume = Volume::mount(&mut successful).unwrap();
    assert_eq!(successful.writes, 0);
    volume
        .rename_path(&mut successful, "A/OLD.BIN", "B/NEW.BIN")
        .unwrap();
    let writes = successful.writes;
    let mut witnessed_partial_home = false;
    for failure in 1..=writes {
        let mut device = InjectedDisk::new(base.clone(), Injection::ReportDrop(failure));
        let volume = Volume::mount(&mut device).unwrap();
        assert_eq!(device.writes, 0);
        assert!(
            volume
                .rename_path(&mut device, "A/OLD.BIN", "B/NEW.BIN")
                .is_err(),
            "reported failure at write {failure} must be returned"
        );
        let descriptor = device.disk.sector(4);
        let committed = &descriptor[..8] == b"NSJDIR02";
        if committed {
            let count = usize::from(u16::from_le_bytes(descriptor[12..14].try_into().unwrap()));
            let applied = (0..count)
                .filter(|&index| {
                    let at = 32 + index * 12;
                    let target = u32::from_le_bytes(descriptor[at..at + 4].try_into().unwrap());
                    let image = u32::from(u16::from_le_bytes(
                        descriptor[at + 4..at + 6].try_into().unwrap(),
                    ));
                    device.disk.sector(target) == device.disk.sector(8 + image)
                })
                .count();
            witnessed_partial_home |= applied > 0 && applied < count;
        }
        let old = volume.stat_path(&mut device, "A/OLD.BIN").is_ok();
        let new = volume.stat_path(&mut device, "B/NEW.BIN").is_ok();
        assert_eq!(
            (old, new),
            (!committed, committed),
            "write failure {failure}"
        );
        assert_file_data(
            &volume,
            &mut device,
            if committed { "B/NEW.BIN" } else { "A/OLD.BIN" },
            b"live recovery",
            &[13],
        );
        assert_eq!(device.disk.sector(4), [0; SECTOR_SIZE]);
        let report = audit(&device.disk);
        assert!(
            report.violations.is_empty(),
            "write failure {failure}: {report:?}"
        );
    }
    assert!(
        witnessed_partial_home,
        "must exercise a partially applied multi-sector transaction"
    );
}

#[test]
fn v2_torn_commit_is_fail_closed_and_torn_home_write_is_replayed() {
    let base = prepare(Operation::Rename);

    // One image, descriptor, one root-directory home sector, then clear.
    let mut torn_descriptor = InjectedDisk::new(
        base.clone(),
        Injection::TearAfter {
            write: 2,
            prefix_bytes: 120,
        },
    );
    let volume = Volume::mount(&mut torn_descriptor).unwrap();
    let result = catch_unwind(AssertUnwindSafe(|| {
        volume.rename_path(&mut torn_descriptor, "OLD.BIN", "NEW.BIN")
    }));
    assert!(result.is_err());
    let before_mount = torn_descriptor.disk.clone();
    assert!(matches!(
        Volume::mount(&mut torn_descriptor.disk),
        Err(Error::Fat32JournalCorrupt)
    ));
    assert_eq!(
        torn_descriptor.disk.sectors, before_mount.sectors,
        "torn commit must not write home sectors"
    );

    let mut torn_home = InjectedDisk::new(
        base.clone(),
        Injection::TearAfter {
            write: 3,
            prefix_bytes: 96,
        },
    );
    let volume = Volume::mount(&mut torn_home).unwrap();
    let result = catch_unwind(AssertUnwindSafe(|| {
        volume.rename_path(&mut torn_home, "OLD.BIN", "NEW.BIN")
    }));
    assert!(result.is_err());
    let (volume, mut recovered, report) = remount_and_audit(&torn_home.disk);
    assert!(report.violations.is_empty(), "torn home replay: {report:?}");
    assert_eq!(
        volume.stat_path(&mut recovered, "OLD.BIN"),
        Err(Error::FileNotFound)
    );
    assert!(volume.stat_path(&mut recovered, "NEW.BIN").is_ok());

    let mut torn_clear = InjectedDisk::new(
        base,
        Injection::TearAfter {
            write: 4,
            prefix_bytes: 120,
        },
    );
    let volume = Volume::mount(&mut torn_clear).unwrap();
    let result = catch_unwind(AssertUnwindSafe(|| {
        volume.rename_path(&mut torn_clear, "OLD.BIN", "NEW.BIN")
    }));
    assert!(result.is_err());
    assert!(matches!(
        Volume::mount(&mut torn_clear.disk),
        Err(Error::Fat32JournalCorrupt)
    ));
}

#[test]
fn pending_journal_record_replays_both_mirrors_and_preserves_reserved_high_bits() {
    let mut disk = format_disk();
    disk.set_fat(0, 34, 0xa000_0000 | EOC_MAX);
    disk.set_fat(1, 34, 0xb000_0000);
    disk.set_sector(4, journal_redo_record(0, 34 * 4, EOC_MAX));

    Volume::mount(&mut disk).expect("valid pending journal should replay at mount");

    let primary = disk.sector(RESERVED);
    let secondary = disk.sector(RESERVED + FAT_SECTORS);
    let primary_value = u32::from_le_bytes(primary[34 * 4..34 * 4 + 4].try_into().unwrap());
    let secondary_value = u32::from_le_bytes(secondary[34 * 4..34 * 4 + 4].try_into().unwrap());
    assert_eq!(primary_value, 0xa000_0000 | EOC_MAX);
    assert_eq!(secondary_value, 0xb000_0000 | EOC_MAX);
    assert_eq!(disk.sector(4), [0; SECTOR_SIZE]);
}

#[test]
fn corrupt_enabled_journal_fails_closed_without_touching_fat_copies() {
    let mut bad_marker = format_disk();
    let mut marker = bad_marker.sector(2);
    marker[20] ^= 1;
    bad_marker.set_sector(2, marker);
    let before_marker_failure = bad_marker.clone();
    assert!(matches!(
        Volume::mount(&mut bad_marker),
        Err(Error::Fat32JournalCorrupt)
    ));
    assert_eq!(bad_marker.sectors, before_marker_failure.sectors);

    let mut bad_record = format_disk();
    let mut record = journal_redo_record(0, 34 * 4, EOC_MAX);
    record[24] ^= 1;
    bad_record.set_sector(4, record);
    let before_record_failure = bad_record.clone();
    assert!(matches!(
        Volume::mount(&mut bad_record),
        Err(Error::Fat32JournalCorrupt)
    ));
    assert_eq!(bad_record.sectors, before_record_failure.sectors);

    let mut lost_marker_magic = format_disk();
    lost_marker_magic.set_sector(2, [0; SECTOR_SIZE]);
    lost_marker_magic.set_sector(3, [0; SECTOR_SIZE]);
    lost_marker_magic.set_sector(4, journal_redo_record(0, 34 * 4, EOC_MAX));
    let before_lost_marker_failure = lost_marker_magic.clone();
    assert!(matches!(
        Volume::mount(&mut lost_marker_magic),
        Err(Error::Fat32JournalCorrupt)
    ));
    assert_eq!(
        lost_marker_magic.sectors,
        before_lost_marker_failure.sectors
    );
}

#[test]
fn unmarked_fat32_volume_keeps_reserved_sectors_untouched_on_mount() {
    let mut disk = format_disk();
    disk.set_sector(2, [0; SECTOR_SIZE]);
    disk.set_sector(3, [0; SECTOR_SIZE]);
    let mut unrelated_reserved_data = [0xa5; SECTOR_SIZE];
    unrelated_reserved_data[..8].copy_from_slice(b"OTHERDAT");
    disk.set_sector(4, unrelated_reserved_data);
    let before = disk.clone();

    Volume::mount(&mut disk).expect("ordinary FAT32 without the opt-in marker still mounts");

    assert_eq!(disk.sectors, before.sectors);
}

#[test]
fn fsinfo_rebuild_survives_every_mount_repair_write_and_fails_closed_on_fat_mismatch() {
    for corrupt_backup in [false, true] {
        let mut base = format_disk();
        put_fsinfo(&mut base, 1, 0, MAX_CLUSTER);
        if corrupt_backup {
            base.set_sector(7, [0xa5; SECTOR_SIZE]);
        } else {
            put_fsinfo(&mut base, 7, 1, 4);
        }

        for cut in 1..=2 {
            let mut interrupted = InjectedDisk::new(base.clone(), Injection::CrashAfter(cut));
            let result = catch_unwind(AssertUnwindSafe(|| Volume::mount(&mut interrupted)));
            assert!(
                result.is_err(),
                "FSInfo repair write {cut} did not cut power"
            );
            assert_eq!(interrupted.writes, cut);

            let mut recovered = interrupted.disk;
            let volume = Volume::mount(&mut recovered)
                .expect("a second mount must finish the interrupted FSInfo repair");
            let report = audit(&recovered);
            assert!(
                report.violations.is_empty(),
                "repaired FSInfo is invalid: {report:?}"
            );
            assert!(
                !report.differing_fsinfo,
                "FSInfo copies still disagree: {report:?}"
            );
            for lba in [1, 7] {
                let sector = recovered.sector(lba);
                assert_eq!(
                    u32::from_le_bytes(sector[488..492].try_into().unwrap()),
                    CLUSTERS - 1
                );
                assert_eq!(u32::from_le_bytes(sector[492..496].try_into().unwrap()), 3);
            }
            assert!(volume.stat_path(&mut recovered, "").is_ok());

            let mut idempotent = InjectedDisk::new(recovered, Injection::None);
            Volume::mount(&mut idempotent).expect("repaired FSInfo remains mountable");
            assert_eq!(idempotent.writes, 0, "a clean remount rewrote FSInfo");
        }
    }

    let mut mismatched_fat = format_disk();
    put_fsinfo(&mut mismatched_fat, 1, 0, MAX_CLUSTER);
    put_fsinfo(&mut mismatched_fat, 7, 1, 4);
    mismatched_fat.set_fat(1, 34, EOC_MAX);
    let before = mismatched_fat.clone();
    assert!(matches!(
        Volume::mount(&mut mismatched_fat),
        Err(Error::InvalidFatTable)
    ));
    assert_eq!(mismatched_fat.sector(1), before.sector(1));
    assert_eq!(mismatched_fat.sector(7), before.sector(7));
}

#[test]
fn long_name_creation_crash_is_detected_as_an_orphan_vfat_sequence() {
    let operation = Operation::CreateLongName;
    let base = prepare(operation);
    let mut full = base.clone();
    let setup_volume = Volume::mount(&mut full).unwrap();
    for index in 0..14 {
        let name = format!("F{index:02}.BIN");
        setup_volume.create_file(&mut full, &name).unwrap();
    }
    full.set_fat(0, ROOT_CLUSTER, 3);
    full.set_fat(1, ROOT_CLUSTER, 3);
    full.set_fat(0, 3, EOC_MAX);
    full.set_fat(1, 3, EOC_MAX);
    put_fsinfo(&mut full, 1, CLUSTERS - 2, 4);
    put_fsinfo(&mut full, 7, CLUSTERS - 2, 4);
    let mut successful = InjectedDisk::new(full.clone(), Injection::None);
    let volume = Volume::mount(&mut successful).unwrap();
    perform(operation, &volume, &mut successful).unwrap();
    let mut orphan_cuts = 0usize;
    for cut in 1..=successful.writes {
        let (snapshot, writes) = crash_snapshot(operation, &full, cut);
        assert_eq!(writes, cut);
        let (_, _, report) = remount_and_audit(&snapshot);
        assert!(
            report.differing_fat_sectors <= 1,
            "long-name create cut {cut} diverged more than one FAT sector: {report:?}"
        );
        assert!(
            report.violations.iter().all(|issue| matches!(
                issue,
                Violation::FatMirrorMismatch { .. } | Violation::OrphanOrMalformedLfn { .. }
            )),
            "long-name create cut {cut} had unrelated structural damage: {report:?}"
        );
        assert_eq!(
            report
                .violations
                .iter()
                .filter(|issue| matches!(issue, Violation::FatMirrorMismatch { .. }))
                .count(),
            report.differing_fat_sectors,
            "long-name create cut {cut} had unreported mirror state: {report:?}"
        );
        if report
            .violations
            .iter()
            .any(|issue| matches!(issue, Violation::OrphanOrMalformedLfn { .. }))
        {
            orphan_cuts += 1;
            assert!(
                report
                    .violations
                    .iter()
                    .all(|issue| matches!(issue, Violation::OrphanOrMalformedLfn { .. })),
                "the LFN crash window must not hide unrelated structural damage: {report:?}"
            );
        }
    }
    assert!(
        orphan_cuts > 0,
        "cross-cluster LFN publication should expose an orphan-record cutpoint"
    );
    println!("NORTHSTAR_FAT32_CRASH_KNOWN_LIMITATION operation=create-lfn cross-cluster_orphan_vfat_cutpoints={orphan_cuts}");
}

#[test]
fn torn_sector_is_preserved_across_remount_and_strict_audit_detects_it() {
    let base = prepare(Operation::Create);
    let mut device = InjectedDisk::new(
        base,
        Injection::TearAfter {
            write: 1,
            prefix_bytes: 6,
        },
    );
    let volume = Volume::mount(&mut device).unwrap();
    let result = catch_unwind(AssertUnwindSafe(|| {
        perform(Operation::Create, &volume, &mut device)
    }));
    assert!(result.is_err());
    let (_, _, report) = remount_and_audit(&device.disk);
    assert!(
        report
            .violations
            .iter()
            .any(|issue| matches!(issue, Violation::InvalidShortName { .. })),
        "torn short-name bytes must be diagnosed: {report:?}"
    );
    println!("NORTHSTAR_FAT32_CRASH_TEAR prefix_bytes=6 detected=invalid-short-name");
}

#[test]
fn reported_dropped_write_returns_error_and_rolls_back_create() {
    let base = prepare(Operation::Create);
    let mut device = InjectedDisk::new(base, Injection::ReportDrop(1));
    let volume = Volume::mount(&mut device).unwrap();
    assert!(perform(Operation::Create, &volume, &mut device).is_err());
    let (_, mut remounted, report) = remount_and_audit(&device.disk);
    assert!(
        report.violations.is_empty(),
        "reported dropped write must leave a coherent volume: {report:?}"
    );
    assert_eq!(
        volume.stat_path(&mut remounted, "NEW.BIN"),
        Err(Error::FileNotFound)
    );
}

#[test]
fn acknowledged_silent_drop_matrix_never_returns_success_without_operation_postcondition() {
    let operations = [
        Operation::Create,
        Operation::CreateLongName,
        Operation::Write,
        Operation::Copy,
        Operation::Unlink,
        Operation::Rmdir,
        Operation::RemoveTree,
        Operation::Rename,
    ];
    let mut checked_writes = 0usize;
    let mut verified_noop_drops = 0usize;
    for operation in operations {
        let base = prepare(operation);
        let mut successful = InjectedDisk::new(base.clone(), Injection::None);
        let volume = Volume::mount(&mut successful).unwrap();
        perform(operation, &volume, &mut successful).unwrap();
        let write_count = successful.writes;
        for write in 1..=write_count {
            let mut device = InjectedDisk::new(base.clone(), Injection::SilentDrop(write));
            let volume = Volume::mount(&mut device).unwrap();
            let result = perform(operation, &volume, &mut device);
            let (remounted_volume, mut disk, report) = remount_and_audit(&device.disk);
            assert!(
                report.violations.is_empty(),
                "{} acknowledged silent drop at write {write}: {report:?}",
                operation.label()
            );
            assert_eq!(
                report.differing_fat_sectors,
                0,
                "{} acknowledged silent drop at write {write} left FAT copies different",
                operation.label()
            );
            assert!(
                !report.differing_fsinfo,
                "{} acknowledged silent drop at write {write} left primary/backup FSInfo different",
                operation.label()
            );
            if result.is_ok() {
                assert_operation_completed(operation, &remounted_volume, &mut disk);
                verified_noop_drops += 1;
            } else if operation == Operation::Rename {
                let old = remounted_volume.stat_path(&mut disk, "OLD.BIN").is_ok();
                let new = remounted_volume.stat_path(&mut disk, "NEW.BIN").is_ok();
                assert_ne!(old, new, "recovery must expose exactly one rename name");
            }
            checked_writes += 1;
        }
    }
    println!(
        "NORTHSTAR_FAT32_SILENT_DROP_MATRIX checked_writes={checked_writes} verified_noop_drops={verified_noop_drops} result=error_or_complete_postcondition"
    );
}

#[test]
fn reported_drop_matrix_rolls_back_every_mutation_sector_write() {
    let operations = [
        Operation::Create,
        Operation::Write,
        Operation::Copy,
        Operation::Unlink,
        Operation::Rmdir,
        Operation::RemoveTree,
        Operation::Rename,
    ];
    let mut failures = 0usize;
    for operation in operations {
        let base = prepare(operation);
        let mut successful = InjectedDisk::new(base.clone(), Injection::None);
        let volume = Volume::mount(&mut successful).unwrap();
        perform(operation, &volume, &mut successful).unwrap();
        let write_count = successful.writes;
        for write in 1..=write_count {
            let mut device = InjectedDisk::new(base.clone(), Injection::ReportDrop(write));
            let volume = Volume::mount(&mut device).unwrap();
            assert!(
                perform(operation, &volume, &mut device).is_err(),
                "{} reported drop at write {write} must surface an error",
                operation.label()
            );
            let (_, mut disk, report) = remount_and_audit(&device.disk);
            assert!(
                report.violations.is_empty(),
                "{} reported drop at write {write}: {report:?}",
                operation.label()
            );
            assert_eq!(
                report.differing_fat_sectors,
                0,
                "{} reported drop at write {write} left FAT copies different",
                operation.label()
            );
            assert!(
                !report.differing_fsinfo,
                "{} reported drop at write {write} left primary/backup FSInfo different",
                operation.label()
            );
            if operation == Operation::Rename {
                let old = volume.stat_path(&mut disk, "OLD.BIN").is_ok();
                let new = volume.stat_path(&mut disk, "NEW.BIN").is_ok();
                assert_ne!(old, new, "recovery must expose exactly one rename name");
            }
            failures += 1;
        }
    }
    println!(
        "NORTHSTAR_FAT32_REPORTED_DROP_MATRIX checked_writes={failures} result=error_and_rollback"
    );
}

#[test]
fn strict_auditor_rejects_a_mismatched_fat_mirror_and_invalid_fsinfo() {
    let mut disk = format_disk();
    disk.set_fat(1, 3, EOC);
    let mut fsinfo = disk.sector(7);
    fsinfo[488..492].copy_from_slice(&(CLUSTERS + 1).to_le_bytes());
    disk.set_sector(7, fsinfo);
    let report = audit(&disk);
    assert_eq!(report.differing_fat_sectors, 1);
    assert!(report
        .violations
        .contains(&Violation::FatMirrorMismatch { sector: 0 }));
    assert!(report
        .violations
        .contains(&Violation::InvalidFsInfo { lba: 7 }));
}

#[test]
fn fat32_reserved_high_bits_do_not_create_a_false_mirror_violation() {
    let mut disk = format_disk();
    let lba = RESERVED + FAT_SECTORS;
    let mut sector = disk.sector(lba);
    sector[8..12].copy_from_slice(&0xafff_ffffu32.to_le_bytes());
    disk.set_sector(lba, sector);
    let report = audit(&disk);
    assert_eq!(report.differing_fat_sectors, 0);
    assert!(!report
        .violations
        .iter()
        .any(|issue| matches!(issue, Violation::FatMirrorMismatch { .. })));
}
