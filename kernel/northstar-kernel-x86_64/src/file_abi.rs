//! Fixed-capacity task-bound generation handles for the bounded filesystem ABI.
use crate::fat16::File;
pub const MAX_OPEN_FILES: usize = 4;
pub const MAX_READ_BYTES: usize = 4 * 1024;
pub const MAX_WRITE_BYTES: usize = 4 * 1024;
const HANDLE_INDEX_BITS: u32 = 2;
const HANDLE_GENERATION_BITS: u32 = 29;
const HANDLE_TASK_SHIFT: u32 = HANDLE_INDEX_BITS + HANDLE_GENERATION_BITS;
const HANDLE_INDEX_MASK: u64 = (1 << HANDLE_INDEX_BITS) - 1;
const HANDLE_GENERATION_MASK: u64 = (1 << HANDLE_GENERATION_BITS) - 1;
const MAX_HANDLE_GENERATION: u32 = (1 << HANDLE_GENERATION_BITS) - 1;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenFile {
    pub file: File,
    pub offset: usize,
    pub writable: bool,
    generation: u32,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TableError {
    BadDescriptor,
    TooManyOpenFiles,
    OffsetOutOfRange,
    ReadTooLarge,
    WriteTooLarge,
    NotWritable,
}
#[derive(Clone, Copy)]
pub struct FileTable {
    entries: [Option<OpenFile>; MAX_OPEN_FILES],
    owner_task_id: Option<u32>,
    next_generation: u32,
}
impl FileTable {
    pub const EMPTY: Self = Self {
        entries: [None; MAX_OPEN_FILES],
        owner_task_id: None,
        next_generation: 1,
    };
    pub fn check_open_available(&self, task_id: u32) -> Result<(), TableError> {
        if task_id == 0 || self.owner_task_id.is_some_and(|owner| owner != task_id) {
            return Err(TableError::BadDescriptor);
        }
        if self.entries.iter().all(Option::is_some)
            || self.next_generation == 0
            || self.next_generation > MAX_HANDLE_GENERATION
        {
            return Err(TableError::TooManyOpenFiles);
        }
        Ok(())
    }
    pub fn open(&mut self, task_id: u32, file: File, writable: bool) -> Result<u64, TableError> {
        self.open_at(task_id, file, writable, 0)
    }
    pub fn open_append(&mut self, task_id: u32, file: File) -> Result<u64, TableError> {
        self.open_at(task_id, file, true, file.len())
    }
    fn open_at(
        &mut self,
        task_id: u32,
        file: File,
        writable: bool,
        offset: usize,
    ) -> Result<u64, TableError> {
        if offset > file.len() {
            return Err(TableError::OffsetOutOfRange);
        }
        self.check_open_available(task_id)?;
        let Some((index, entry)) = self
            .entries
            .iter_mut()
            .enumerate()
            .find(|(_, entry)| entry.is_none())
        else {
            return Err(TableError::TooManyOpenFiles);
        };
        let generation = self.next_generation;
        self.next_generation += 1;
        self.owner_task_id = Some(task_id);
        *entry = Some(OpenFile {
            file,
            offset,
            writable,
            generation,
        });
        Ok(encode_handle(task_id, generation, index))
    }
    pub fn get(&self, task_id: u32, descriptor: u64) -> Result<OpenFile, TableError> {
        let (owner, generation, index) = decode_handle(descriptor)?;
        if task_id == 0 || owner != task_id || self.owner_task_id != Some(task_id) {
            return Err(TableError::BadDescriptor);
        }
        self.entries[index]
            .filter(|entry| entry.generation == generation)
            .ok_or(TableError::BadDescriptor)
    }
    pub fn set_offset(
        &mut self,
        task_id: u32,
        descriptor: u64,
        offset: usize,
    ) -> Result<(), TableError> {
        let entry = self.entry_mut(task_id, descriptor)?;
        if entry.writable {
            return Err(TableError::NotWritable);
        }
        if offset > entry.file.len() {
            return Err(TableError::OffsetOutOfRange);
        }
        entry.offset = offset;
        Ok(())
    }
    pub fn complete_positioned_write(
        &mut self,
        task_id: u32,
        descriptor: u64,
        file: File,
    ) -> Result<(), TableError> {
        let entry = self.entry_mut(task_id, descriptor)?;
        if !entry.writable {
            return Err(TableError::NotWritable);
        }
        if !entry.file.same_directory_entry(file) || file.len() < entry.file.len() {
            return Err(TableError::OffsetOutOfRange);
        }
        entry.file = file;
        Ok(())
    }
    pub fn complete_write(
        &mut self,
        task_id: u32,
        descriptor: u64,
        file: File,
        offset: usize,
    ) -> Result<(), TableError> {
        let entry = self.entry_mut(task_id, descriptor)?;
        if !entry.writable {
            return Err(TableError::NotWritable);
        }
        if offset != file.len() {
            return Err(TableError::OffsetOutOfRange);
        }
        entry.file = file;
        entry.offset = offset;
        Ok(())
    }
    pub fn close(&mut self, task_id: u32, descriptor: u64) -> Result<(), TableError> {
        let (owner, generation, index) = decode_handle(descriptor)?;
        if task_id == 0 || owner != task_id || self.owner_task_id != Some(task_id) {
            return Err(TableError::BadDescriptor);
        }
        if !self.entries[index].is_some_and(|entry| entry.generation == generation) {
            return Err(TableError::BadDescriptor);
        }
        self.entries[index] = None;
        Ok(())
    }
    pub fn clear(&mut self) -> usize {
        let count = self.entries.iter().filter(|entry| entry.is_some()).count();
        self.entries.fill(None);
        self.owner_task_id = None;
        count
    }
    pub fn count(&self) -> usize {
        self.entries.iter().filter(|entry| entry.is_some()).count()
    }

    pub fn has_open_file(&self, file: File) -> bool {
        self.entries
            .iter()
            .flatten()
            .any(|entry| entry.file.same_directory_entry(file))
    }

    fn entry_mut(&mut self, task_id: u32, descriptor: u64) -> Result<&mut OpenFile, TableError> {
        let (owner, generation, index) = decode_handle(descriptor)?;
        if task_id == 0 || owner != task_id || self.owner_task_id != Some(task_id) {
            return Err(TableError::BadDescriptor);
        }
        self.entries[index]
            .as_mut()
            .filter(|entry| entry.generation == generation)
            .ok_or(TableError::BadDescriptor)
    }
}
pub fn checked_read_count(count: u64) -> Result<usize, TableError> {
    let count = usize::try_from(count).map_err(|_| TableError::ReadTooLarge)?;
    if count > MAX_READ_BYTES {
        return Err(TableError::ReadTooLarge);
    }
    Ok(count)
}
pub fn checked_write_count(count: u64) -> Result<usize, TableError> {
    let count = usize::try_from(count).map_err(|_| TableError::WriteTooLarge)?;
    if count > MAX_WRITE_BYTES {
        return Err(TableError::WriteTooLarge);
    }
    Ok(count)
}
fn encode_handle(task_id: u32, generation: u32, index: usize) -> u64 {
    (u64::from(task_id) << HANDLE_TASK_SHIFT)
        | (u64::from(generation) << HANDLE_INDEX_BITS)
        | index as u64
}
fn decode_handle(descriptor: u64) -> Result<(u32, u32, usize), TableError> {
    if descriptor == 0 || descriptor > i64::MAX as u64 {
        return Err(TableError::BadDescriptor);
    }
    let task_id = (descriptor >> HANDLE_TASK_SHIFT) as u32;
    let generation = ((descriptor >> HANDLE_INDEX_BITS) & HANDLE_GENERATION_MASK) as u32;
    let index = (descriptor & HANDLE_INDEX_MASK) as usize;
    if task_id == 0 || generation == 0 || index >= MAX_OPEN_FILES {
        return Err(TableError::BadDescriptor);
    }
    Ok((task_id, generation, index))
}
