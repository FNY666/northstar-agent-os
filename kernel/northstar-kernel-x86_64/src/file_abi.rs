//! Fixed-capacity per-task file descriptors for the bounded filesystem ABI.

use crate::fat16::File;

pub const MAX_OPEN_FILES: usize = 4;
pub const MAX_READ_BYTES: usize = 4 * 1024;
pub const MAX_WRITE_BYTES: usize = 4 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenFile {
    pub file: File,
    pub offset: usize,
    pub writable: bool,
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
}

impl FileTable {
    pub const EMPTY: Self = Self {
        entries: [None; MAX_OPEN_FILES],
    };

    pub fn open(&mut self, file: File, writable: bool) -> Result<u64, TableError> {
        let Some((index, entry)) = self
            .entries
            .iter_mut()
            .enumerate()
            .find(|(_, entry)| entry.is_none())
        else {
            return Err(TableError::TooManyOpenFiles);
        };
        *entry = Some(OpenFile {
            file,
            offset: 0,
            writable,
        });
        Ok(index as u64)
    }

    pub fn get(&self, descriptor: u64) -> Result<OpenFile, TableError> {
        let index = descriptor_index(descriptor)?;
        self.entries[index].ok_or(TableError::BadDescriptor)
    }

    pub fn set_offset(&mut self, descriptor: u64, offset: usize) -> Result<(), TableError> {
        let index = descriptor_index(descriptor)?;
        let entry = self.entries[index]
            .as_mut()
            .ok_or(TableError::BadDescriptor)?;
        if offset > entry.file.len() {
            return Err(TableError::OffsetOutOfRange);
        }
        entry.offset = offset;
        Ok(())
    }

    pub fn complete_write(
        &mut self,
        descriptor: u64,
        file: File,
        offset: usize,
    ) -> Result<(), TableError> {
        let index = descriptor_index(descriptor)?;
        let entry = self.entries[index]
            .as_mut()
            .ok_or(TableError::BadDescriptor)?;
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

    pub fn complete_truncate(
        &mut self,
        descriptor: u64,
        file: File,
    ) -> Result<(), TableError> {
        let index = descriptor_index(descriptor)?;
        let entry = self.entries[index]
            .as_mut()
            .ok_or(TableError::BadDescriptor)?;
        if !entry.writable {
            return Err(TableError::NotWritable);
        }
        entry.file = file;
        entry.offset = core::cmp::min(entry.offset, file.len());
        Ok(())
    }

    pub fn complete_positional_write(
        &mut self,
        descriptor: u64,
        file: File,
    ) -> Result<(), TableError> {
        let index = descriptor_index(descriptor)?;
        let entry = self.entries[index]
            .as_mut()
            .ok_or(TableError::BadDescriptor)?;
        if !entry.writable {
            return Err(TableError::NotWritable);
        }
        entry.file = file;
        Ok(())
    }

    pub fn rename_file(
        &mut self,
        directory_lba: u32,
        directory_offset: u16,
        short_name: [u8; 11],
    ) {
        for entry in self.entries.iter_mut().flatten() {
            if entry.file.directory_lba() == directory_lba
                && entry.file.directory_offset() == directory_offset
            {
                entry.file.set_short_name(short_name);
            }
        }
    }

    pub fn delete_file(&mut self, directory_lba: u32, directory_offset: u16) {
        for entry in &mut self.entries {
            if entry.as_ref().is_some_and(|open| {
                open.file.directory_lba() == directory_lba
                    && open.file.directory_offset() == directory_offset
            }) {
                *entry = None;
            }
        }
    }

    pub fn close(&mut self, descriptor: u64) -> Result<(), TableError> {
        let index = descriptor_index(descriptor)?;
        self.entries[index]
            .take()
            .map(|_| ())
            .ok_or(TableError::BadDescriptor)
    }

    pub fn clear(&mut self) -> usize {
        let count = self.entries.iter().filter(|entry| entry.is_some()).count();
        self.entries.fill(None);
        count
    }

    pub fn count(&self) -> usize {
        self.entries.iter().filter(|entry| entry.is_some()).count()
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

fn descriptor_index(descriptor: u64) -> Result<usize, TableError> {
    let index = usize::try_from(descriptor).map_err(|_| TableError::BadDescriptor)?;
    if index >= MAX_OPEN_FILES {
        return Err(TableError::BadDescriptor);
    }
    Ok(index)
}
