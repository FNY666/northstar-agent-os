//! Additive, bounded FAT32 syscall ABI helpers.
//!
//! These request checks are shared with host tests so the same limits used by
//! CPL3 handlers are exercised without requiring a booted kernel.

pub const SYS_FAT32_STAT: u64 = 59;
pub const SYS_FAT32_PREAD: u64 = 60;
pub const SYS_FAT32_READDIR_UNICODE: u64 = 61;
pub const SYS_FAT32_CREATE: u64 = 62;
pub const SYS_FAT32_PWRITE: u64 = 63;
pub const SYS_FAT32_UNLINK: u64 = 64;
pub const SYS_FAT32_MKDIR: u64 = 65;
pub const SYS_FAT32_RMDIR: u64 = 66;
pub const SYS_FAT32_REMOVE_TREE: u64 = 67;
pub const SYS_FAT32_RENAME: u64 = 68;
pub const MAX_READ_BYTES: usize = 4096;
pub const MAX_WRITE_BYTES: usize = 4096;
pub const MAX_DIRECTORY_ENTRIES: usize = 32;
pub const MAX_DIRECTORY_SCAN_CURSOR: usize = 4096;

pub fn checked_read_length(requested: u64) -> Option<usize> {
    let length = usize::try_from(requested).ok()?;
    (length <= MAX_READ_BYTES).then_some(length)
}

pub fn checked_write_length(requested: u64) -> Option<usize> {
    let length = usize::try_from(requested).ok()?;
    (length <= MAX_WRITE_BYTES).then_some(length)
}

pub fn checked_directory_request(
    requested: u64,
    cursor: u64,
    record_size: usize,
) -> Option<(usize, usize, usize)> {
    let requested = usize::try_from(requested).ok()?;
    let cursor = usize::try_from(cursor).ok()?;
    if requested == 0
        || requested > MAX_DIRECTORY_ENTRIES
        || cursor > MAX_DIRECTORY_SCAN_CURSOR
        || record_size == 0
    {
        return None;
    }
    let byte_length = requested.checked_mul(record_size)?;
    Some((requested, cursor, byte_length))
}

pub fn serialize_unicode_directory_entry(
    entry: &crate::fat16::UnicodeLongDirectoryEntry,
    output: &mut [u8],
) -> bool {
    let name_end = entry.name.len();
    let short_name_end = name_end + entry.short_name.len();
    let attributes_offset = short_name_end;
    let size_alignment = core::mem::align_of::<u32>();
    let size_offset = (attributes_offset + 1 + size_alignment - 1) & !(size_alignment - 1);
    let size_end = size_offset + core::mem::size_of::<u32>();
    let has_long_name_offset = size_end;
    if output.len() != core::mem::size_of::<crate::fat16::UnicodeLongDirectoryEntry>()
        || has_long_name_offset >= output.len()
    {
        return false;
    }

    output.fill(0);
    output[..name_end].copy_from_slice(&entry.name);
    output[name_end..short_name_end].copy_from_slice(&entry.short_name);
    output[attributes_offset] = entry.attributes;
    output[size_offset..size_end].copy_from_slice(&entry.size.to_le_bytes());
    output[has_long_name_offset] = entry.has_long_name;
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fat16::{DirectoryEntry, LongDirectoryEntry, UnicodeLongDirectoryEntry};
    use core::mem::size_of;

    #[test]
    fn syscall_numbers_are_the_unused_additive_block() {
        assert_eq!(SYS_FAT32_STAT, 59);
        assert_eq!(SYS_FAT32_PREAD, 60);
        assert_eq!(SYS_FAT32_READDIR_UNICODE, 61);
        assert_eq!(SYS_FAT32_CREATE, 62);
        assert_eq!(SYS_FAT32_PWRITE, 63);
        assert_eq!(SYS_FAT32_UNLINK, 64);
        assert_eq!(SYS_FAT32_MKDIR, 65);
        assert_eq!(SYS_FAT32_RMDIR, 66);
        assert_eq!(SYS_FAT32_REMOVE_TREE, 67);
        assert_eq!(SYS_FAT32_RENAME, 68);
    }

    #[test]
    fn read_request_cap_accepts_zero_and_the_exact_limit() {
        assert_eq!(checked_read_length(0), Some(0));
        assert_eq!(
            checked_read_length(MAX_READ_BYTES as u64),
            Some(MAX_READ_BYTES)
        );
        assert_eq!(checked_read_length((MAX_READ_BYTES + 1) as u64), None);
        assert_eq!(checked_read_length(u64::MAX), None);
    }

    #[test]
    fn write_request_cap_accepts_zero_and_the_exact_limit() {
        assert_eq!(checked_write_length(0), Some(0));
        assert_eq!(
            checked_write_length(MAX_WRITE_BYTES as u64),
            Some(MAX_WRITE_BYTES)
        );
        assert_eq!(checked_write_length((MAX_WRITE_BYTES + 1) as u64), None);
        assert_eq!(checked_write_length(u64::MAX), None);
    }

    #[test]
    fn directory_page_request_checks_bounds_and_multiplication() {
        assert_eq!(
            checked_directory_request(1, 0, size_of::<DirectoryEntry>()),
            Some((1, 0, size_of::<DirectoryEntry>()))
        );
        assert_eq!(
            checked_directory_request(
                MAX_DIRECTORY_ENTRIES as u64,
                MAX_DIRECTORY_SCAN_CURSOR as u64,
                size_of::<UnicodeLongDirectoryEntry>()
            ),
            Some((
                MAX_DIRECTORY_ENTRIES,
                MAX_DIRECTORY_SCAN_CURSOR,
                MAX_DIRECTORY_ENTRIES * size_of::<UnicodeLongDirectoryEntry>()
            ))
        );
        assert_eq!(
            checked_directory_request(0, 0, size_of::<DirectoryEntry>()),
            None
        );
        assert_eq!(
            checked_directory_request(
                (MAX_DIRECTORY_ENTRIES + 1) as u64,
                0,
                size_of::<DirectoryEntry>()
            ),
            None
        );
        assert_eq!(
            checked_directory_request(1, (MAX_DIRECTORY_SCAN_CURSOR + 1) as u64, 16),
            None
        );
        assert_eq!(checked_directory_request(1, 0, 0), None);
        assert_eq!(checked_directory_request(2, 0, usize::MAX), None);
    }

    #[test]
    fn shared_fat16_record_layouts_remain_stable() {
        assert_eq!(size_of::<DirectoryEntry>(), 16);
        assert_eq!(size_of::<LongDirectoryEntry>(), 276);
        assert_eq!(size_of::<UnicodeLongDirectoryEntry>(), 788);
    }

    #[test]
    fn unicode_directory_serialization_zeroes_padding_and_preserves_offsets() {
        let entry = UnicodeLongDirectoryEntry {
            name: [0x41; 766],
            short_name: *b"TEST    TXT",
            attributes: 0x20,
            size: 0x1234_5678,
            has_long_name: 1,
        };
        let mut output = [0xa5; size_of::<UnicodeLongDirectoryEntry>()];

        assert!(serialize_unicode_directory_entry(&entry, &mut output));
        assert_eq!(&output[..766], &entry.name);
        assert_eq!(&output[766..777], &entry.short_name);
        assert_eq!(output[777], 0x20);
        assert_eq!(&output[778..780], &[0, 0]);
        assert_eq!(&output[780..784], &[0x78, 0x56, 0x34, 0x12]);
        assert_eq!(output[784], 1);
        assert_eq!(&output[785..788], &[0, 0, 0]);
    }
}
