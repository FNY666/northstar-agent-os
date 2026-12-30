//! A bounded, allocation-free ELF64 little-endian x86_64 loader for ET_EXEC
//! and a strict, no-interpreter static-PIE ET_DYN profile.
//!
//! This module uses only `core` and is `no_std` compatible. It validates the
//! complete image before modifying frames, then populates only returned pages.

pub const PAGE_SIZE: usize = 4096;
pub const MAX_LOAD_SEGMENTS: usize = 4;
pub const MAX_ELF_PAGES: usize = 16;
pub const PF_R: u32 = 4;
pub const PF_W: u32 = 2;
pub const PF_X: u32 = 1;

const ELF_HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;
const PT_NULL: u32 = 0;
const PT_LOAD: u32 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_X86_64: u16 = 62;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u32 = 1;
const PAGE_MASK: u64 = (PAGE_SIZE as u64) - 1;

#[path = "elf_static_pie.rs"]
mod static_pie;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PageMapping {
    pub virtual_address: u64,
    pub flags: u32,
    pub frame_index: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoadedImage {
    pub entry: u64,
    pub segment_count: usize,
    pub page_count: usize,
    pub mappings: [PageMapping; MAX_ELF_PAGES],
}

/// Stable short rejection names. The variants themselves are also stable API
/// identifiers and can be formatted with `Debug`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TruncatedHeader,
    BadMagic,
    UnsupportedClass,
    UnsupportedEndian,
    BadIdentVersion,
    UnsupportedType,
    UnsupportedMachine,
    BadVersion,
    BadHeaderSize,
    BadProgramHeaderSize,
    ProgramHeaderTableOutOfBounds,
    UnknownProgramHeader,
    TooManyLoadSegments,
    InvalidSegment,
    FileRangeOutOfBounds,
    AddressOverflow,
    InvalidAlignment,
    MisalignedSegment,
    UnsupportedProgramFlags,
    MissingReadPermission,
    WriteExecute,
    WindowViolation,
    OverlappingPages,
    TooManyPages,
    EntryNotExecutable,
    TooManyProgramHeaders,
    MissingDynamicSegment,
    DuplicateDynamicSegment,
    InvalidDynamicSegment,
    UnsortedLoadSegments,
    UnsupportedDynamicTag,
    DuplicateDynamicTag,
    MissingRelocationMetadata,
    InvalidRelocationTable,
    TooManyRelocations,
    UnsupportedRelocation,
    RelocationTargetNotWritable,
    RelocationTargetOutOfRange,
    RelocationValueOutOfRange,
    DuplicateRelocationTarget,
    DuplicateRelroSegment,
    InvalidRelroSegment,
    RelroOutOfRange,
    RelroTargetNotWritable,
    RelroUnaligned,
}

impl Error {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TruncatedHeader => "TruncatedHeader",
            Self::BadMagic => "BadMagic",
            Self::UnsupportedClass => "UnsupportedClass",
            Self::UnsupportedEndian => "UnsupportedEndian",
            Self::BadIdentVersion => "BadIdentVersion",
            Self::UnsupportedType => "UnsupportedType",
            Self::UnsupportedMachine => "UnsupportedMachine",
            Self::BadVersion => "BadVersion",
            Self::BadHeaderSize => "BadHeaderSize",
            Self::BadProgramHeaderSize => "BadProgramHeaderSize",
            Self::ProgramHeaderTableOutOfBounds => "ProgramHeaderTableOutOfBounds",
            Self::UnknownProgramHeader => "UnknownProgramHeader",
            Self::TooManyLoadSegments => "TooManyLoadSegments",
            Self::InvalidSegment => "InvalidSegment",
            Self::FileRangeOutOfBounds => "FileRangeOutOfBounds",
            Self::AddressOverflow => "AddressOverflow",
            Self::InvalidAlignment => "InvalidAlignment",
            Self::MisalignedSegment => "MisalignedSegment",
            Self::UnsupportedProgramFlags => "UnsupportedProgramFlags",
            Self::MissingReadPermission => "MissingReadPermission",
            Self::WriteExecute => "WriteExecute",
            Self::WindowViolation => "WindowViolation",
            Self::OverlappingPages => "OverlappingPages",
            Self::TooManyPages => "TooManyPages",
            Self::EntryNotExecutable => "EntryNotExecutable",
            Self::TooManyProgramHeaders => "TooManyProgramHeaders",
            Self::MissingDynamicSegment => "MissingDynamicSegment",
            Self::DuplicateDynamicSegment => "DuplicateDynamicSegment",
            Self::InvalidDynamicSegment => "InvalidDynamicSegment",
            Self::UnsortedLoadSegments => "UnsortedLoadSegments",
            Self::UnsupportedDynamicTag => "UnsupportedDynamicTag",
            Self::DuplicateDynamicTag => "DuplicateDynamicTag",
            Self::MissingRelocationMetadata => "MissingRelocationMetadata",
            Self::InvalidRelocationTable => "InvalidRelocationTable",
            Self::TooManyRelocations => "TooManyRelocations",
            Self::UnsupportedRelocation => "UnsupportedRelocation",
            Self::RelocationTargetNotWritable => "RelocationTargetNotWritable",
            Self::RelocationTargetOutOfRange => "RelocationTargetOutOfRange",
            Self::RelocationValueOutOfRange => "RelocationValueOutOfRange",
            Self::DuplicateRelocationTarget => "DuplicateRelocationTarget",
            Self::DuplicateRelroSegment => "DuplicateRelroSegment",
            Self::InvalidRelroSegment => "InvalidRelroSegment",
            Self::RelroOutOfRange => "RelroOutOfRange",
            Self::RelroTargetNotWritable => "RelroTargetNotWritable",
            Self::RelroUnaligned => "RelroUnaligned",
        }
    }
}

#[derive(Clone, Copy)]
struct Segment {
    file_offset: usize,
    file_size: usize,
    virtual_address: u64,
    memory_end: u64,
    page_start: u64,
    page_end: u64,
    flags: u32,
}

const EMPTY_SEGMENT: Segment = Segment {
    file_offset: 0,
    file_size: 0,
    virtual_address: 0,
    memory_end: 0,
    page_start: 0,
    page_end: 0,
    flags: 0,
};

const EMPTY_MAPPING: PageMapping = PageMapping {
    virtual_address: 0,
    flags: 0,
    frame_index: 0,
};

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

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

/// Load a bounded ELF64 little-endian x86_64 `ET_EXEC` or supported static-PIE
/// `ET_DYN` image into caller-owned 4 KiB frames. The ET_DYN profile accepts at
/// most one `PT_DYNAMIC` and symbol-zero `R_X86_64_RELATIVE` RELA entries only.
/// Every mapped page must fit wholly within `[window_start, window_end)`;
/// `frames` is untouched if validation fails.
pub fn load(
    bytes: &[u8],
    window_start: u64,
    window_end: u64,
    frames: &mut [[u8; PAGE_SIZE]; MAX_ELF_PAGES],
) -> Result<LoadedImage, Error> {
    if bytes.len() < ELF_HEADER_SIZE {
        return Err(Error::TruncatedHeader);
    }
    if bytes[0..4] != [0x7f, b'E', b'L', b'F'] {
        return Err(Error::BadMagic);
    }
    if bytes[4] != ELFCLASS64 {
        return Err(Error::UnsupportedClass);
    }
    if bytes[5] != ELFDATA2LSB {
        return Err(Error::UnsupportedEndian);
    }
    if bytes[6] != 1 {
        return Err(Error::BadIdentVersion);
    }
    let image_type = read_u16(bytes, 16);
    if image_type != ET_EXEC && image_type != ET_DYN {
        return Err(Error::UnsupportedType);
    }
    if read_u16(bytes, 18) != EM_X86_64 {
        return Err(Error::UnsupportedMachine);
    }
    if read_u32(bytes, 20) != EV_CURRENT {
        return Err(Error::BadVersion);
    }
    if image_type == ET_DYN {
        return static_pie::load_static_pie(bytes, window_start, window_end, frames);
    }

    let header_size = read_u16(bytes, 52) as usize;
    if header_size < ELF_HEADER_SIZE || header_size > bytes.len() {
        return Err(Error::BadHeaderSize);
    }
    let ph_entry_size = read_u16(bytes, 54) as usize;
    if ph_entry_size < PROGRAM_HEADER_SIZE {
        return Err(Error::BadProgramHeaderSize);
    }
    let ph_count = read_u16(bytes, 56) as usize;
    let ph_offset_u64 = read_u64(bytes, 32);
    let ph_offset =
        usize::try_from(ph_offset_u64).map_err(|_| Error::ProgramHeaderTableOutOfBounds)?;
    let ph_table_size = ph_entry_size
        .checked_mul(ph_count)
        .ok_or(Error::ProgramHeaderTableOutOfBounds)?;
    let ph_table_end = ph_offset
        .checked_add(ph_table_size)
        .ok_or(Error::ProgramHeaderTableOutOfBounds)?;
    if ph_table_end > bytes.len() {
        return Err(Error::ProgramHeaderTableOutOfBounds);
    }

    let entry = read_u64(bytes, 24);
    let mut segments = [EMPTY_SEGMENT; MAX_LOAD_SEGMENTS];
    let mut segment_count = 0usize;
    let mut page_count = 0usize;

    for ph_index in 0..ph_count {
        let ph = ph_offset + ph_index * ph_entry_size;
        let kind = read_u32(bytes, ph);
        if kind == PT_NULL {
            continue;
        }
        if kind != PT_LOAD {
            return Err(Error::UnknownProgramHeader);
        }
        if segment_count == MAX_LOAD_SEGMENTS {
            return Err(Error::TooManyLoadSegments);
        }

        let flags = read_u32(bytes, ph + 4);
        let file_offset_u64 = read_u64(bytes, ph + 8);
        let virtual_address = read_u64(bytes, ph + 16);
        let file_size_u64 = read_u64(bytes, ph + 32);
        let memory_size = read_u64(bytes, ph + 40);
        let alignment = read_u64(bytes, ph + 48);

        if flags & !(PF_R | PF_W | PF_X) != 0 {
            return Err(Error::UnsupportedProgramFlags);
        }
        if file_size_u64 > memory_size {
            return Err(Error::InvalidSegment);
        }
        if flags & PF_R == 0 {
            return Err(Error::MissingReadPermission);
        }
        if flags & (PF_W | PF_X) == (PF_W | PF_X) {
            return Err(Error::WriteExecute);
        }
        if alignment > 1 {
            if !alignment.is_power_of_two() {
                return Err(Error::InvalidAlignment);
            }
            if file_offset_u64 % alignment != virtual_address % alignment {
                return Err(Error::MisalignedSegment);
            }
        }
        // File bytes are copied into freshly allocated destination frames below;
        // only the ELF p_align congruence is required for this loader. Requiring
        // page congruence here would reject compact, valid ELF file layouts.

        let file_end = file_offset_u64
            .checked_add(file_size_u64)
            .ok_or(Error::FileRangeOutOfBounds)?;
        if file_end > bytes.len() as u64 {
            return Err(Error::FileRangeOutOfBounds);
        }
        let file_offset =
            usize::try_from(file_offset_u64).map_err(|_| Error::FileRangeOutOfBounds)?;
        let file_size = usize::try_from(file_size_u64).map_err(|_| Error::FileRangeOutOfBounds)?;
        let memory_end = virtual_address
            .checked_add(memory_size)
            .ok_or(Error::AddressOverflow)?;

        let page_start = virtual_address & !PAGE_MASK;
        let page_end = if memory_size == 0 {
            page_start
        } else if memory_end & PAGE_MASK == 0 {
            memory_end
        } else {
            (memory_end & !PAGE_MASK)
                .checked_add(PAGE_SIZE as u64)
                .ok_or(Error::AddressOverflow)?
        };

        if page_end > page_start {
            if page_start < window_start || page_end > window_end {
                return Err(Error::WindowViolation);
            }
            let pages_u64 = (page_end - page_start) / PAGE_SIZE as u64;
            let pages = usize::try_from(pages_u64).map_err(|_| Error::TooManyPages)?;
            page_count = page_count.checked_add(pages).ok_or(Error::TooManyPages)?;
            if page_count > MAX_ELF_PAGES {
                return Err(Error::TooManyPages);
            }
            for prior in &segments[..segment_count] {
                if prior.page_end > prior.page_start
                    && page_start < prior.page_end
                    && prior.page_start < page_end
                {
                    return Err(Error::OverlappingPages);
                }
            }
        }

        segments[segment_count] = Segment {
            file_offset,
            file_size,
            virtual_address,
            memory_end,
            page_start,
            page_end,
            flags,
        };
        segment_count += 1;
    }

    let entry_is_file_backed_executable = segments[..segment_count].iter().any(|segment| {
        segment.flags & PF_X != 0
            && entry >= segment.virtual_address
            && entry
                < segment
                    .virtual_address
                    .saturating_add(segment.file_size as u64)
    });
    if !entry_is_file_backed_executable {
        return Err(Error::EntryNotExecutable);
    }

    // All checks are complete. Clear exactly the destination frames in use.
    for frame in &mut frames[..page_count] {
        frame.fill(0);
    }

    let mut mappings = [EMPTY_MAPPING; MAX_ELF_PAGES];
    let mut frame_index = 0usize;
    for segment in &segments[..segment_count] {
        if segment.page_end == segment.page_start {
            continue;
        }
        let pages = ((segment.page_end - segment.page_start) / PAGE_SIZE as u64) as usize;
        for page in 0..pages {
            mappings[frame_index] = PageMapping {
                virtual_address: segment.page_start + (page as u64) * PAGE_SIZE as u64,
                flags: segment.flags,
                frame_index,
            };
            frame_index += 1;
        }

        let mut copied = 0usize;
        while copied < segment.file_size {
            let virtual_position = segment.virtual_address + copied as u64;
            let page_number = ((virtual_position - segment.page_start) / PAGE_SIZE as u64) as usize;
            let page_offset = (virtual_position as usize) & (PAGE_SIZE - 1);
            let amount = core::cmp::min(PAGE_SIZE - page_offset, segment.file_size - copied);
            let destination_frame = frame_index - pages + page_number;
            let source_start = segment.file_offset + copied;
            let source_end = source_start + amount;
            frames[destination_frame][page_offset..page_offset + amount]
                .copy_from_slice(&bytes[source_start..source_end]);
            copied += amount;
        }
        // Keep the checked end available as an invariant and prevent accidental
        // changes that would silently discard the segment's computed extent.
        debug_assert!(segment.memory_end >= segment.virtual_address);
    }

    Ok(LoadedImage {
        entry,
        segment_count,
        page_count,
        mappings,
    })
}
