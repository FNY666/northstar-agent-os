//! Strict, allocation-free static-PIE (ELF64 ET_DYN) loader profile.
//!
//! This accepts only bounded PT_LOAD/PT_DYNAMIC images with a small DT_RELA
//! table containing symbol-zero R_X86_64_RELATIVE entries. All metadata,
//! ranges, target permissions, and results are validated before caller frames
//! are touched.

use super::*;

const PT_DYNAMIC: u32 = 2;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const MAX_PROGRAM_HEADERS: usize = 64;
const MAX_DYNAMIC_ENTRIES: usize = 32;
const MAX_RELA_ENTRIES: usize = 64;
const DYNAMIC_ENTRY_SIZE: usize = 16;
const RELA_ENTRY_SIZE: usize = 24;
const R_X86_64_RELATIVE: u32 = 8;
const DT_NULL: u64 = 0;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const DT_RELACOUNT: u64 = 0x6fff_fff9;

#[derive(Clone, Copy)]
struct PieSegment {
    file_offset: usize,
    file_size: usize,
    alignment: u64,
    linked_address: u64,
    linked_memory_end: u64,
    linked_page_start: u64,
    linked_page_end: u64,
    loaded_address: u64,
    loaded_memory_end: u64,
    loaded_page_start: u64,
    loaded_page_end: u64,
    flags: u32,
}

const EMPTY_SEGMENT: PieSegment = PieSegment {
    file_offset: 0,
    file_size: 0,
    alignment: 0,
    linked_address: 0,
    linked_memory_end: 0,
    linked_page_start: 0,
    linked_page_end: 0,
    loaded_address: 0,
    loaded_memory_end: 0,
    loaded_page_start: 0,
    loaded_page_end: 0,
    flags: 0,
};

#[derive(Clone, Copy)]
struct DynamicSegment {
    file_offset: u64,
    virtual_address: u64,
    file_size: u64,
    memory_size: u64,
}

#[derive(Clone, Copy)]
struct RelroSegment {
    file_offset: u64,
    virtual_address: u64,
    file_size: u64,
    memory_end: u64,
}

#[derive(Clone, Copy)]
struct Relocation {
    segment_index: usize,
    target_page_offset: usize,
    value: u64,
}

const EMPTY_RELOCATION: Relocation = Relocation {
    segment_index: 0,
    target_page_offset: 0,
    value: 0,
};

fn aligned_window_start(window_start: u64) -> Result<u64, Error> {
    if window_start & PAGE_MASK == 0 {
        Ok(window_start)
    } else {
        (window_start & !PAGE_MASK)
            .checked_add(PAGE_SIZE as u64)
            .ok_or(Error::AddressOverflow)
    }
}

fn parse_load_segment(
    bytes: &[u8],
    ph: usize,
    previous_page_start: Option<u64>,
) -> Result<PieSegment, Error> {
    let flags = read_u32(bytes, ph + 4);
    let file_offset_u64 = read_u64(bytes, ph + 8);
    let linked_address = read_u64(bytes, ph + 16);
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
        if file_offset_u64 % alignment != linked_address % alignment {
            return Err(Error::MisalignedSegment);
        }
    }

    let file_end = file_offset_u64
        .checked_add(file_size_u64)
        .ok_or(Error::FileRangeOutOfBounds)?;
    if file_end > bytes.len() as u64 {
        return Err(Error::FileRangeOutOfBounds);
    }
    let file_offset = usize::try_from(file_offset_u64).map_err(|_| Error::FileRangeOutOfBounds)?;
    let file_size = usize::try_from(file_size_u64).map_err(|_| Error::FileRangeOutOfBounds)?;
    let linked_memory_end = linked_address
        .checked_add(memory_size)
        .ok_or(Error::AddressOverflow)?;
    let linked_page_start = linked_address & !PAGE_MASK;
    let linked_page_end = if memory_size == 0 {
        linked_page_start
    } else {
        linked_memory_end
            .checked_add(PAGE_MASK)
            .ok_or(Error::AddressOverflow)?
            & !PAGE_MASK
    };

    if let Some(previous) = previous_page_start {
        if linked_page_start < previous {
            return Err(Error::UnsortedLoadSegments);
        }
    }
    Ok(PieSegment {
        file_offset,
        file_size,
        alignment,
        linked_address,
        linked_memory_end,
        linked_page_start,
        linked_page_end,
        loaded_address: 0,
        loaded_memory_end: 0,
        loaded_page_start: 0,
        loaded_page_end: 0,
        flags,
    })
}

fn file_offset_for_virtual_range(
    segments: &[PieSegment],
    segment_count: usize,
    address: u64,
    size: u64,
) -> Result<usize, Error> {
    let end = address.checked_add(size).ok_or(Error::AddressOverflow)?;
    for segment in &segments[..segment_count] {
        let file_end = segment
            .linked_address
            .checked_add(segment.file_size as u64)
            .ok_or(Error::AddressOverflow)?;
        if address >= segment.linked_address && end <= file_end {
            let displacement = address - segment.linked_address;
            let displacement =
                usize::try_from(displacement).map_err(|_| Error::FileRangeOutOfBounds)?;
            return segment
                .file_offset
                .checked_add(displacement)
                .ok_or(Error::FileRangeOutOfBounds);
        }
    }
    Err(Error::InvalidDynamicSegment)
}

fn target_segment_for_relocation(
    segments: &[PieSegment],
    segment_count: usize,
    target: u64,
) -> Result<usize, Error> {
    let target_end = target.checked_add(8).ok_or(Error::AddressOverflow)?;
    for (index, segment) in segments[..segment_count].iter().enumerate() {
        if target >= segment.linked_address && target_end <= segment.linked_memory_end {
            if segment.flags & PF_W == 0 || segment.flags & PF_X != 0 {
                return Err(Error::RelocationTargetNotWritable);
            }
            return Ok(index);
        }
    }
    Err(Error::RelocationTargetOutOfRange)
}

fn value_is_mapped(segments: &[PieSegment], segment_count: usize, value: u64) -> bool {
    segments[..segment_count].iter().any(|segment| {
        segment.loaded_page_end > segment.loaded_page_start
            && value >= segment.loaded_address
            && value < segment.loaded_memory_end
    })
}

fn parse_dynamic_table(
    bytes: &[u8],
    dynamic: DynamicSegment,
) -> Result<(u64, u64, u64, Option<u64>), Error> {
    if dynamic.file_size == 0
        || dynamic.file_size > (MAX_DYNAMIC_ENTRIES * DYNAMIC_ENTRY_SIZE) as u64
        || dynamic.file_size % DYNAMIC_ENTRY_SIZE as u64 != 0
        || dynamic.file_size > dynamic.memory_size
    {
        return Err(Error::InvalidDynamicSegment);
    }
    let dynamic_end = dynamic
        .file_offset
        .checked_add(dynamic.file_size)
        .ok_or(Error::InvalidDynamicSegment)?;
    if dynamic_end > bytes.len() as u64 {
        return Err(Error::InvalidDynamicSegment);
    }

    let count = (dynamic.file_size as usize) / DYNAMIC_ENTRY_SIZE;
    let start = usize::try_from(dynamic.file_offset).map_err(|_| Error::InvalidDynamicSegment)?;
    let mut rela_address = None;
    let mut rela_size = None;
    let mut rela_entry_size = None;
    let mut rela_count = None;
    let mut saw_null = false;

    for index in 0..count {
        let entry = start + index * DYNAMIC_ENTRY_SIZE;
        let tag = read_u64(bytes, entry);
        let value = read_u64(bytes, entry + 8);
        if saw_null {
            if tag != DT_NULL || value != 0 {
                return Err(Error::InvalidDynamicSegment);
            }
            continue;
        }
        match tag {
            DT_NULL => {
                if value != 0 {
                    return Err(Error::InvalidDynamicSegment);
                }
                saw_null = true;
            }
            DT_RELA => {
                if rela_address.replace(value).is_some() {
                    return Err(Error::DuplicateDynamicTag);
                }
            }
            DT_RELASZ => {
                if rela_size.replace(value).is_some() {
                    return Err(Error::DuplicateDynamicTag);
                }
            }
            DT_RELAENT => {
                if rela_entry_size.replace(value).is_some() {
                    return Err(Error::DuplicateDynamicTag);
                }
            }
            DT_RELACOUNT => {
                if rela_count.replace(value).is_some() {
                    return Err(Error::DuplicateDynamicTag);
                }
            }
            _ => return Err(Error::UnsupportedDynamicTag),
        }
    }
    if !saw_null {
        return Err(Error::InvalidDynamicSegment);
    }
    let rela_address = rela_address.ok_or(Error::MissingRelocationMetadata)?;
    let rela_size = rela_size.ok_or(Error::MissingRelocationMetadata)?;
    let rela_entry_size = rela_entry_size.ok_or(Error::MissingRelocationMetadata)?;
    if rela_entry_size != RELA_ENTRY_SIZE as u64 {
        return Err(Error::InvalidRelocationTable);
    }
    Ok((rela_address, rela_size, rela_entry_size, rela_count))
}

pub(super) fn load_static_pie(
    bytes: &[u8],
    window_start: u64,
    window_end: u64,
    frames: &mut [[u8; PAGE_SIZE]; MAX_ELF_PAGES],
) -> Result<LoadedImage, Error> {
    let header_size = read_u16(bytes, 52) as usize;
    if header_size < ELF_HEADER_SIZE || header_size > bytes.len() {
        return Err(Error::BadHeaderSize);
    }
    let ph_entry_size = read_u16(bytes, 54) as usize;
    if ph_entry_size < PROGRAM_HEADER_SIZE {
        return Err(Error::BadProgramHeaderSize);
    }
    let ph_count = read_u16(bytes, 56) as usize;
    if ph_count > MAX_PROGRAM_HEADERS {
        return Err(Error::TooManyProgramHeaders);
    }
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
    let mut previous_page_start = None;
    let mut dynamic = None;
    let mut relro = None;

    for ph_index in 0..ph_count {
        let ph = ph_offset + ph_index * ph_entry_size;
        match read_u32(bytes, ph) {
            PT_NULL => {}
            PT_LOAD => {
                if segment_count == MAX_LOAD_SEGMENTS {
                    return Err(Error::TooManyLoadSegments);
                }
                let segment = parse_load_segment(bytes, ph, previous_page_start)?;
                for prior in &segments[..segment_count] {
                    if segment.linked_page_end > segment.linked_page_start
                        && prior.linked_page_end > prior.linked_page_start
                        && segment.linked_page_start < prior.linked_page_end
                        && prior.linked_page_start < segment.linked_page_end
                    {
                        return Err(Error::OverlappingPages);
                    }
                }
                previous_page_start = Some(segment.linked_page_start);
                segments[segment_count] = segment;
                segment_count += 1;
            }
            PT_DYNAMIC => {
                if dynamic.is_some() {
                    return Err(Error::DuplicateDynamicSegment);
                }
                let file_offset = read_u64(bytes, ph + 8);
                let virtual_address = read_u64(bytes, ph + 16);
                let file_size = read_u64(bytes, ph + 32);
                let memory_size = read_u64(bytes, ph + 40);
                if file_size > memory_size
                    || file_offset
                        .checked_add(file_size)
                        .map_or(true, |end| end > bytes.len() as u64)
                    || virtual_address.checked_add(memory_size).is_none()
                {
                    return Err(Error::InvalidDynamicSegment);
                }
                dynamic = Some(DynamicSegment {
                    file_offset,
                    virtual_address,
                    file_size,
                    memory_size,
                });
            }
            PT_GNU_RELRO => {
                if relro.is_some() {
                    return Err(Error::DuplicateRelroSegment);
                }
                let file_offset = read_u64(bytes, ph + 8);
                let virtual_address = read_u64(bytes, ph + 16);
                let file_size = read_u64(bytes, ph + 32);
                let memory_size = read_u64(bytes, ph + 40);
                if memory_size == 0 || file_size > memory_size {
                    return Err(Error::InvalidRelroSegment);
                }
                if file_offset
                    .checked_add(file_size)
                    .map_or(true, |end| end > bytes.len() as u64)
                {
                    return Err(Error::InvalidRelroSegment);
                }
                let memory_end = virtual_address
                    .checked_add(memory_size)
                    .ok_or(Error::InvalidRelroSegment)?;
                relro = Some(RelroSegment {
                    file_offset,
                    virtual_address,
                    file_size,
                    memory_end,
                });
            }
            _ => return Err(Error::UnknownProgramHeader),
        }
    }
    if segment_count == 0 {
        return Err(Error::EntryNotExecutable);
    }
    let dynamic = dynamic.ok_or(Error::MissingDynamicSegment)?;

    let first_page = segments[..segment_count]
        .iter()
        .filter(|segment| segment.linked_page_end > segment.linked_page_start)
        .map(|segment| segment.linked_page_start)
        .min()
        .ok_or(Error::EntryNotExecutable)?;
    let loaded_start = aligned_window_start(window_start)?;
    if loaded_start > window_end {
        return Err(Error::WindowViolation);
    }
    let load_alignment = segments[..segment_count]
        .iter()
        .map(|segment| core::cmp::max(segment.alignment, PAGE_SIZE as u64))
        .max()
        .ok_or(Error::InvalidAlignment)?;
    let minimum_bias = loaded_start
        .checked_sub(first_page)
        .ok_or(Error::WindowViolation)?;
    let remainder = minimum_bias % load_alignment;
    let load_bias = if remainder == 0 {
        minimum_bias
    } else {
        minimum_bias
            .checked_add(load_alignment - remainder)
            .ok_or(Error::AddressOverflow)?
    };
    if load_bias & PAGE_MASK != 0 {
        return Err(Error::InvalidAlignment);
    }
    let selected_start = first_page
        .checked_add(load_bias)
        .ok_or(Error::AddressOverflow)?;
    if selected_start > window_end {
        return Err(Error::WindowViolation);
    }

    let mut page_count = 0usize;
    for segment in &mut segments[..segment_count] {
        segment.loaded_address = segment
            .linked_address
            .checked_add(load_bias)
            .ok_or(Error::AddressOverflow)?;
        segment.loaded_memory_end = segment
            .linked_memory_end
            .checked_add(load_bias)
            .ok_or(Error::AddressOverflow)?;
        segment.loaded_page_start = segment
            .linked_page_start
            .checked_add(load_bias)
            .ok_or(Error::AddressOverflow)?;
        segment.loaded_page_end = segment
            .linked_page_end
            .checked_add(load_bias)
            .ok_or(Error::AddressOverflow)?;
        if segment.loaded_page_end > segment.loaded_page_start {
            if segment.loaded_page_start < window_start || segment.loaded_page_end > window_end {
                return Err(Error::WindowViolation);
            }
            let pages = usize::try_from(
                (segment.loaded_page_end - segment.loaded_page_start) / PAGE_SIZE as u64,
            )
            .map_err(|_| Error::TooManyPages)?;
            page_count = page_count.checked_add(pages).ok_or(Error::TooManyPages)?;
            if page_count > MAX_ELF_PAGES {
                return Err(Error::TooManyPages);
            }
        }
    }

    let relro_range = if let Some(relro) = relro {
        if relro.virtual_address & PAGE_MASK != 0 || relro.memory_end & PAGE_MASK != 0 {
            return Err(Error::RelroUnaligned);
        }
        let segment = segments[..segment_count]
            .iter()
            .find(|segment| {
                relro.virtual_address >= segment.linked_address
                    && relro.memory_end <= segment.linked_memory_end
            })
            .ok_or(Error::RelroOutOfRange)?;
        if segment.flags & PF_W == 0 || segment.flags & PF_X != 0 {
            return Err(Error::RelroTargetNotWritable);
        }
        if relro.file_size > 0 {
            let displacement = relro
                .virtual_address
                .checked_sub(segment.linked_address)
                .ok_or(Error::RelroOutOfRange)?;
            let expected_file_offset = (segment.file_offset as u64)
                .checked_add(displacement)
                .ok_or(Error::RelroOutOfRange)?;
            let segment_file_end = segment
                .linked_address
                .checked_add(segment.file_size as u64)
                .ok_or(Error::RelroOutOfRange)?;
            let relro_file_end = relro
                .virtual_address
                .checked_add(relro.file_size)
                .ok_or(Error::RelroOutOfRange)?;
            if relro.file_offset != expected_file_offset || relro_file_end > segment_file_end {
                return Err(Error::RelroOutOfRange);
            }
        }
        let loaded_start = relro
            .virtual_address
            .checked_add(load_bias)
            .ok_or(Error::AddressOverflow)?;
        let loaded_end = relro
            .memory_end
            .checked_add(load_bias)
            .ok_or(Error::AddressOverflow)?;
        if loaded_end <= loaded_start
            || loaded_start < segment.loaded_page_start
            || loaded_end > segment.loaded_page_end
        {
            return Err(Error::RelroOutOfRange);
        }
        Some((loaded_start, loaded_end))
    } else {
        None
    };

    let dynamic_memory_end = dynamic
        .virtual_address
        .checked_add(dynamic.memory_size)
        .ok_or(Error::InvalidDynamicSegment)?;
    if !segments[..segment_count].iter().any(|segment| {
        dynamic.virtual_address >= segment.linked_address
            && dynamic_memory_end <= segment.linked_memory_end
    }) {
        return Err(Error::InvalidDynamicSegment);
    }
    let dynamic_file_offset = file_offset_for_virtual_range(
        &segments,
        segment_count,
        dynamic.virtual_address,
        dynamic.file_size,
    )?;
    if dynamic_file_offset as u64 != dynamic.file_offset {
        return Err(Error::InvalidDynamicSegment);
    }

    let (rela_address, rela_size, rela_entry_size, expected_rela_count) =
        parse_dynamic_table(bytes, dynamic)?;
    if rela_size % rela_entry_size != 0 {
        return Err(Error::InvalidRelocationTable);
    }
    let rela_count_u64 = rela_size / rela_entry_size;
    let rela_count = usize::try_from(rela_count_u64).map_err(|_| Error::TooManyRelocations)?;
    if rela_count > MAX_RELA_ENTRIES {
        return Err(Error::TooManyRelocations);
    }
    if expected_rela_count.map_or(false, |expected| expected != rela_count_u64) {
        return Err(Error::InvalidRelocationTable);
    }
    if rela_count > 0 && rela_address & 7 != 0 {
        return Err(Error::InvalidRelocationTable);
    }
    let rela_file_offset = if rela_count == 0 {
        if rela_address != 0 {
            return Err(Error::InvalidRelocationTable);
        }
        0
    } else {
        file_offset_for_virtual_range(&segments, segment_count, rela_address, rela_size)?
    };

    let mut relocations = [EMPTY_RELOCATION; MAX_RELA_ENTRIES];
    for index in 0..rela_count {
        let at = rela_file_offset
            .checked_add(index * RELA_ENTRY_SIZE)
            .ok_or(Error::InvalidRelocationTable)?;
        let r_offset = read_u64(bytes, at);
        let r_info = read_u64(bytes, at + 8);
        let addend = read_u64(bytes, at + 16) as i64;
        let relocation_type = r_info as u32;
        let symbol_index = (r_info >> 32) as u32;
        if relocation_type != R_X86_64_RELATIVE || symbol_index != 0 {
            return Err(Error::UnsupportedRelocation);
        }
        let target_segment_index =
            target_segment_for_relocation(&segments, segment_count, r_offset)?;
        let relocation_end = r_offset.checked_add(8).ok_or(Error::AddressOverflow)?;
        for previous in &relocations[..index] {
            let previous_segment = &segments[previous.segment_index];
            let previous_address = previous_segment
                .linked_page_start
                .checked_add(previous.target_page_offset as u64)
                .ok_or(Error::AddressOverflow)?;
            let previous_end = previous_address
                .checked_add(8)
                .ok_or(Error::AddressOverflow)?;
            if r_offset < previous_end && previous_address < relocation_end {
                return Err(Error::DuplicateRelocationTarget);
            }
        }
        let target = r_offset
            .checked_add(load_bias)
            .ok_or(Error::AddressOverflow)?;
        let value = load_bias
            .checked_add_signed(addend)
            .ok_or(Error::AddressOverflow)?;
        if !value_is_mapped(&segments, segment_count, value) {
            return Err(Error::RelocationValueOutOfRange);
        }
        let target_segment = &segments[target_segment_index];
        let target_page_offset = usize::try_from(target - target_segment.loaded_page_start)
            .map_err(|_| Error::RelocationTargetOutOfRange)?;
        relocations[index] = Relocation {
            segment_index: target_segment_index,
            target_page_offset,
            value,
        };
    }

    let loaded_entry = entry.checked_add(load_bias).ok_or(Error::AddressOverflow)?;
    let entry_is_file_backed_executable = segments[..segment_count].iter().any(|segment| {
        let file_end = segment
            .loaded_address
            .saturating_add(segment.file_size as u64);
        segment.flags & PF_X != 0
            && loaded_entry >= segment.loaded_address
            && loaded_entry < file_end
    });
    if !entry_is_file_backed_executable {
        return Err(Error::EntryNotExecutable);
    }

    // Validation is complete. No error path below can be triggered by image data.
    let mut mappings = [EMPTY_MAPPING; MAX_ELF_PAGES];
    let mut segment_frame_start = [0usize; MAX_LOAD_SEGMENTS];
    let mut frame_index = 0usize;
    for (segment_index, segment) in segments[..segment_count].iter().enumerate() {
        segment_frame_start[segment_index] = frame_index;
        if segment.loaded_page_end == segment.loaded_page_start {
            continue;
        }
        let pages =
            ((segment.loaded_page_end - segment.loaded_page_start) / PAGE_SIZE as u64) as usize;
        for page in 0..pages {
            let virtual_address = segment.loaded_page_start + (page as u64) * PAGE_SIZE as u64;
            let flags = match relro_range {
                Some((start, end)) if virtual_address >= start && virtual_address < end => {
                    segment.flags & !PF_W
                }
                _ => segment.flags,
            };
            mappings[frame_index] = PageMapping {
                virtual_address,
                flags,
                frame_index,
            };
            frame_index += 1;
        }
    }
    debug_assert_eq!(frame_index, page_count);

    for frame in &mut frames[..page_count] {
        frame.fill(0);
    }
    for (segment_index, segment) in segments[..segment_count].iter().enumerate() {
        let pages =
            ((segment.loaded_page_end - segment.loaded_page_start) / PAGE_SIZE as u64) as usize;
        let mut copied = 0usize;
        while copied < segment.file_size {
            let virtual_position = segment.loaded_address + copied as u64;
            let page_number =
                ((virtual_position - segment.loaded_page_start) / PAGE_SIZE as u64) as usize;
            let page_offset = (virtual_position as usize) & (PAGE_SIZE - 1);
            let amount = core::cmp::min(PAGE_SIZE - page_offset, segment.file_size - copied);
            let destination_frame = segment_frame_start[segment_index] + page_number;
            let source_start = segment.file_offset + copied;
            let source_end = source_start + amount;
            frames[destination_frame][page_offset..page_offset + amount]
                .copy_from_slice(&bytes[source_start..source_end]);
            copied += amount;
        }
        debug_assert!(pages == 0 || segment.loaded_memory_end >= segment.loaded_address);
    }

    for relocation in &relocations[..rela_count] {
        let value = relocation.value.to_le_bytes();
        for (byte_index, byte) in value.iter().enumerate() {
            let position = relocation.target_page_offset + byte_index;
            let target_frame = segment_frame_start[relocation.segment_index] + position / PAGE_SIZE;
            let target_offset = position & (PAGE_SIZE - 1);
            frames[target_frame][target_offset] = *byte;
        }
    }

    Ok(LoadedImage {
        entry: loaded_entry,
        segment_count,
        page_count,
        mappings,
    })
}
