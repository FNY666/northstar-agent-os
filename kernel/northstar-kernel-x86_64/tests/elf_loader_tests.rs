#![allow(unused_attributes)]

#[path = "../src/elf_loader.rs"]
mod elf_loader;

use elf_loader::{load, Error, PageMapping, MAX_ELF_PAGES, PAGE_SIZE, PF_R, PF_W, PF_X};

const ELF_HEADER: usize = 64;
const PHDR_SIZE: usize = 56;
const PHDR_OFFSET: usize = ELF_HEADER;
const DATA_OFFSET: usize = 0x100;
const BASE: u64 = 0x400000;

#[derive(Clone, Copy)]
struct Phdr {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn elf(phdrs: &[Phdr], entry: u64, file_len: usize) -> Vec<u8> {
    let table_end = PHDR_OFFSET + phdrs.len() * PHDR_SIZE;
    let mut bytes = vec![0u8; file_len.max(table_end).max(ELF_HEADER)];
    bytes[0..4].copy_from_slice(b"\x7fELF");
    bytes[4] = 2; // ELFCLASS64
    bytes[5] = 1; // ELFDATA2LSB
    bytes[6] = 1; // EV_CURRENT
    put_u16(&mut bytes, 16, 2); // ET_EXEC
    put_u16(&mut bytes, 18, 62); // EM_X86_64
    put_u32(&mut bytes, 20, 1);
    put_u64(&mut bytes, 24, entry);
    put_u64(&mut bytes, 32, PHDR_OFFSET as u64);
    put_u16(&mut bytes, 52, ELF_HEADER as u16);
    put_u16(&mut bytes, 54, PHDR_SIZE as u16);
    put_u16(&mut bytes, 56, phdrs.len() as u16);
    for (index, phdr) in phdrs.iter().enumerate() {
        let at = PHDR_OFFSET + index * PHDR_SIZE;
        put_u32(&mut bytes, at, phdr.kind);
        put_u32(&mut bytes, at + 4, phdr.flags);
        put_u64(&mut bytes, at + 8, phdr.offset);
        put_u64(&mut bytes, at + 16, phdr.vaddr);
        put_u64(&mut bytes, at + 24, phdr.vaddr);
        put_u64(&mut bytes, at + 32, phdr.filesz);
        put_u64(&mut bytes, at + 40, phdr.memsz);
        put_u64(&mut bytes, at + 48, phdr.align);
    }
    bytes
}

fn segment(flags: u32, vaddr: u64, offset: u64, filesz: u64, memsz: u64) -> Phdr {
    Phdr {
        kind: 1,
        flags,
        offset,
        vaddr,
        filesz,
        memsz,
        align: PAGE_SIZE as u64,
    }
}

fn fresh_frames() -> [[u8; PAGE_SIZE]; MAX_ELF_PAGES] {
    [[0xA5; PAGE_SIZE]; MAX_ELF_PAGES]
}

fn expect_error(bytes: &[u8], expected: Error, window: (u64, u64)) {
    let mut frames = fresh_frames();
    let result = load(bytes, window.0, window.1, &mut frames);
    assert_eq!(result, Err(expected), "got {:?}", result);
    assert!(!expected.as_str().is_empty());
}

#[test]
fn loads_a_valid_single_segment_and_preserves_page_flags() {
    let mut bytes = elf(
        &[segment(PF_R | PF_X, BASE + 0x100, DATA_OFFSET as u64, 4, 4)],
        BASE + 0x100,
        DATA_OFFSET + 4,
    );
    bytes[DATA_OFFSET..DATA_OFFSET + 4].copy_from_slice(b"CODE");
    let mut frames = fresh_frames();
    let loaded = load(&bytes, BASE, BASE + 0x4000, &mut frames).unwrap();

    assert_eq!(loaded.entry, BASE + 0x100);
    assert_eq!(loaded.segment_count, 1);
    assert_eq!(loaded.page_count, 1);
    assert_eq!(
        loaded.mappings[0],
        PageMapping {
            virtual_address: BASE,
            flags: PF_R | PF_X,
            frame_index: 0,
        }
    );
    assert_eq!(&frames[0][0x100..0x104], b"CODE");
    assert!(frames[0][..0x100].iter().all(|&byte| byte == 0));
    assert!(frames[0][0x104..].iter().all(|&byte| byte == 0));
    assert_eq!(frames[1][0], 0xA5, "unused frames must not be modified");
}

#[test]
fn loads_compact_file_offsets_into_page_aligned_virtual_memory() {
    let mut code = segment(PF_R | PF_X, BASE, 0x200, 4, 4);
    code.align = 0x200;
    let mut bytes = elf(&[code], BASE, 0x204);
    bytes[0x200..0x204].copy_from_slice(b"CODE");

    let mut frames = fresh_frames();
    let loaded = load(&bytes, BASE, BASE + 0x4000, &mut frames).unwrap();
    assert_eq!(loaded.entry, BASE);
    assert_eq!(loaded.page_count, 1);
    assert_eq!(&frames[0][..4], b"CODE");
    assert!(frames[0][4..].iter().all(|&byte| byte == 0));
}

#[test]
fn rejects_compact_file_offsets_that_violate_p_align() {
    let mut code = segment(PF_R | PF_X, BASE, 0x201, 1, 1);
    code.align = 0x200;
    let bytes = elf(&[code], BASE, 0x202);
    expect_error(&bytes, Error::MisalignedSegment, (BASE, BASE + 0x4000));
}

#[test]
fn preserves_distinct_rx_read_only_and_rw_load_segment_flags() {
    let mut bytes = elf(
        &[
            segment(PF_R | PF_X, BASE + 0x100, 0x100, 4, 4),
            segment(PF_R, BASE + PAGE_SIZE as u64 + 0x200, 0x1200, 4, 4),
            segment(
                PF_R | PF_W,
                BASE + 2 * PAGE_SIZE as u64 + 0x300,
                0x2300,
                4,
                4,
            ),
        ],
        BASE + 0x100,
        0x2304,
    );
    bytes[0x100..0x104].copy_from_slice(b"CODE");
    bytes[0x1200..0x1204].copy_from_slice(b"READ");
    bytes[0x2300..0x2304].copy_from_slice(b"DATA");

    let mut frames = fresh_frames();
    let loaded = load(&bytes, BASE, BASE + 0x4000, &mut frames).unwrap();
    assert_eq!(loaded.page_count, 3);
    assert_eq!(
        loaded.mappings[..3]
            .iter()
            .map(|mapping| mapping.flags)
            .collect::<Vec<_>>(),
        [PF_R | PF_X, PF_R, PF_R | PF_W]
    );
    assert_eq!(&frames[0][0x100..0x104], b"CODE");
    assert_eq!(&frames[1][0x200..0x204], b"READ");
    assert_eq!(&frames[2][0x300..0x304], b"DATA");
}

#[test]
fn maps_cross_page_segment_and_zero_fills_bss_and_unused_bytes() {
    let filesz = 4500usize;
    let memsz = 6000usize;
    let mut bytes = elf(
        &[segment(
            PF_R | PF_X,
            BASE + 0x100,
            DATA_OFFSET as u64,
            filesz as u64,
            memsz as u64,
        )],
        BASE + 0x100,
        DATA_OFFSET + filesz,
    );
    for (i, byte) in bytes[DATA_OFFSET..DATA_OFFSET + filesz]
        .iter_mut()
        .enumerate()
    {
        *byte = (i % 251) as u8;
    }
    let mut frames = fresh_frames();
    let loaded = load(&bytes, BASE, BASE + 0x4000, &mut frames).unwrap();
    assert_eq!(loaded.page_count, 2);
    assert_eq!(loaded.mappings[0].flags, PF_R | PF_X);
    assert_eq!(loaded.mappings[1].virtual_address, BASE + PAGE_SIZE as u64);

    for i in 0..filesz {
        let virtual_offset = 0x100 + i;
        let frame = virtual_offset / PAGE_SIZE;
        let page_offset = virtual_offset % PAGE_SIZE;
        assert_eq!(frames[frame][page_offset], (i % 251) as u8);
    }
    let bss_start = 0x100 + filesz;
    let bss_end = 0x100 + memsz;
    for virtual_offset in bss_start..bss_end {
        assert_eq!(
            frames[virtual_offset / PAGE_SIZE][virtual_offset % PAGE_SIZE],
            0
        );
    }
    assert_eq!(frames[1][bss_end - PAGE_SIZE], 0);
}

#[test]
fn rejects_bad_magic() {
    let mut bytes = elf(
        &[segment(PF_R | PF_X, BASE + 0x100, DATA_OFFSET as u64, 1, 1)],
        BASE + 0x100,
        DATA_OFFSET + 1,
    );
    bytes[0] = 0;
    expect_error(&bytes, Error::BadMagic, (BASE, BASE + 0x4000));
}

#[test]
fn rejects_file_range_past_end_of_file() {
    let bytes = elf(
        &[segment(PF_R | PF_X, BASE + 0x800, 0x800, 0x100, 0x100)],
        BASE + 0x800,
        0x850,
    );
    expect_error(&bytes, Error::FileRangeOutOfBounds, (BASE, BASE + 0x4000));
}

#[test]
fn rejects_virtual_pages_outside_window() {
    let bytes = elf(
        &[segment(PF_R | PF_X, BASE + 0x100, DATA_OFFSET as u64, 1, 1)],
        BASE + 0x100,
        DATA_OFFSET + 1,
    );
    expect_error(&bytes, Error::WindowViolation, (BASE + 1, BASE + 0x4000));
}

#[test]
fn rejects_write_and_execute_permissions() {
    let bytes = elf(
        &[segment(
            PF_R | PF_W | PF_X,
            BASE + 0x100,
            DATA_OFFSET as u64,
            1,
            1,
        )],
        BASE + 0x100,
        DATA_OFFSET + 1,
    );
    expect_error(&bytes, Error::WriteExecute, (BASE, BASE + 0x4000));
}

#[test]
fn rejects_entry_outside_executable_file_backed_range() {
    let bytes = elf(
        &[segment(PF_R | PF_W, BASE + 0x100, DATA_OFFSET as u64, 1, 8)],
        BASE + 0x100,
        DATA_OFFSET + 1,
    );
    expect_error(&bytes, Error::EntryNotExecutable, (BASE, BASE + 0x4000));
}

#[test]
fn rejects_unknown_load_permission_bits() {
    let bytes = elf(
        &[segment(
            PF_R | PF_X | 8,
            BASE + 0x100,
            DATA_OFFSET as u64,
            1,
            1,
        )],
        BASE + 0x100,
        DATA_OFFSET + 1,
    );
    expect_error(
        &bytes,
        Error::UnsupportedProgramFlags,
        (BASE, BASE + 0x4000),
    );
}

#[test]
fn rejects_unknown_non_null_program_header() {
    let unknown = Phdr {
        kind: 4, // PT_NOTE
        flags: 0,
        offset: 0,
        vaddr: 0,
        filesz: 0,
        memsz: 0,
        align: 0,
    };
    let bytes = elf(&[unknown], BASE, ELF_HEADER + PHDR_SIZE);
    expect_error(&bytes, Error::UnknownProgramHeader, (BASE, BASE + 0x4000));
}

#[test]
fn rejects_load_segments_whose_page_ranges_overlap() {
    let bytes = elf(
        &[
            segment(PF_R | PF_X, BASE + 0x200, 0x200, 1, 0x10),
            segment(PF_R, BASE + 0x800, 0x800, 1, 0x10),
        ],
        BASE + 0x200,
        0x801,
    );
    expect_error(&bytes, Error::OverlappingPages, (BASE, BASE + 0x4000));
}

#[test]
fn rejects_shared_page_permission_union_that_would_be_wx_without_mutating_frames() {
    let bytes = elf(
        &[
            segment(PF_R | PF_X, BASE + 0x200, 0x200, 1, 0x10),
            segment(PF_R | PF_W, BASE + 0x800, 0x800, 1, 0x10),
        ],
        BASE + 0x200,
        0x801,
    );
    let mut frames = fresh_frames();
    assert_eq!(
        load(&bytes, BASE, BASE + 0x4000, &mut frames),
        Err(Error::OverlappingPages)
    );
    assert!(frames
        .iter()
        .all(|page| page.iter().all(|&byte| byte == 0xA5)));
}

#[test]
fn rejects_more_than_sixteen_mapped_pages() {
    let memsz = (17 * PAGE_SIZE) as u64;
    let bytes = elf(
        &[segment(
            PF_R | PF_X,
            BASE + 0x100,
            DATA_OFFSET as u64,
            1,
            memsz,
        )],
        BASE + 0x100,
        DATA_OFFSET + 1,
    );
    expect_error(&bytes, Error::TooManyPages, (BASE, BASE + 0x20000));
}

#[test]
fn rejects_segment_address_overflow() {
    let vaddr = u64::MAX & !((PAGE_SIZE as u64) - 1);
    let offset = vaddr & ((PAGE_SIZE as u64) - 1);
    let bytes = elf(
        &[segment(PF_R | PF_X, vaddr + offset, offset, 1, u64::MAX)],
        vaddr + offset,
        DATA_OFFSET + 1,
    );
    expect_error(&bytes, Error::AddressOverflow, (0, u64::MAX));
}

#[test]
fn rejects_program_header_table_outside_file() {
    let mut bytes = elf(
        &[segment(PF_R | PF_X, BASE + 0x100, DATA_OFFSET as u64, 1, 1)],
        BASE + 0x100,
        DATA_OFFSET + 1,
    );
    put_u64(&mut bytes, 32, 0xffff_fff0);
    expect_error(
        &bytes,
        Error::ProgramHeaderTableOutOfBounds,
        (BASE, BASE + 0x4000),
    );
}

#[test]
fn rejects_entry_point_in_zero_filled_executable_bss() {
    let bytes = elf(
        &[segment(PF_R | PF_X, BASE + 0x100, DATA_OFFSET as u64, 1, 8)],
        BASE + 0x102,
        DATA_OFFSET + 1,
    );
    expect_error(&bytes, Error::EntryNotExecutable, (BASE, BASE + 0x4000));
}

#[test]
fn rejects_non_power_of_two_segment_alignment() {
    let mut bytes = elf(
        &[segment(PF_R | PF_X, BASE + 0x100, DATA_OFFSET as u64, 1, 1)],
        BASE + 0x100,
        DATA_OFFSET + 1,
    );
    put_u64(&mut bytes, PHDR_OFFSET + 48, 3);
    expect_error(&bytes, Error::InvalidAlignment, (BASE, BASE + 0x4000));
}

#[test]
fn rejected_image_does_not_modify_destination_frames() {
    let bytes = elf(
        &[segment(
            PF_R | PF_W | PF_X,
            BASE + 0x100,
            DATA_OFFSET as u64,
            1,
            1,
        )],
        BASE + 0x100,
        DATA_OFFSET + 1,
    );
    let mut frames = fresh_frames();
    assert_eq!(
        load(&bytes, BASE, BASE + 0x4000, &mut frames),
        Err(Error::WriteExecute)
    );
    assert!(frames
        .iter()
        .all(|page| page.iter().all(|&byte| byte == 0xA5)));
}
