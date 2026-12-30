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

#[cfg(test)]
mod static_pie_tests {
    use super::*;

    const PIE_RX_VADDR: u64 = 0x1000;
    const PIE_RW_VADDR: u64 = 0x3000;
    const PIE_RX_OFFSET: usize = 0x1000;
    const PIE_RW_OFFSET: usize = 0x2000;
    const PIE_DYNAMIC_OFFSET: usize = 0x2040;
    const PIE_RELA_OFFSET: usize = 0x20a0;
    const PIE_TARGET_VADDR: u64 = 0x3100;
    const PIE_WINDOW_START: u64 = 0x400000;
    const PIE_WINDOW_END: u64 = 0x407000;
    const DT_RELA: u64 = 7;
    const DT_RELASZ: u64 = 8;
    const DT_RELAENT: u64 = 9;
    const DT_RELACOUNT: u64 = 0x6fff_fff9;
    const R_X86_64_RELATIVE: u64 = 8;
    const PT_GNU_RELRO: u32 = 0x6474_e552;

    fn dynamic_phdr(offset: u64, vaddr: u64, filesz: u64, memsz: u64) -> Phdr {
        Phdr {
            kind: 2,
            flags: PF_R | PF_W,
            offset,
            vaddr,
            filesz,
            memsz,
            align: 8,
        }
    }

    fn valid_pie() -> Vec<u8> {
        let mut bytes = elf(
            &[
                segment(
                    PF_R | PF_X,
                    PIE_RX_VADDR,
                    PIE_RX_OFFSET as u64,
                    0x100,
                    0x100,
                ),
                segment(
                    PF_R | PF_W,
                    PIE_RW_VADDR,
                    PIE_RW_OFFSET as u64,
                    0x200,
                    0x1300,
                ),
                dynamic_phdr(PIE_DYNAMIC_OFFSET as u64, 0x3040, 80, 80),
            ],
            PIE_RX_VADDR + 0x10,
            PIE_RW_OFFSET + 0x200,
        );
        put_u16(&mut bytes, 16, 3); // ET_DYN
        bytes[PIE_RX_OFFSET..PIE_RX_OFFSET + 4].copy_from_slice(b"PIE!");
        put_u64(&mut bytes, PIE_DYNAMIC_OFFSET, DT_RELA);
        put_u64(&mut bytes, PIE_DYNAMIC_OFFSET + 8, 0x30a0);
        put_u64(&mut bytes, PIE_DYNAMIC_OFFSET + 16, DT_RELASZ);
        put_u64(&mut bytes, PIE_DYNAMIC_OFFSET + 24, 24);
        put_u64(&mut bytes, PIE_DYNAMIC_OFFSET + 32, DT_RELAENT);
        put_u64(&mut bytes, PIE_DYNAMIC_OFFSET + 40, 24);
        put_u64(&mut bytes, PIE_DYNAMIC_OFFSET + 48, DT_RELACOUNT);
        put_u64(&mut bytes, PIE_DYNAMIC_OFFSET + 56, 1);
        put_u64(&mut bytes, PIE_DYNAMIC_OFFSET + 64, 0);
        put_u64(&mut bytes, PIE_DYNAMIC_OFFSET + 72, 0);
        put_u64(&mut bytes, PIE_RELA_OFFSET, PIE_TARGET_VADDR);
        put_u64(&mut bytes, PIE_RELA_OFFSET + 8, R_X86_64_RELATIVE);
        put_u64(&mut bytes, PIE_RELA_OFFSET + 16, 0x1080);
        put_u64(&mut bytes, PIE_RW_OFFSET + 0x100, 0xfeed_face);
        bytes
    }

    fn relro_pie() -> Vec<u8> {
        let mut bytes = valid_pie();
        put_u16(&mut bytes, 56, 4);
        let at = PHDR_OFFSET + 3 * PHDR_SIZE;
        put_u32(&mut bytes, at, PT_GNU_RELRO);
        put_u32(&mut bytes, at + 4, PF_R);
        put_u64(&mut bytes, at + 8, PIE_RW_OFFSET as u64);
        put_u64(&mut bytes, at + 16, PIE_RW_VADDR);
        put_u64(&mut bytes, at + 24, PIE_RW_VADDR);
        put_u64(&mut bytes, at + 32, 0x200);
        put_u64(&mut bytes, at + 40, 0x1000);
        put_u64(&mut bytes, at + 48, PAGE_SIZE as u64);
        bytes
    }

    fn expect_pie_error_unchanged(bytes: &[u8], expected: Error) {
        expect_pie_error_unchanged_in_window(bytes, expected, PIE_WINDOW_START, PIE_WINDOW_END);
    }

    fn expect_pie_error_unchanged_in_window(
        bytes: &[u8],
        expected: Error,
        window_start: u64,
        window_end: u64,
    ) {
        let mut frames = fresh_frames();
        let result = load(bytes, window_start, window_end, &mut frames);
        assert_eq!(result, Err(expected), "got {:?}", result);
        assert!(frames
            .iter()
            .all(|page| page.iter().all(|&byte| byte == 0xA5)));
    }

    #[test]
    fn loads_static_pie_with_b_plus_a_relocation_bss_and_wx_separation() {
        let bytes = valid_pie();
        let mut frames = fresh_frames();
        let loaded = load(&bytes, PIE_WINDOW_START, PIE_WINDOW_END, &mut frames).unwrap();

        assert_eq!(loaded.entry, 0x400010);
        assert_eq!(loaded.segment_count, 2);
        assert_eq!(loaded.page_count, 3);
        assert_eq!(loaded.mappings[0].virtual_address, 0x400000);
        assert_eq!(loaded.mappings[0].flags, PF_R | PF_X);
        assert_eq!(loaded.mappings[1].virtual_address, 0x402000);
        assert_eq!(loaded.mappings[1].flags, PF_R | PF_W);
        assert_eq!(loaded.mappings[2].virtual_address, 0x403000);
        assert_eq!(loaded.mappings[2].flags, PF_R | PF_W);
        assert_eq!(&frames[0][..4], b"PIE!");
        assert_eq!(
            u64::from_le_bytes(frames[1][0x100..0x108].try_into().unwrap()),
            0x400080,
            "R_X86_64_RELATIVE must store load_bias + addend"
        );
        assert!(frames[1][0x200..].iter().all(|&byte| byte == 0));
        assert!(frames[2][..0x300].iter().all(|&byte| byte == 0));
        assert_eq!(frames[3][0], 0xA5, "unused frames must remain untouched");
    }

    #[test]
    fn aligns_window_start_and_applies_the_deterministic_load_bias() {
        let bytes = valid_pie();
        let mut frames = fresh_frames();
        let loaded = load(&bytes, 0x400123, PIE_WINDOW_END, &mut frames).unwrap();
        assert_eq!(loaded.entry, 0x401010);
        assert_eq!(loaded.mappings[0].virtual_address, 0x401000);
        assert_eq!(
            u64::from_le_bytes(frames[1][0x100..0x108].try_into().unwrap()),
            0x401080
        );
    }

    #[test]
    fn honors_large_p_load_alignment_with_a_nonzero_linked_base() {
        let mut bytes = valid_pie();
        put_u64(&mut bytes, PHDR_OFFSET + 48, 0x20_0000);
        let mut frames = fresh_frames();
        let loaded = load(&bytes, PIE_WINDOW_START, PIE_WINDOW_END, &mut frames).unwrap();

        assert_eq!(loaded.entry, 0x401010);
        assert_eq!(loaded.mappings[0].virtual_address, 0x401000);
        assert_eq!(loaded.mappings[1].virtual_address, 0x403000);
        assert_eq!(
            u64::from_le_bytes(frames[1][0x100..0x108].try_into().unwrap()),
            0x401080,
            "the RELATIVE relocation must use the p_align-compatible load bias"
        );
    }

    #[test]
    fn rejects_large_alignment_when_no_valid_load_bias_fits_the_window() {
        let mut bytes = valid_pie();
        put_u64(&mut bytes, PHDR_OFFSET + 48, 0x20_0000);
        expect_pie_error_unchanged_in_window(
            &bytes,
            Error::WindowViolation,
            PIE_WINDOW_START,
            0x404000,
        );
    }

    #[test]
    fn applies_relocation_before_protecting_relro_and_preserves_adjacent_writes() {
        let bytes = relro_pie();
        let mut frames = fresh_frames();
        let loaded = load(&bytes, PIE_WINDOW_START, PIE_WINDOW_END, &mut frames).unwrap();

        assert_eq!(loaded.mappings[1].virtual_address, 0x402000);
        assert_eq!(loaded.mappings[1].flags, PF_R);
        assert_eq!(loaded.mappings[2].virtual_address, 0x403000);
        assert_eq!(loaded.mappings[2].flags, PF_R | PF_W);
        assert_eq!(
            u64::from_le_bytes(frames[1][0x100..0x108].try_into().unwrap()),
            0x400080,
            "relocation bytes must be committed before RELRO permissions"
        );
    }

    #[test]
    fn rejects_duplicate_relro_headers_without_touching_frames() {
        let mut bytes = relro_pie();
        let relro_at = PHDR_OFFSET + 3 * PHDR_SIZE;
        let duplicate_at = PHDR_OFFSET + 4 * PHDR_SIZE;
        put_u16(&mut bytes, 56, 5);
        bytes.copy_within(relro_at..relro_at + PHDR_SIZE, duplicate_at);
        expect_pie_error_unchanged(&bytes, Error::DuplicateRelroSegment);
    }

    #[test]
    fn rejects_unaligned_relro_boundaries_without_touching_frames() {
        let relro_at = PHDR_OFFSET + 3 * PHDR_SIZE;

        let mut unaligned_start = relro_pie();
        put_u64(&mut unaligned_start, relro_at + 16, PIE_RW_VADDR + 8);
        expect_pie_error_unchanged(&unaligned_start, Error::RelroUnaligned);

        let mut unaligned_end = relro_pie();
        put_u64(&mut unaligned_end, relro_at + 40, 0xfff);
        expect_pie_error_unchanged(&unaligned_end, Error::RelroUnaligned);
    }

    #[test]
    fn rejects_relro_outside_one_load_or_over_read_only_memory_without_touching_frames() {
        let relro_at = PHDR_OFFSET + 3 * PHDR_SIZE;

        let mut outside = relro_pie();
        put_u64(&mut outside, relro_at + 16, 0x5000);
        put_u64(&mut outside, relro_at + 24, 0x5000);
        expect_pie_error_unchanged(&outside, Error::RelroOutOfRange);

        let mut read_only = relro_pie();
        let text_at = PHDR_OFFSET;
        put_u64(&mut read_only, text_at + 40, 0x1000);
        put_u64(&mut read_only, relro_at + 8, PIE_RX_OFFSET as u64);
        put_u64(&mut read_only, relro_at + 16, PIE_RX_VADDR);
        put_u64(&mut read_only, relro_at + 24, PIE_RX_VADDR);
        put_u64(&mut read_only, relro_at + 32, 0x100);
        expect_pie_error_unchanged(&read_only, Error::RelroTargetNotWritable);
    }

    #[test]
    fn rejects_relro_file_range_mismatch_and_invalid_sizes_without_touching_frames() {
        let relro_at = PHDR_OFFSET + 3 * PHDR_SIZE;

        let mut wrong_file_offset = relro_pie();
        put_u64(
            &mut wrong_file_offset,
            relro_at + 8,
            PIE_RW_OFFSET as u64 - 8,
        );
        expect_pie_error_unchanged(&wrong_file_offset, Error::RelroOutOfRange);

        let mut bad_size = relro_pie();
        put_u64(&mut bad_size, relro_at + 32, 0x1001);
        expect_pie_error_unchanged(&bad_size, Error::InvalidRelroSegment);

        let mut overflow = relro_pie();
        put_u64(&mut overflow, relro_at + 16, u64::MAX - 0xfff);
        put_u64(&mut overflow, relro_at + 32, 0);
        put_u64(&mut overflow, relro_at + 40, 0x2000);
        expect_pie_error_unchanged(&overflow, Error::InvalidRelroSegment);
    }

    #[test]
    fn rejects_non_x86_64_pie_before_parsing_segments_without_touching_frames() {
        let mut bytes = valid_pie();
        put_u16(&mut bytes, 18, 3);
        expect_pie_error_unchanged(&bytes, Error::UnsupportedMachine);
    }

    #[test]
    fn rejects_unsupported_pie_dynamic_tags_without_touching_frames() {
        let mut bytes = valid_pie();
        put_u64(&mut bytes, PIE_DYNAMIC_OFFSET + 64, 0x6000_0000);
        expect_pie_error_unchanged(&bytes, Error::UnsupportedDynamicTag);
    }

    #[test]
    fn rejects_duplicate_or_unterminated_dynamic_entries_without_touching_frames() {
        let mut duplicate = valid_pie();
        put_u64(&mut duplicate, PIE_DYNAMIC_OFFSET + 16, DT_RELA);
        expect_pie_error_unchanged(&duplicate, Error::DuplicateDynamicTag);

        let mut unterminated = valid_pie();
        let dynamic_phdr_at = PHDR_OFFSET + 2 * PHDR_SIZE;
        put_u64(&mut unterminated, dynamic_phdr_at + 32, 64);
        expect_pie_error_unchanged(&unterminated, Error::InvalidDynamicSegment);
    }

    #[test]
    fn rejects_bad_relocation_type_or_nonzero_symbol_without_touching_frames() {
        let mut wrong_type = valid_pie();
        put_u64(&mut wrong_type, PIE_RELA_OFFSET + 8, 1);
        expect_pie_error_unchanged(&wrong_type, Error::UnsupportedRelocation);

        let mut nonzero_symbol = valid_pie();
        put_u64(
            &mut nonzero_symbol,
            PIE_RELA_OFFSET + 8,
            (1u64 << 32) | R_X86_64_RELATIVE,
        );
        expect_pie_error_unchanged(&nonzero_symbol, Error::UnsupportedRelocation);
    }

    #[test]
    fn rejects_read_only_and_unmapped_relocation_targets_without_touching_frames() {
        let mut read_only = valid_pie();
        put_u64(&mut read_only, PIE_RELA_OFFSET, PIE_RX_VADDR + 0x10);
        expect_pie_error_unchanged(&read_only, Error::RelocationTargetNotWritable);

        let mut unmapped = valid_pie();
        put_u64(&mut unmapped, PIE_RELA_OFFSET, 0x5000);
        expect_pie_error_unchanged(&unmapped, Error::RelocationTargetOutOfRange);
    }

    #[test]
    fn rejects_overlapping_relocation_write_ranges_without_touching_frames() {
        let mut bytes = valid_pie();
        put_u64(&mut bytes, PIE_DYNAMIC_OFFSET + 24, 48);
        put_u64(&mut bytes, PIE_DYNAMIC_OFFSET + 56, 2);
        put_u64(&mut bytes, PIE_RELA_OFFSET + 24, PIE_TARGET_VADDR + 4);
        put_u64(&mut bytes, PIE_RELA_OFFSET + 24 + 8, R_X86_64_RELATIVE);
        put_u64(&mut bytes, PIE_RELA_OFFSET + 24 + 16, 0x1080);
        expect_pie_error_unchanged(&bytes, Error::DuplicateRelocationTarget);
    }

    #[test]
    fn rejects_relocation_count_over_limit_without_touching_frames() {
        let mut bytes = valid_pie();
        put_u64(&mut bytes, PIE_DYNAMIC_OFFSET + 24, 65 * 24);
        put_u64(&mut bytes, PIE_DYNAMIC_OFFSET + 56, 65);
        expect_pie_error_unchanged(&bytes, Error::TooManyRelocations);
    }

    #[test]
    fn rejects_bad_relocation_target_and_addend_overflow_without_touching_frames() {
        let mut target_overflow = valid_pie();
        put_u64(&mut target_overflow, PIE_RELA_OFFSET, u64::MAX - 3);
        expect_pie_error_unchanged(&target_overflow, Error::AddressOverflow);

        let mut addend_underflow = valid_pie();
        put_u64(&mut addend_underflow, PIE_RELA_OFFSET + 16, i64::MIN as u64);
        expect_pie_error_unchanged(&addend_underflow, Error::AddressOverflow);

        let mut value_out_of_range = valid_pie();
        put_u64(&mut value_out_of_range, PIE_RELA_OFFSET + 16, 0x9000);
        expect_pie_error_unchanged(&value_out_of_range, Error::RelocationValueOutOfRange);
    }

    #[test]
    fn rejects_invalid_entry_overlap_and_interpreter_headers_without_touching_frames() {
        let mut bad_entry = valid_pie();
        put_u64(&mut bad_entry, 24, PIE_RW_VADDR + 0x100);
        expect_pie_error_unchanged(&bad_entry, Error::EntryNotExecutable);

        let mut overlap = valid_pie();
        let rw_phdr_at = PHDR_OFFSET + PHDR_SIZE;
        put_u64(&mut overlap, rw_phdr_at + 16, 0x1800);
        put_u64(&mut overlap, rw_phdr_at + 48, 1);
        expect_pie_error_unchanged(&overlap, Error::OverlappingPages);

        let mut interpreter = valid_pie();
        let dynamic_phdr_at = PHDR_OFFSET + 2 * PHDR_SIZE;
        put_u32(&mut interpreter, dynamic_phdr_at, 3); // PT_INTERP
        expect_pie_error_unchanged(&interpreter, Error::UnknownProgramHeader);
    }

    #[test]
    fn rejects_missing_duplicate_and_out_of_load_dynamic_segments_without_touching_frames() {
        let mut missing = valid_pie();
        put_u16(&mut missing, 56, 2);
        expect_pie_error_unchanged(&missing, Error::MissingDynamicSegment);

        let mut duplicate = valid_pie();
        let dynamic_phdr_at = PHDR_OFFSET + 2 * PHDR_SIZE;
        duplicate.copy_within(
            dynamic_phdr_at..dynamic_phdr_at + PHDR_SIZE,
            dynamic_phdr_at + PHDR_SIZE,
        );
        put_u16(&mut duplicate, 56, 4);
        expect_pie_error_unchanged(&duplicate, Error::DuplicateDynamicSegment);

        let mut outside_load = valid_pie();
        put_u64(&mut outside_load, dynamic_phdr_at + 16, 0x5040);
        expect_pie_error_unchanged(&outside_load, Error::InvalidDynamicSegment);

        let mut overflow = valid_pie();
        put_u64(&mut overflow, dynamic_phdr_at + 16, u64::MAX - 7);
        expect_pie_error_unchanged(&overflow, Error::InvalidDynamicSegment);
    }

    #[test]
    fn rejects_invalid_rela_metadata_without_touching_frames() {
        let mut bad_entry_size = valid_pie();
        put_u64(&mut bad_entry_size, PIE_DYNAMIC_OFFSET + 40, 16);
        expect_pie_error_unchanged(&bad_entry_size, Error::InvalidRelocationTable);

        let mut bad_rela_size = valid_pie();
        put_u64(&mut bad_rela_size, PIE_DYNAMIC_OFFSET + 24, 25);
        expect_pie_error_unchanged(&bad_rela_size, Error::InvalidRelocationTable);

        let mut count_mismatch = valid_pie();
        put_u64(&mut count_mismatch, PIE_DYNAMIC_OFFSET + 56, 2);
        expect_pie_error_unchanged(&count_mismatch, Error::InvalidRelocationTable);

        let mut unaligned_table = valid_pie();
        put_u64(&mut unaligned_table, PIE_DYNAMIC_OFFSET + 8, 0x30a1);
        expect_pie_error_unchanged(&unaligned_table, Error::InvalidRelocationTable);
    }

    #[test]
    fn rejects_unsorted_wx_or_misaligned_pie_segments_without_touching_frames() {
        let mut unsorted = valid_pie();
        let first = PHDR_OFFSET;
        let second = PHDR_OFFSET + PHDR_SIZE;
        let first_bytes = unsorted[first..first + PHDR_SIZE].to_vec();
        let second_bytes = unsorted[second..second + PHDR_SIZE].to_vec();
        unsorted[first..first + PHDR_SIZE].copy_from_slice(&second_bytes);
        unsorted[second..second + PHDR_SIZE].copy_from_slice(&first_bytes);
        expect_pie_error_unchanged(&unsorted, Error::UnsortedLoadSegments);

        let mut wx = valid_pie();
        put_u32(&mut wx, PHDR_OFFSET + 4, PF_R | PF_W | PF_X);
        expect_pie_error_unchanged(&wx, Error::WriteExecute);

        let mut misaligned = valid_pie();
        put_u64(&mut misaligned, PHDR_OFFSET + PHDR_SIZE + 8, 0x2001);
        expect_pie_error_unchanged(&misaligned, Error::MisalignedSegment);
    }

    #[test]
    fn rejects_pie_program_header_page_and_window_limits_without_touching_frames() {
        let mut too_many_phdrs = valid_pie();
        put_u16(&mut too_many_phdrs, 56, 65);
        expect_pie_error_unchanged(&too_many_phdrs, Error::TooManyProgramHeaders);

        let mut too_many_loads = valid_pie();
        put_u16(&mut too_many_loads, 56, 6);
        for index in 0..3 {
            let at = PHDR_OFFSET + (3 + index) * PHDR_SIZE;
            put_u32(&mut too_many_loads, at, 1);
            put_u32(&mut too_many_loads, at + 4, PF_R);
            put_u64(&mut too_many_loads, at + 8, 0x2200);
            put_u64(
                &mut too_many_loads,
                at + 16,
                0x6000 + (index as u64) * 0x1000,
            );
            put_u64(&mut too_many_loads, at + 32, 0);
            put_u64(&mut too_many_loads, at + 40, 1);
            put_u64(&mut too_many_loads, at + 48, 1);
        }
        expect_pie_error_unchanged(&too_many_loads, Error::TooManyLoadSegments);

        let mut too_many_pages = valid_pie();
        put_u64(&mut too_many_pages, PHDR_OFFSET + PHDR_SIZE + 40, 0x12000);
        expect_pie_error_unchanged_in_window(
            &too_many_pages,
            Error::TooManyPages,
            PIE_WINDOW_START,
            0x500000,
        );

        let bytes = valid_pie();
        expect_pie_error_unchanged_in_window(
            &bytes,
            Error::WindowViolation,
            PIE_WINDOW_START,
            0x403000,
        );

        expect_pie_error_unchanged_in_window(
            &bytes,
            Error::AddressOverflow,
            0xffff_ffff_ffff_f000,
            u64::MAX,
        );
    }
}
