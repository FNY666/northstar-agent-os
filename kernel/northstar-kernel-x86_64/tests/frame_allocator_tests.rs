#[path = "../src/frame_allocator.rs"]
mod frame_allocator;

use frame_allocator::{
    zero_frame, E820Header, FrameAllocator, FreeError, LimitError, MapError, PhysicalRange,
    E820_HANDOFF_MAGIC, E820_STATUS_MALFORMED, E820_STATUS_OK, E820_STATUS_OVERFLOW,
    E820_STATUS_UNSUPPORTED, FRAME_COUNT, FRAME_POOL_END, FRAME_POOL_START, MAX_E820_ENTRIES,
    PAGE_SIZE,
};

fn entry(base: u64, length: u64, kind: u32, attributes: u32) -> [u8; 24] {
    let mut bytes = [0u8; 24];
    bytes[0..8].copy_from_slice(&base.to_le_bytes());
    bytes[8..16].copy_from_slice(&length.to_le_bytes());
    bytes[16..20].copy_from_slice(&kind.to_le_bytes());
    bytes[20..24].copy_from_slice(&attributes.to_le_bytes());
    bytes
}

fn map_header(count: u32) -> E820Header {
    E820Header {
        magic: E820_HANDOFF_MAGIC,
        status: E820_STATUS_OK,
        count,
        entry_size: 24,
    }
}

fn build(entries: &[[u8; 24]], reserved: &[PhysicalRange]) -> Result<FrameAllocator, MapError> {
    let bytes: Vec<u8> = entries
        .iter()
        .flat_map(|record| record.iter().copied())
        .collect();
    FrameAllocator::from_e820(map_header(entries.len() as u32), &bytes, reserved, None)
}

#[test]
fn physical_pool_boundaries_are_page_aligned_and_exclusive_at_end() {
    assert_eq!(
        (FRAME_POOL_END - FRAME_POOL_START) as usize / PAGE_SIZE,
        FRAME_COUNT
    );
    assert_eq!(FrameAllocator::physical_address(0), Some(FRAME_POOL_START));
    assert_eq!(
        FrameAllocator::physical_address(FRAME_COUNT - 1),
        Some(FRAME_POOL_END - PAGE_SIZE as u64)
    );
    assert_eq!(FrameAllocator::physical_address(FRAME_COUNT), None);
    assert_eq!(FrameAllocator::frame_index(FRAME_POOL_START), Some(0));
    assert_eq!(
        FrameAllocator::frame_index(FRAME_POOL_END - PAGE_SIZE as u64),
        Some(FRAME_COUNT - 1)
    );
    assert_eq!(FrameAllocator::frame_index(FRAME_POOL_START - 1), None);
    assert_eq!(FrameAllocator::frame_index(FRAME_POOL_END), None);
    assert_eq!(FrameAllocator::frame_index(FRAME_POOL_START + 1), None);
}

#[test]
fn allocation_is_unique_exhaustion_is_explicit_and_released_frame_is_reused() {
    let mut allocator = FrameAllocator::with_limit(3).unwrap();
    assert_eq!(allocator.total_count(), 3);
    assert_eq!(allocator.free_count(), 3);

    let a = allocator.allocate().unwrap();
    let b = allocator.allocate().unwrap();
    let c = allocator.allocate().unwrap();
    assert_eq!((a, b, c), (0, 1, 2));
    assert_eq!(allocator.allocate(), None);
    assert_eq!(allocator.free_count(), 0);

    allocator.release(b).unwrap();
    assert_eq!(allocator.free_count(), 1);
    assert_eq!(allocator.allocate(), Some(b));
    assert_eq!(allocator.free_count(), 0);
}

#[test]
fn out_of_range_and_duplicate_release_are_rejected_without_count_corruption() {
    let mut allocator = FrameAllocator::with_limit(2).unwrap();
    assert_eq!(allocator.release(2), Err(FreeError::OutOfRange));
    assert_eq!(allocator.free_count(), 2);

    let frame = allocator.allocate().unwrap();
    allocator.release(frame).unwrap();
    assert_eq!(allocator.release(frame), Err(FreeError::AlreadyFree));
    assert_eq!(allocator.free_count(), 2);
}

#[test]
fn batch_release_validates_every_frame_before_mutating_allocator_state() {
    let mut allocator = FrameAllocator::with_limit(4).unwrap();
    let a = allocator.allocate().unwrap();
    let b = allocator.allocate().unwrap();
    let c = allocator.allocate().unwrap();
    assert_eq!(allocator.free_count(), 1);

    assert_eq!(
        allocator.release_batch(&[a, 3]),
        Err(FreeError::AlreadyFree)
    );
    assert_eq!(allocator.free_count(), 1);
    assert_eq!(allocator.allocate(), Some(3));
    assert_eq!(allocator.free_count(), 0);
    assert_eq!(
        allocator.release_batch(&[b, b]),
        Err(FreeError::AlreadyFree)
    );
    assert_eq!(allocator.free_count(), 0);

    allocator.release_batch(&[a, b, c]).unwrap();
    assert_eq!(allocator.free_count(), 3);
    assert_eq!(allocator.allocate(), Some(a));
    assert_eq!(allocator.free_count(), 2);
}

#[test]
fn allocator_limits_are_checked() {
    assert_eq!(
        FrameAllocator::with_limit(0).err(),
        Some(LimitError::ZeroFrames)
    );
    assert_eq!(
        FrameAllocator::with_limit(FRAME_COUNT + 1).err(),
        Some(LimitError::AbovePoolCapacity)
    );
    let mut empty = FrameAllocator::empty();
    assert_eq!(empty.total_count(), 0);
    assert_eq!(empty.free_count(), 0);
    assert_eq!(empty.allocate(), None);
}

#[test]
fn zero_frame_clears_every_byte_before_reuse() {
    let mut page = [0xa5; PAGE_SIZE];
    zero_frame(&mut page);
    assert!(page.iter().all(|byte| *byte == 0));
}

#[test]
fn e820_holes_and_reserved_firmware_entries_never_enter_the_free_pool() {
    let page = PAGE_SIZE as u64;
    let records = [
        entry(FRAME_POOL_START, 2 * page, 1, 1),
        entry(FRAME_POOL_START + 2 * page, page, 2, 1),
        entry(FRAME_POOL_START + 4 * page, 2 * page, 1, 1),
    ];
    let mut allocator = build(&records, &[]).unwrap();
    assert_eq!(allocator.total_count(), 4);
    assert_eq!(allocator.free_count(), 4);
    let allocated: Vec<u64> = (0..4)
        .map(|_| FrameAllocator::physical_address(allocator.allocate().unwrap()).unwrap())
        .collect();
    assert_eq!(
        allocated,
        vec![
            FRAME_POOL_START,
            FRAME_POOL_START + page,
            FRAME_POOL_START + 4 * page,
            FRAME_POOL_START + 5 * page,
        ]
    );
}

#[test]
fn explicit_reserved_overlay_removes_overlapping_usable_frames_and_blocks_release() {
    let page = PAGE_SIZE as u64;
    let mut allocator = build(
        &[entry(FRAME_POOL_START, 4 * page, 1, 1)],
        &[PhysicalRange::new(
            FRAME_POOL_START + page,
            FRAME_POOL_START + 2 * page,
        )],
    )
    .unwrap();
    assert_eq!(allocator.total_count(), 3);
    assert!(allocator.is_managed_address(FRAME_POOL_START));
    assert!(!allocator.is_managed_address(FRAME_POOL_START + page));
    assert_eq!(allocator.release(1), Err(FreeError::OutOfRange));
    assert_eq!(allocator.free_count(), 3);
}

#[test]
fn page_boundaries_are_conservative_and_capacity_is_capped() {
    let page = PAGE_SIZE as u64;
    let records = [
        entry(FRAME_POOL_START - page, 2 * page, 1, 1),
        entry(FRAME_POOL_END, page, 1, 1),
    ];
    let allocator = build(&records, &[]).unwrap();
    assert_eq!(allocator.total_count(), 1);
    assert!(allocator.is_managed_address(FRAME_POOL_START));
    assert!(!allocator.is_managed_address(FRAME_POOL_END));

    let full = build(&[entry(0, FRAME_POOL_END + page, 1, 1)], &[]).unwrap();
    assert_eq!(full.total_count(), FRAME_COUNT);
    assert_eq!(full.free_count(), FRAME_COUNT);
    assert_eq!(full.e820_ranges_above_cap(), 1);
    assert_eq!(full.e820_bytes_above_cap(), page);
}

#[test]
fn former_64_mib_cap_boundary_is_now_inside_the_managed_pool() {
    let page = PAGE_SIZE as u64;
    let legacy_end = 0x0400_0000;
    let mut allocator = build(&[entry(legacy_end - page, 2 * page, 1, 1)], &[]).unwrap();
    assert_eq!(allocator.total_count(), 2);
    assert!(allocator.is_managed_address(legacy_end - page));
    assert!(allocator.is_managed_address(legacy_end));
    assert_eq!(
        FrameAllocator::physical_address(allocator.allocate().unwrap()),
        Some(legacy_end - page)
    );
    assert_eq!(
        FrameAllocator::physical_address(allocator.allocate().unwrap()),
        Some(legacy_end)
    );
}

#[test]
fn reserved_overlay_excludes_high_physical_frames_above_64_mib() {
    let page = PAGE_SIZE as u64;
    let legacy_end = 0x0400_0000;
    let reserved = [PhysicalRange::new(legacy_end + page, legacy_end + 2 * page)];
    let allocator = build(&[entry(legacy_end - page, 4 * page, 1, 1)], &reserved).unwrap();
    assert_eq!(allocator.total_count(), 3);
    assert!(allocator.is_managed_address(legacy_end));
    assert!(!allocator.is_managed_address(legacy_end + page));
    assert!(allocator.is_managed_address(legacy_end + 2 * page));
}

#[test]
fn one_gibibyte_is_an_exclusive_pool_end_and_higher_e820_ranges_are_counted_only() {
    let page = PAGE_SIZE as u64;
    let last_page_only = build(&[entry(FRAME_POOL_END - page, page, 1, 1)], &[]).unwrap();
    assert_eq!(last_page_only.total_count(), 1);
    assert!(last_page_only.is_managed_address(FRAME_POOL_END - page));
    assert!(!last_page_only.is_managed_address(FRAME_POOL_END));
    assert_eq!(last_page_only.e820_ranges_above_cap(), 0);
    assert_eq!(last_page_only.e820_bytes_above_cap(), 0);

    let mut allocator = build(
        &[
            entry(FRAME_POOL_END - page, 3 * page, 1, 1),
            entry(FRAME_POOL_END + 4 * page, 2 * page, 2, 1),
        ],
        &[],
    )
    .unwrap();
    assert_eq!(allocator.total_count(), 1);
    assert_eq!(allocator.e820_ranges_above_cap(), 2);
    assert_eq!(allocator.e820_bytes_above_cap(), 4 * page);
    let last_frame = allocator.allocate().unwrap();
    assert_eq!(last_frame, FRAME_COUNT - 1);
    assert_eq!(
        FrameAllocator::physical_address(last_frame),
        Some(FRAME_POOL_END - page)
    );
    assert_eq!(allocator.allocate(), None);
    assert!(!allocator.is_managed_address(FRAME_POOL_END));
    assert!(!allocator.is_managed_address(FRAME_POOL_END + 4 * page));
}

#[test]
fn in_place_initialization_resets_to_empty_on_invalid_e820_handoff() {
    let page = PAGE_SIZE as u64;
    let record = entry(FRAME_POOL_START, 2 * page, 1, 1);
    let mut allocator = build(&[record], &[]).unwrap();
    assert_eq!(allocator.allocate(), Some(0));
    let mut invalid_header = map_header(1);
    invalid_header.magic = 0;
    assert_eq!(
        allocator.initialize_from_e820(invalid_header, &record, &[], None),
        Err(MapError::BadSignature)
    );
    assert_eq!(allocator.total_count(), 0);
    assert_eq!(allocator.free_count(), 0);
    assert_eq!(allocator.allocate(), None);

    let overlapping = [
        entry(FRAME_POOL_START, 2 * page, 1, 1),
        entry(FRAME_POOL_START + page, page, 2, 1),
    ];
    let overlapping_bytes: Vec<u8> = overlapping
        .iter()
        .flat_map(|record| record.iter().copied())
        .collect();
    assert_eq!(
        allocator.initialize_from_e820(map_header(2), &overlapping_bytes, &[], None),
        Err(MapError::Overlap)
    );
    assert_eq!(allocator.total_count(), 0);
    assert_eq!(allocator.free_count(), 0);
    assert_eq!(allocator.allocate(), None);
}

#[test]
fn non_page_aligned_e820_edges_only_contribute_wholly_covered_pages() {
    let page = PAGE_SIZE as u64;
    let allocator = build(&[entry(FRAME_POOL_START + 1, 3 * page, 1, 1)], &[]).unwrap();
    assert_eq!(allocator.total_count(), 2);
    assert!(!allocator.is_managed_address(FRAME_POOL_START));
    assert!(allocator.is_managed_address(FRAME_POOL_START + page));
    assert!(allocator.is_managed_address(FRAME_POOL_START + 2 * page));
}

#[test]
fn kernel_boot_buffer_staging_and_transition_stack_ranges_are_reserved() {
    let records = [entry(0, 2 * 1024 * 1024, 1, 1)];
    let reservations = [
        PhysicalRange::new(0, FRAME_POOL_START),
        PhysicalRange::new(0x0001_0000, 0x0008_0000), // kernel image and static BSS
        PhysicalRange::new(0x0000_1000, 0x0000_1300), // normalized E820 buffer
        PhysicalRange::new(0x0000_0700, 0x0000_0710), // E820 handoff header
        PhysicalRange::new(0x0008_0000, 0x0008_f000), // staged user ELF
        PhysicalRange::new(0x0009_0000, 0x000a_0000), // real/protected-mode stack
    ];
    let allocator = build(&records, &reservations).unwrap();
    assert_eq!(allocator.total_count(), 256);
    assert!(!allocator.is_managed_address(0));
    assert!(!allocator.is_managed_address(0x0008_0000));
    assert!(!allocator.is_managed_address(0x0009_0000));
    assert!(allocator.is_managed_address(FRAME_POOL_START));
}

#[test]
fn malformed_overlap_zero_length_and_address_overflow_fail_closed() {
    let page = PAGE_SIZE as u64;
    assert_eq!(
        build(
            &[
                entry(FRAME_POOL_START, 2 * page, 1, 1),
                entry(FRAME_POOL_START + page, page, 2, 1),
            ],
            &[],
        )
        .err(),
        Some(MapError::Overlap)
    );
    assert_eq!(
        build(&[entry(FRAME_POOL_START, 0, 1, 1)], &[]).err(),
        Some(MapError::ZeroLength)
    );
    assert_eq!(
        build(&[entry(u64::MAX - 3, 8, 1, 1)], &[]).err(),
        Some(MapError::AddressOverflow)
    );
}

#[test]
fn missing_truncated_bad_signature_and_bad_entry_size_maps_fail_closed() {
    assert_eq!(
        FrameAllocator::from_e820(map_header(0), &[], &[], None).err(),
        Some(MapError::Missing)
    );
    let one_entry = entry(FRAME_POOL_START, PAGE_SIZE as u64, 1, 1);
    assert_eq!(
        FrameAllocator::from_e820(map_header(1), &one_entry[..23], &[], None).err(),
        Some(MapError::Truncated)
    );
    let mut bad_signature = map_header(1);
    bad_signature.magic = 0;
    assert_eq!(
        FrameAllocator::from_e820(bad_signature, &one_entry, &[], None).err(),
        Some(MapError::BadSignature)
    );
    let mut bad_size = map_header(1);
    bad_size.entry_size = 20;
    assert_eq!(
        FrameAllocator::from_e820(bad_size, &one_entry, &[], None).err(),
        Some(MapError::InvalidEntrySize)
    );
}

#[test]
fn unsupported_overflow_malformed_and_excessive_entry_counts_are_rejected() {
    let bytes = [0u8; MAX_E820_ENTRIES * 24];
    let mut header = map_header(1);
    header.status = E820_STATUS_UNSUPPORTED;
    assert_eq!(
        FrameAllocator::from_e820(header, &bytes, &[], None).err(),
        Some(MapError::Unsupported)
    );
    header.status = E820_STATUS_OVERFLOW;
    assert_eq!(
        FrameAllocator::from_e820(header, &bytes, &[], None).err(),
        Some(MapError::EntryOverflow)
    );
    header.status = E820_STATUS_MALFORMED;
    assert_eq!(
        FrameAllocator::from_e820(header, &bytes, &[], None).err(),
        Some(MapError::BootMalformed)
    );
    header.status = E820_STATUS_OK;
    header.count = (MAX_E820_ENTRIES + 1) as u32;
    assert_eq!(
        FrameAllocator::from_e820(header, &bytes, &[], None).err(),
        Some(MapError::TooManyEntries)
    );
}

#[test]
fn disabled_extended_attribute_and_nonusable_types_are_never_allocated() {
    let page = PAGE_SIZE as u64;
    let records = [
        entry(FRAME_POOL_START, page, 1, 0),
        entry(FRAME_POOL_START + page, page, 3, 1),
        entry(FRAME_POOL_START + 2 * page, page, 1, 1),
    ];
    let allocator = build(&records, &[]).unwrap();
    assert_eq!(allocator.total_count(), 1);
    assert!(allocator.is_managed_address(FRAME_POOL_START + 2 * page));
}

#[test]
fn a_map_without_usable_frames_is_rejected() {
    let page = PAGE_SIZE as u64;
    assert_eq!(
        build(&[entry(FRAME_POOL_START, page, 2, 1)], &[]).err(),
        Some(MapError::NoUsableFrames)
    );
}
