#[path = "../src/anonymous_mmap.rs"]
mod anonymous_mmap;

use anonymous_mmap::{MappingError, MmapState, MAX_MMAP_PAGES, MMAP_BASE, MMAP_END, PAGE_SIZE};

#[test]
fn reserves_only_aligned_nonempty_ranges_inside_the_private_window() {
    let mut state = MmapState::empty();
    assert_eq!(
        state.reserve(MMAP_BASE + 1, PAGE_SIZE),
        Err(MappingError::MisalignedAddress)
    );
    assert_eq!(
        state.reserve(MMAP_BASE, 0),
        Err(MappingError::InvalidLength)
    );
    assert_eq!(
        state.reserve(MMAP_BASE, PAGE_SIZE + 1),
        Err(MappingError::InvalidLength)
    );
    assert_eq!(
        state.reserve(MMAP_BASE - PAGE_SIZE, PAGE_SIZE),
        Err(MappingError::OutOfRange)
    );
    assert_eq!(
        state.reserve(MMAP_END, PAGE_SIZE),
        Err(MappingError::OutOfRange)
    );
    assert_eq!(state.reserve(MMAP_END - PAGE_SIZE, PAGE_SIZE), Ok(()));
    assert!(state.exact_region(MMAP_END - PAGE_SIZE, PAGE_SIZE));
}

#[test]
fn rejects_address_overflow_without_reserving_any_state() {
    let mut state = MmapState::empty();
    assert_eq!(
        state.reserve(u64::MAX & !(PAGE_SIZE - 1), PAGE_SIZE),
        Err(MappingError::AddressOverflow)
    );
    assert!(state.is_empty());
}

#[test]
fn rejects_overlapping_regions_but_accepts_adjacent_ranges() {
    let mut state = MmapState::empty();
    assert_eq!(state.reserve(MMAP_BASE, 2 * PAGE_SIZE), Ok(()));
    assert_eq!(
        state.reserve(MMAP_BASE + PAGE_SIZE, PAGE_SIZE),
        Err(MappingError::Overlap)
    );
    assert_eq!(
        state.reserve(MMAP_BASE, PAGE_SIZE),
        Err(MappingError::Overlap)
    );
    assert_eq!(state.reserve(MMAP_BASE + 2 * PAGE_SIZE, PAGE_SIZE), Ok(()));
    assert_eq!(state.active_region_count(), 2);
}

#[test]
fn lazy_page_accounting_starts_uncommitted_and_records_one_private_frame() {
    let mut state = MmapState::empty();
    assert_eq!(state.reserve(MMAP_BASE, 2 * PAGE_SIZE), Ok(()));
    assert_eq!(state.physical_for_page(MMAP_BASE), Some(0));
    assert_eq!(state.physical_for_page(MMAP_BASE + PAGE_SIZE), Some(0));
    assert!(state.record_frame(MMAP_BASE, 0x1234_5000));
    assert_eq!(state.physical_for_page(MMAP_BASE), Some(0x1234_5000));
    assert_eq!(
        state.page_at_slot(state.page_slot(MMAP_BASE).unwrap()),
        Some((MMAP_BASE, 0x1234_5000))
    );
    assert_eq!(state.mapped_page_count(MMAP_BASE, 2 * PAGE_SIZE), Ok(1));
    assert!(!state.record_frame(MMAP_BASE, 0x1234_6000));
    assert!(!state.record_frame(MMAP_BASE + PAGE_SIZE, 0x1234_5001));
    assert!(!state.record_frame(MMAP_BASE + 3 * PAGE_SIZE, 0x1234_6000));
}

#[test]
fn reclaimed_frame_must_match_the_exact_live_mapping_and_refault_clears_the_marker() {
    let mut state = MmapState::empty();
    assert_eq!(state.reserve(MMAP_BASE, PAGE_SIZE), Ok(()));
    let frame = 0x1234_5000;
    assert!(state.record_frame(MMAP_BASE, frame));
    assert!(!state.was_reclaimed(MMAP_BASE));
    assert!(!state.unrecord_frame(MMAP_BASE, frame + PAGE_SIZE));
    assert!(!state.unrecord_frame(MMAP_BASE + PAGE_SIZE, frame));
    assert!(state.unrecord_frame(MMAP_BASE, frame));
    assert_eq!(state.physical_for_page(MMAP_BASE), Some(0));
    assert!(state.was_reclaimed(MMAP_BASE));
    assert!(!state.unrecord_frame(MMAP_BASE, frame));
    assert!(state.record_frame(MMAP_BASE, frame));
    assert!(!state.was_reclaimed(MMAP_BASE));
    assert_eq!(state.mapped_page_count(MMAP_BASE, PAGE_SIZE), Ok(1));
}

#[test]
fn enforces_global_page_and_region_limits_without_partial_reservations() {
    let mut state = MmapState::empty();
    assert_eq!(
        state.reserve(MMAP_BASE, (MAX_MMAP_PAGES as u64 + 1) * PAGE_SIZE),
        Err(MappingError::NoMemory)
    );
    assert!(state.is_empty());
    for region in 0..4 {
        assert_eq!(
            state.reserve(MMAP_BASE + region * 2 * PAGE_SIZE, PAGE_SIZE),
            Ok(())
        );
    }
    assert_eq!(state.active_region_count(), 4);
    assert_eq!(
        state.reserve(MMAP_BASE + 8 * PAGE_SIZE, PAGE_SIZE),
        Err(MappingError::NoMemory)
    );
    assert!(state.remove_region(MMAP_BASE, PAGE_SIZE));
    assert_eq!(state.reserve(MMAP_BASE + 8 * PAGE_SIZE, PAGE_SIZE), Ok(()));
}

#[test]
fn exact_unmap_rejects_partial_lengths_and_releases_all_accounting_slots() {
    let mut state = MmapState::empty();
    assert_eq!(state.reserve(MMAP_BASE, 2 * PAGE_SIZE), Ok(()));
    assert!(state.record_frame(MMAP_BASE, 0x1234_5000));
    assert!(state.record_frame(MMAP_BASE + PAGE_SIZE, 0x1234_6000));
    assert_eq!(
        state.mapped_page_count(MMAP_BASE, PAGE_SIZE),
        Err(MappingError::NotExactRegion)
    );
    assert!(!state.remove_region(MMAP_BASE, PAGE_SIZE));
    assert_eq!(state.mapped_page_count(MMAP_BASE, 2 * PAGE_SIZE), Ok(2));
    assert!(state.remove_region(MMAP_BASE, 2 * PAGE_SIZE));
    assert!(state.is_empty());
    assert_eq!(state.physical_for_page(MMAP_BASE), None);
    assert!(!state.remove_region(MMAP_BASE, 2 * PAGE_SIZE));
    assert_eq!(state.reserve(MMAP_BASE, 2 * PAGE_SIZE), Ok(()));
    assert_eq!(state.mapped_page_count(MMAP_BASE, 2 * PAGE_SIZE), Ok(0));
}

#[test]
fn independently_created_task_states_allow_same_virtual_range() {
    let mut first = MmapState::empty();
    let mut second = MmapState::empty();
    assert_eq!(first.reserve(MMAP_BASE, PAGE_SIZE), Ok(()));
    assert_eq!(second.reserve(MMAP_BASE, PAGE_SIZE), Ok(()));
    assert!(first.record_frame(MMAP_BASE, 0x1234_5000));
    assert!(second.record_frame(MMAP_BASE, 0x1234_6000));
    assert_ne!(
        first.physical_for_page(MMAP_BASE),
        second.physical_for_page(MMAP_BASE)
    );
}

#[test]
fn read_only_policy_covers_committed_and_lazy_pages_and_cannot_be_restored() {
    let mut state = MmapState::empty();
    assert_eq!(state.reserve(MMAP_BASE, 2 * PAGE_SIZE), Ok(()));
    assert!(state.record_frame(MMAP_BASE, 0x1234_5000));
    assert_eq!(
        state.region_is_read_only(MMAP_BASE, 2 * PAGE_SIZE),
        Some(false)
    );
    assert_eq!(state.page_is_read_only(MMAP_BASE), Some(false));
    assert_eq!(state.page_is_read_only(MMAP_BASE + PAGE_SIZE), Some(false));

    assert!(state.protect_read_only(MMAP_BASE, 2 * PAGE_SIZE));
    assert_eq!(
        state.region_is_read_only(MMAP_BASE, 2 * PAGE_SIZE),
        Some(true)
    );
    assert_eq!(state.page_is_read_only(MMAP_BASE), Some(true));
    assert_eq!(state.page_is_read_only(MMAP_BASE + PAGE_SIZE), Some(true));
    assert_eq!(state.physical_for_page(MMAP_BASE), Some(0x1234_5000));
    assert_eq!(state.physical_for_page(MMAP_BASE + PAGE_SIZE), Some(0));
    assert!(!state.protect_read_only(MMAP_BASE, 2 * PAGE_SIZE));
}

#[test]
fn rejected_read_only_requests_leave_all_region_and_page_state_unchanged() {
    let mut state = MmapState::empty();
    assert_eq!(state.reserve(MMAP_BASE, 2 * PAGE_SIZE), Ok(()));
    assert_eq!(state.reserve(MMAP_BASE + 4 * PAGE_SIZE, PAGE_SIZE), Ok(()));
    assert!(state.record_frame(MMAP_BASE, 0x1234_5000));
    let before = state;

    assert!(!state.protect_read_only(MMAP_BASE, PAGE_SIZE));
    assert!(!state.protect_read_only(MMAP_BASE + 1, 2 * PAGE_SIZE));
    assert!(!state.protect_read_only(MMAP_BASE, 0));
    assert_eq!(state, before);

    assert!(state.protect_read_only(MMAP_BASE, 2 * PAGE_SIZE));
    let protected = state;
    assert!(!state.protect_read_only(MMAP_BASE, 2 * PAGE_SIZE));
    assert!(!state.protect_read_only(MMAP_BASE + 4 * PAGE_SIZE, PAGE_SIZE - 1));
    assert_eq!(state, protected);
}

#[test]
fn page_policy_rejects_unreserved_and_unaligned_addresses() {
    let mut state = MmapState::empty();
    assert_eq!(state.reserve(MMAP_BASE, PAGE_SIZE), Ok(()));
    assert_eq!(state.page_is_read_only(MMAP_BASE), Some(false));
    assert_eq!(state.page_is_read_only(MMAP_BASE + 1), None);
    assert_eq!(state.page_is_read_only(MMAP_BASE + PAGE_SIZE), None);
}
