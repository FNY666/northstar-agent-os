#[path = "../src/frame_allocator.rs"]
mod frame_allocator;

use frame_allocator::{
    zero_frame, FreeError, FrameAllocator, LimitError, FRAME_COUNT, FRAME_POOL_END,
    FRAME_POOL_START, PAGE_SIZE,
};

#[test]
fn physical_pool_boundaries_are_page_aligned_and_exclusive_at_end() {
    assert_eq!((FRAME_POOL_END - FRAME_POOL_START) as usize / PAGE_SIZE, FRAME_COUNT);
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
fn allocator_limits_are_checked() {
    assert_eq!(FrameAllocator::with_limit(0).err(), Some(LimitError::ZeroFrames));
    assert_eq!(
        FrameAllocator::with_limit(FRAME_COUNT + 1).err(),
        Some(LimitError::AbovePoolCapacity)
    );
    let mut full_pool = FrameAllocator::new();
    assert_eq!(full_pool.total_count(), FRAME_COUNT);
    assert_eq!(full_pool.free_count(), FRAME_COUNT);
    assert_eq!(full_pool.allocate(), Some(0));
}

#[test]
fn zero_frame_clears_every_byte_before_reuse() {
    let mut page = [0xa5; PAGE_SIZE];
    zero_frame(&mut page);
    assert!(page.iter().all(|byte| *byte == 0));
}
