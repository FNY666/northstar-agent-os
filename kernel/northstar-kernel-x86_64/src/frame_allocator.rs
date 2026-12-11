//! A bounded physical page-frame allocator for the current QEMU PC memory map.
//!
//! The managed range is deliberately limited to RAM verified by this kernel's
//! QEMU `-m 64M` boot profile. Low memory, the BIOS staging ELF, boot stacks,
//! kernel image, and kernel BSS are outside this pool. This is not an E820 or
//! general-purpose physical memory manager.

pub const PAGE_SIZE: usize = 4096;
pub const FRAME_POOL_START: u64 = 0x0010_0000;
pub const FRAME_POOL_END: u64 = 0x0400_0000;
pub const FRAME_COUNT: usize = ((FRAME_POOL_END - FRAME_POOL_START) as usize) / PAGE_SIZE;
const BITMAP_WORD_BITS: usize = u64::BITS as usize;
const BITMAP_WORDS: usize = (FRAME_COUNT + BITMAP_WORD_BITS - 1) / BITMAP_WORD_BITS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FreeError {
    OutOfRange,
    AlreadyFree,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LimitError {
    ZeroFrames,
    AbovePoolCapacity,
}

/// Fixed-capacity bitmap allocator. A set bit means that the frame is free.
/// Frame numbers are relative to [`FRAME_POOL_START`].
pub struct FrameAllocator {
    free_bitmap: [u64; BITMAP_WORDS],
    frame_count: usize,
    free_count: usize,
}

impl FrameAllocator {
    /// Make the complete documented QEMU pool available.
    pub const fn new() -> Self {
        Self {
            free_bitmap: [u64::MAX; BITMAP_WORDS],
            frame_count: FRAME_COUNT,
            free_count: FRAME_COUNT,
        }
    }

    /// Make a smaller prefix available for bounded exhaustion testing.
    pub fn with_limit(frame_count: usize) -> Result<Self, LimitError> {
        if frame_count == 0 {
            return Err(LimitError::ZeroFrames);
        }
        if frame_count > FRAME_COUNT {
            return Err(LimitError::AbovePoolCapacity);
        }
        let mut allocator = Self {
            free_bitmap: [0; BITMAP_WORDS],
            frame_count,
            free_count: frame_count,
        };
        for frame in 0..frame_count {
            allocator.set_free(frame, true);
        }
        Ok(allocator)
    }

    pub const fn total_count(&self) -> usize {
        self.frame_count
    }

    pub const fn free_count(&self) -> usize {
        self.free_count
    }

    /// Allocate the lowest-numbered free frame; the return value is a frame index.
    pub fn allocate(&mut self) -> Option<usize> {
        if self.free_count == 0 {
            return None;
        }
        for frame in 0..self.frame_count {
            if self.is_free(frame) {
                self.set_free(frame, false);
                self.free_count -= 1;
                return Some(frame);
            }
        }
        None
    }

    /// Return a frame index to the pool. A repeated release is rejected.
    pub fn release(&mut self, frame: usize) -> Result<(), FreeError> {
        if frame >= self.frame_count {
            return Err(FreeError::OutOfRange);
        }
        if self.is_free(frame) {
            return Err(FreeError::AlreadyFree);
        }
        self.set_free(frame, true);
        self.free_count += 1;
        Ok(())
    }

    pub fn physical_address(frame: usize) -> Option<u64> {
        if frame >= FRAME_COUNT {
            return None;
        }
        Some(FRAME_POOL_START + (frame as u64) * PAGE_SIZE as u64)
    }

    pub fn frame_index(physical_address: u64) -> Option<usize> {
        if physical_address < FRAME_POOL_START
            || physical_address >= FRAME_POOL_END
            || physical_address & (PAGE_SIZE as u64 - 1) != 0
        {
            return None;
        }
        Some(((physical_address - FRAME_POOL_START) / PAGE_SIZE as u64) as usize)
    }

    fn is_free(&self, frame: usize) -> bool {
        let word = frame / BITMAP_WORD_BITS;
        let bit = frame % BITMAP_WORD_BITS;
        self.free_bitmap[word] & (1u64 << bit) != 0
    }

    fn set_free(&mut self, frame: usize, free: bool) {
        let word = frame / BITMAP_WORD_BITS;
        let bit = frame % BITMAP_WORD_BITS;
        if free {
            self.free_bitmap[word] |= 1u64 << bit;
        } else {
            self.free_bitmap[word] &= !(1u64 << bit);
        }
    }
}

/// Clear a full page before it is handed to a task or page-table builder.
pub fn zero_frame(frame: &mut [u8; PAGE_SIZE]) {
    frame.fill(0);
}
