//! A bounded physical page-frame allocator populated from the BIOS E820 map.
//!
//! This version manages only complete 4 KiB pages in `[1 MiB, 1 GiB)`. E820
//! entries above that range are counted but capped from allocation. A page
//! enters the pool only when one enabled E820 type-1 entry covers it completely
//! and no explicit boot/kernel reservation intersects it.

pub const PAGE_SIZE: usize = 4096;
pub const FRAME_POOL_START: u64 = 0x0010_0000;
pub const FRAME_POOL_END: u64 = 0x4000_0000;
pub const FRAME_COUNT: usize = ((FRAME_POOL_END - FRAME_POOL_START) as usize) / PAGE_SIZE;
pub const MAX_E820_ENTRIES: usize = 32;
pub const E820_ENTRY_SIZE: usize = 24;
pub const E820_HANDOFF_MAGIC: u32 = 0x3032_3845; // "E820" in little-endian memory
pub const E820_STATUS_OK: u32 = 0;
pub const E820_STATUS_UNSUPPORTED: u32 = 1;
pub const E820_STATUS_OVERFLOW: u32 = 2;
pub const E820_STATUS_MALFORMED: u32 = 3;

const BITMAP_WORD_BITS: usize = u64::BITS as usize;
const BITMAP_WORDS: usize = (FRAME_COUNT + BITMAP_WORD_BITS - 1) / BITMAP_WORD_BITS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct E820Header {
    pub magic: u32,
    pub status: u32,
    pub count: u32,
    /// The kernel handoff normalizes every BIOS 20- or 24-byte response to 24 bytes.
    pub entry_size: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct E820Entry {
    pub base: u64,
    pub length: u64,
    pub kind: u32,
    pub attributes: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhysicalRange {
    pub start: u64,
    /// Exclusive end address.
    pub end: u64,
}

impl PhysicalRange {
    pub const fn new(start: u64, end: u64) -> Self {
        Self { start, end }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MapError {
    BadSignature,
    Unsupported,
    EntryOverflow,
    BootMalformed,
    Missing,
    TooManyEntries,
    InvalidEntrySize,
    Truncated,
    ZeroLength,
    AddressOverflow,
    Overlap,
    InvalidReservation,
    NoUsableFrames,
    InsufficientUsableFrames,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FreeError {
    OutOfRange,
    AlreadyFree,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LimitError {
    ZeroFrames,
    AbovePoolCapacity,
}

/// Fixed-capacity bitmap allocator. `managed_bitmap` records the immutable set
/// of E820-verified frames; `free_bitmap` is its mutable allocation state.
pub struct FrameAllocator {
    managed_bitmap: [u64; BITMAP_WORDS],
    free_bitmap: [u64; BITMAP_WORDS],
    managed_count: usize,
    free_count: usize,
    e820_ranges_above_cap: usize,
    e820_bytes_above_cap: u64,
}

impl FrameAllocator {
    /// Fail-closed empty allocator, suitable for static initialization.
    pub const fn empty() -> Self {
        Self {
            managed_bitmap: [0; BITMAP_WORDS],
            free_bitmap: [0; BITMAP_WORDS],
            managed_count: 0,
            free_count: 0,
            e820_ranges_above_cap: 0,
            e820_bytes_above_cap: 0,
        }
    }

    /// Make a small low-address prefix available for isolated allocator tests.
    #[cfg(test)]
    pub fn with_limit(frame_count: usize) -> Result<Self, LimitError> {
        if frame_count == 0 {
            return Err(LimitError::ZeroFrames);
        }
        if frame_count > FRAME_COUNT {
            return Err(LimitError::AbovePoolCapacity);
        }
        let mut allocator = Self::empty();
        for frame in 0..frame_count {
            allocator.set_managed(frame, true);
            allocator.set_free(frame, true);
        }
        allocator.managed_count = frame_count;
        allocator.free_count = frame_count;
        Ok(allocator)
    }

    /// Validate the BIOS handoff and build the allocator from E820 type-1 RAM.
    ///
    /// `entries` is a bounded byte view of the normalized 24-byte handoff
    /// records. Non-usable entries are retained for overlap validation but are
    /// never allocatable. `reserved` overlays kernel and boot-owned ranges onto
    /// firmware-usable RAM. `limit` is only for bounded QEMU allocator tests;
    /// it retains the lowest-address eligible frames and never invents RAM.
    #[cfg(test)]
    pub fn from_e820(
        header: E820Header,
        entries: &[u8],
        reserved: &[PhysicalRange],
        limit: Option<usize>,
    ) -> Result<Self, MapError> {
        let mut allocator = Self::empty();
        allocator.populate_from_e820(header, entries, reserved, limit)?;
        Ok(allocator)
    }

    /// Initialize an existing allocator in place, avoiding a large stack copy
    /// of both 1-GiB-pool bitmaps during the freestanding kernel boot path.
    pub fn initialize_from_e820(
        &mut self,
        header: E820Header,
        entries: &[u8],
        reserved: &[PhysicalRange],
        limit: Option<usize>,
    ) -> Result<(), MapError> {
        self.managed_bitmap.fill(0);
        self.free_bitmap.fill(0);
        self.managed_count = 0;
        self.free_count = 0;
        self.e820_ranges_above_cap = 0;
        self.e820_bytes_above_cap = 0;
        let result = self.populate_from_e820(header, entries, reserved, limit);
        if result.is_err() {
            self.managed_bitmap.fill(0);
            self.free_bitmap.fill(0);
            self.managed_count = 0;
            self.free_count = 0;
            self.e820_ranges_above_cap = 0;
            self.e820_bytes_above_cap = 0;
        }
        result
    }

    fn populate_from_e820(
        &mut self,
        header: E820Header,
        entries: &[u8],
        reserved: &[PhysicalRange],
        limit: Option<usize>,
    ) -> Result<(), MapError> {
        if header.magic != E820_HANDOFF_MAGIC {
            return Err(MapError::BadSignature);
        }
        match header.status {
            E820_STATUS_OK => {}
            E820_STATUS_UNSUPPORTED => return Err(MapError::Unsupported),
            E820_STATUS_OVERFLOW => return Err(MapError::EntryOverflow),
            E820_STATUS_MALFORMED => return Err(MapError::BootMalformed),
            _ => return Err(MapError::BootMalformed),
        }
        if header.count == 0 {
            return Err(MapError::Missing);
        }
        let count = header.count as usize;
        if count > MAX_E820_ENTRIES {
            return Err(MapError::TooManyEntries);
        }
        if header.entry_size as usize != E820_ENTRY_SIZE {
            return Err(MapError::InvalidEntrySize);
        }
        let required = count
            .checked_mul(E820_ENTRY_SIZE)
            .ok_or(MapError::TooManyEntries)?;
        if entries.len() < required {
            return Err(MapError::Truncated);
        }
        if reserved.iter().any(|range| range.start >= range.end) {
            return Err(MapError::InvalidReservation);
        }
        if let Some(frame_limit) = limit {
            if frame_limit == 0 {
                return Err(MapError::NoUsableFrames);
            }
            if frame_limit > FRAME_COUNT {
                return Err(MapError::TooManyEntries);
            }
        }
        for index in 0..count {
            let offset = index * E820_ENTRY_SIZE;
            let current = decode_e820_entry(&entries[offset..offset + E820_ENTRY_SIZE])
                .ok_or(MapError::Truncated)?;
            let end = current
                .base
                .checked_add(current.length)
                .ok_or(MapError::AddressOverflow)?;
            if current.length == 0 {
                return Err(MapError::ZeroLength);
            }

            // BIOS maps are expected to describe disjoint intervals. Reject
            // overlap instead of relying on ordering or precedence rules.
            for previous_index in 0..index {
                let previous_offset = previous_index * E820_ENTRY_SIZE;
                let previous =
                    decode_e820_entry(&entries[previous_offset..previous_offset + E820_ENTRY_SIZE])
                        .ok_or(MapError::Truncated)?;
                let previous_end = previous
                    .base
                    .checked_add(previous.length)
                    .ok_or(MapError::AddressOverflow)?;
                if current.base < previous_end && previous.base < end {
                    return Err(MapError::Overlap);
                }
            }

            // Count every E820 entry with bytes above the managed ceiling,
            // including reserved/non-usable ranges. Those bytes are never
            // represented in the allocator bitmap.
            if end > FRAME_POOL_END {
                let above_start = current.base.max(FRAME_POOL_END);
                self.e820_ranges_above_cap += 1;
                self.e820_bytes_above_cap = self
                    .e820_bytes_above_cap
                    .checked_add(end - above_start)
                    .ok_or(MapError::AddressOverflow)?;
            }

            // Type 1 is usable RAM. For 24-byte BIOS records, bit 0 of the
            // extended attributes marks the range enabled. Twenty-byte BIOS
            // records are normalized by boot.S with this bit set.
            if current.kind != 1 || current.attributes & 1 == 0 {
                continue;
            }
            let clipped_start = current.base.max(FRAME_POOL_START);
            let clipped_end = end.min(FRAME_POOL_END);
            if clipped_start >= clipped_end {
                continue;
            }
            let page = PAGE_SIZE as u64;
            let first_page = clipped_start
                .checked_add(page - 1)
                .ok_or(MapError::AddressOverflow)?
                & !(page - 1);
            let end_page = clipped_end & !(page - 1);
            let mut address = first_page;
            while address < end_page {
                let frame = Self::frame_index(address).ok_or(MapError::AddressOverflow)?;
                let frame_end = address + page;
                let reserved_overlap = reserved
                    .iter()
                    .any(|range| address < range.end && range.start < frame_end);
                if !reserved_overlap && !self.is_managed(frame) {
                    self.set_managed(frame, true);
                    self.set_free(frame, true);
                    self.managed_count += 1;
                    self.free_count += 1;
                }
                address += page;
            }
        }

        if self.managed_count == 0 {
            return Err(MapError::NoUsableFrames);
        }
        if let Some(frame_limit) = limit {
            if self.managed_count < frame_limit {
                return Err(MapError::InsufficientUsableFrames);
            }
            let mut retained = 0usize;
            for frame in 0..FRAME_COUNT {
                if self.is_managed(frame) {
                    retained += 1;
                    if retained > frame_limit {
                        self.set_managed(frame, false);
                        self.set_free(frame, false);
                        self.managed_count -= 1;
                        self.free_count -= 1;
                    }
                }
            }
        }
        Ok(())
    }

    /// Number of E820-verified, non-reserved frames managed by this allocator.
    pub const fn total_count(&self) -> usize {
        self.managed_count
    }

    pub const fn free_count(&self) -> usize {
        self.free_count
    }

    /// Number of E820 entries with a non-empty tail above the 1-GiB cap.
    pub const fn e820_ranges_above_cap(&self) -> usize {
        self.e820_ranges_above_cap
    }

    /// Total E820-described bytes above the 1-GiB cap; never allocatable.
    pub const fn e820_bytes_above_cap(&self) -> u64 {
        self.e820_bytes_above_cap
    }

    /// Whether an aligned frame index belongs to the immutable managed set.
    pub fn is_managed(&self, frame: usize) -> bool {
        frame < FRAME_COUNT && self.bit(&self.managed_bitmap, frame)
    }

    /// Whether an aligned physical page is managed and currently allocated.
    pub fn is_allocated_address(&self, physical_address: u64) -> bool {
        Self::frame_index(physical_address)
            .is_some_and(|frame| self.is_managed(frame) && !self.is_free(frame))
    }

    /// Whether a physical page address belongs to the managed set.
    #[cfg(any(
        test,
        northstar_process_lifecycle_test,
        northstar_user_fault_test,
        northstar_frame_allocator_test,
        northstar_demand_paging_test,
        northstar_brk_test
    ))]
    pub fn is_managed_address(&self, physical_address: u64) -> bool {
        Self::frame_index(physical_address)
            .map(|frame| self.is_managed(frame))
            .unwrap_or(false)
    }

    /// Allocate the lowest-numbered free frame; the return value is a pool index.
    pub fn allocate(&mut self) -> Option<usize> {
        if self.free_count == 0 {
            return None;
        }
        for (word_index, word) in self.free_bitmap.iter().copied().enumerate() {
            if word == 0 {
                continue;
            }
            let frame = word_index * BITMAP_WORD_BITS + word.trailing_zeros() as usize;
            if frame >= FRAME_COUNT {
                return None;
            }
            self.set_free(frame, false);
            self.free_count -= 1;
            return Some(frame);
        }
        None
    }

    /// Allocate a physically contiguous run of free managed frames.
    ///
    /// The run is reserved only after a complete candidate has been found, so
    /// failure leaves the bitmap and free count unchanged.
    #[cfg(any(
        northstar_fat16_boot,
        northstar_process_lifecycle_test,
        northstar_user_fault_test,
        northstar_anon_reclaim_test,
        northstar_mmap_protection_test,
        test
    ))]
    pub fn allocate_contiguous(&mut self, count: usize) -> Option<usize> {
        if count == 0 || count > self.free_count {
            return None;
        }
        let mut run_start = 0usize;
        let mut run_length = 0usize;
        for frame in 0..FRAME_COUNT {
            if self.is_managed(frame) && self.is_free(frame) {
                if run_length == 0 {
                    run_start = frame;
                }
                run_length += 1;
                if run_length == count {
                    for allocated in run_start..run_start + count {
                        self.set_free(allocated, false);
                    }
                    self.free_count -= count;
                    return Some(run_start);
                }
            } else {
                run_length = 0;
            }
        }
        None
    }

    /// Return an allocated managed frame to the pool. Reserved frames cannot be released.
    pub fn release(&mut self, frame: usize) -> Result<(), FreeError> {
        if frame >= FRAME_COUNT || !self.is_managed(frame) {
            return Err(FreeError::OutOfRange);
        }
        if self.is_free(frame) {
            return Err(FreeError::AlreadyFree);
        }
        self.set_free(frame, true);
        self.free_count += 1;
        Ok(())
    }

    /// Release a bounded set of frames atomically with respect to validation.
    /// No bitmap or count changes unless every frame is managed, allocated,
    /// in range, and unique.
    pub fn release_batch(&mut self, frames: &[usize]) -> Result<(), FreeError> {
        for (position, &frame) in frames.iter().enumerate() {
            if frame >= FRAME_COUNT || !self.is_managed(frame) {
                return Err(FreeError::OutOfRange);
            }
            if self.is_free(frame) || frames[..position].contains(&frame) {
                return Err(FreeError::AlreadyFree);
            }
        }
        for &frame in frames {
            self.set_free(frame, true);
        }
        self.free_count += frames.len();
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

    fn bit(&self, bitmap: &[u64; BITMAP_WORDS], frame: usize) -> bool {
        let word = frame / BITMAP_WORD_BITS;
        let bit = frame % BITMAP_WORD_BITS;
        bitmap[word] & (1u64 << bit) != 0
    }

    fn is_free(&self, frame: usize) -> bool {
        self.bit(&self.free_bitmap, frame)
    }

    fn set_managed(&mut self, frame: usize, managed: bool) {
        Self::set_bit(&mut self.managed_bitmap, frame, managed);
    }

    fn set_free(&mut self, frame: usize, free: bool) {
        Self::set_bit(&mut self.free_bitmap, frame, free);
    }

    fn set_bit(bitmap: &mut [u64; BITMAP_WORDS], frame: usize, value: bool) {
        let word = frame / BITMAP_WORD_BITS;
        let bit = frame % BITMAP_WORD_BITS;
        if value {
            bitmap[word] |= 1u64 << bit;
        } else {
            bitmap[word] &= !(1u64 << bit);
        }
    }
}

/// Decode a normalized little-endian 24-byte BIOS E820 record.
pub fn decode_e820_entry(bytes: &[u8]) -> Option<E820Entry> {
    if bytes.len() < E820_ENTRY_SIZE {
        return None;
    }
    Some(E820Entry {
        base: u64::from_le_bytes(bytes[0..8].try_into().ok()?),
        length: u64::from_le_bytes(bytes[8..16].try_into().ok()?),
        kind: u32::from_le_bytes(bytes[16..20].try_into().ok()?),
        attributes: u32::from_le_bytes(bytes[20..24].try_into().ok()?),
    })
}

/// Clear a full page before it is handed to a task or page-table builder.
pub fn zero_frame(frame: &mut [u8; PAGE_SIZE]) {
    frame.fill(0);
}

#[cfg(test)]
mod tests {
    use super::FrameAllocator;

    #[test]
    fn contiguous_allocation_reserves_and_releases_adjacent_frames() {
        let mut allocator = FrameAllocator::with_limit(8).unwrap();
        assert_eq!(allocator.allocate_contiguous(3), Some(0));
        assert_eq!(allocator.free_count(), 5);
        let frames = [0, 1, 2];
        allocator.release_batch(&frames).unwrap();
        assert_eq!(allocator.allocate_contiguous(3), Some(0));
        assert_eq!(allocator.free_count(), 5);
    }

    #[test]
    fn contiguous_allocation_failure_does_not_change_state() {
        let mut allocator = FrameAllocator::with_limit(5).unwrap();
        assert_eq!(allocator.allocate(), Some(0));
        assert_eq!(allocator.allocate(), Some(1));
        assert_eq!(allocator.allocate(), Some(2));
        assert_eq!(allocator.allocate(), Some(3));
        assert_eq!(allocator.allocate_contiguous(2), None);
        assert_eq!(allocator.free_count(), 1);
        assert_eq!(allocator.allocate_contiguous(0), None);
        assert_eq!(allocator.free_count(), 1);
    }

    #[test]
    fn allocated_address_query_tracks_release_and_rejects_invalid_pages() {
        let mut allocator = FrameAllocator::with_limit(2).unwrap();
        let address = FrameAllocator::physical_address(0).unwrap();
        assert!(!allocator.is_allocated_address(address));
        assert!(!allocator.is_allocated_address(address + 1));
        assert!(!allocator.is_allocated_address(address + 2 * super::PAGE_SIZE as u64));
        assert_eq!(allocator.allocate(), Some(0));
        assert!(allocator.is_allocated_address(address));
        allocator.release(0).unwrap();
        assert!(!allocator.is_allocated_address(address));
    }
}
