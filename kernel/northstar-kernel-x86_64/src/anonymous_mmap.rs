//! Fixed-capacity policy and per-task accounting for private anonymous mappings.
//!
//! The ABI accepts exact page-aligned addresses inside a dedicated user VA window.
//! Regions reserve virtual addresses only; physical pages are recorded lazily after
//! a valid CPL3 non-present data fault has allocated and zeroed a frame.

pub const PAGE_SIZE: u64 = 4096;
pub const MMAP_BASE: u64 = 0x4020_0000;
pub const MMAP_END: u64 = 0x4040_0000;
pub const MAX_MMAP_PAGES: usize = 16;
pub const MAX_MMAP_REGIONS: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MappingError {
    MisalignedAddress,
    InvalidLength,
    AddressOverflow,
    OutOfRange,
    Overlap,
    NoMemory,
    NotExactRegion,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Region {
    start: u64,
    length: u64,
    read_only: bool,
}

const EMPTY_REGION: Region = Region {
    start: 0,
    length: 0,
    read_only: false,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Page {
    virtual_address: u64,
    physical_address: u64,
    reclaimed: bool,
}

const EMPTY_PAGE: Page = Page {
    virtual_address: 0,
    physical_address: 0,
    reclaimed: false,
};

/// Per-task virtual reservations and the physical frames committed by page faults.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MmapState {
    regions: [Region; MAX_MMAP_REGIONS],
    pages: [Page; MAX_MMAP_PAGES],
}

impl MmapState {
    pub const fn empty() -> Self {
        Self {
            regions: [EMPTY_REGION; MAX_MMAP_REGIONS],
            pages: [EMPTY_PAGE; MAX_MMAP_PAGES],
        }
    }

    /// Reserve an exact private anonymous range without allocating data frames.
    pub fn reserve(&mut self, start: u64, length: u64) -> Result<(), MappingError> {
        if start & (PAGE_SIZE - 1) != 0 {
            return Err(MappingError::MisalignedAddress);
        }
        if length == 0 || length & (PAGE_SIZE - 1) != 0 {
            return Err(MappingError::InvalidLength);
        }
        let end = start
            .checked_add(length)
            .ok_or(MappingError::AddressOverflow)?;
        if start < MMAP_BASE || end > MMAP_END || end <= start {
            return Err(MappingError::OutOfRange);
        }
        if self.regions.iter().any(|region| {
            region.length != 0
                && start < region.start.saturating_add(region.length)
                && region.start < end
        }) {
            return Err(MappingError::Overlap);
        }
        let region_slot = self
            .regions
            .iter()
            .position(|region| region.length == 0)
            .ok_or(MappingError::NoMemory)?;
        let page_count = usize::try_from(length / PAGE_SIZE).map_err(|_| MappingError::NoMemory)?;
        let mut free_slots = [usize::MAX; MAX_MMAP_PAGES];
        let mut found = 0usize;
        for (slot, page) in self.pages.iter().enumerate() {
            if page.virtual_address == 0 && found < page_count {
                free_slots[found] = slot;
                found += 1;
            }
        }
        if found != page_count {
            return Err(MappingError::NoMemory);
        }

        self.regions[region_slot] = Region {
            start,
            length,
            read_only: false,
        };
        for offset in 0..page_count {
            let slot = free_slots[offset];
            self.pages[slot] = Page {
                virtual_address: start + offset as u64 * PAGE_SIZE,
                physical_address: 0,
                reclaimed: false,
            };
        }
        Ok(())
    }

    /// Find the page-accounting slot for a reserved page, if any.
    pub fn page_slot(&self, page_address: u64) -> Option<usize> {
        if page_address & (PAGE_SIZE - 1) != 0 {
            return None;
        }
        self.pages
            .iter()
            .position(|page| page.virtual_address == page_address)
    }

    /// Return the physical page for a reserved address; zero means still lazy.
    pub fn physical_for_page(&self, page_address: u64) -> Option<u64> {
        self.page_slot(page_address)
            .map(|slot| self.pages[slot].physical_address)
    }

    /// Return a reserved page slot's VA and recorded frame, including lazy pages.
    pub fn page_at_slot(&self, slot: usize) -> Option<(u64, u64)> {
        let page = self.pages.get(slot)?;
        (page.virtual_address != 0).then_some((page.virtual_address, page.physical_address))
    }

    /// Whether this page was previously evicted as a clean zero-fill page.
    #[cfg(any(test, northstar_anon_reclaim_test))]
    pub fn was_reclaimed(&self, page_address: u64) -> bool {
        self.page_slot(page_address)
            .is_some_and(|slot| self.pages[slot].reclaimed)
    }

    /// Record a successfully allocated private frame for one still-lazy page.
    pub fn record_frame(&mut self, page_address: u64, physical_address: u64) -> bool {
        if physical_address == 0 || physical_address & (PAGE_SIZE - 1) != 0 {
            return false;
        }
        let Some(slot) = self.page_slot(page_address) else {
            return false;
        };
        if self.pages[slot].physical_address != 0 {
            return false;
        }
        self.pages[slot].physical_address = physical_address;
        self.pages[slot].reclaimed = false;
        true
    }

    /// Return an accounted frame to the lazy state after kernel PTE teardown.
    pub fn unrecord_frame(&mut self, page_address: u64, physical_address: u64) -> bool {
        if physical_address == 0 || physical_address & (PAGE_SIZE - 1) != 0 {
            return false;
        }
        let Some(slot) = self.page_slot(page_address) else {
            return false;
        };
        if self.pages[slot].physical_address != physical_address {
            return false;
        }
        self.pages[slot].physical_address = 0;
        self.pages[slot].reclaimed = true;
        true
    }

    /// Check that `(start, length)` names one complete active reservation.
    pub fn exact_region(&self, start: u64, length: u64) -> bool {
        self.regions
            .iter()
            .any(|region| region.start == start && region.length == length)
    }

    /// Return whether one exact active reservation has been made read-only.
    pub fn region_is_read_only(&self, start: u64, length: u64) -> Option<bool> {
        self.regions
            .iter()
            .find(|region| region.start == start && region.length == length)
            .map(|region| region.read_only)
    }

    /// Return the write policy for an exact page in an active reservation.
    pub fn page_is_read_only(&self, page_address: u64) -> Option<bool> {
        self.page_slot(page_address)?;
        self.regions
            .iter()
            .find(|region| {
                let Some(end) = region.start.checked_add(region.length) else {
                    return false;
                };
                region.length != 0 && page_address >= region.start && page_address < end
            })
            .map(|region| region.read_only)
    }

    /// Apply the only supported protection transition to one exact region.
    /// A second call is rejected; permissions can never be restored here.
    pub fn protect_read_only(&mut self, start: u64, length: u64) -> bool {
        let Some(region) = self
            .regions
            .iter_mut()
            .find(|region| region.start == start && region.length == length)
        else {
            return false;
        };
        if region.read_only {
            return false;
        }
        region.read_only = true;
        true
    }

    pub fn active_region_count(&self) -> usize {
        self.regions
            .iter()
            .filter(|region| region.length != 0)
            .count()
    }

    pub fn mapped_page_count(&self, start: u64, length: u64) -> Result<usize, MappingError> {
        if !self.exact_region(start, length) {
            return Err(MappingError::NotExactRegion);
        }
        let end = start + length;
        Ok(self
            .pages
            .iter()
            .filter(|page| {
                page.virtual_address >= start
                    && page.virtual_address < end
                    && page.physical_address != 0
            })
            .count())
    }

    /// Drop a reservation and its page-accounting slots after the kernel has
    /// validated and released all physical frames for the region.
    pub fn remove_region(&mut self, start: u64, length: u64) -> bool {
        let Some(region_slot) = self
            .regions
            .iter()
            .position(|region| region.start == start && region.length == length)
        else {
            return false;
        };
        let Some(end) = start.checked_add(length) else {
            return false;
        };
        for page in &mut self.pages {
            if page.virtual_address >= start && page.virtual_address < end {
                *page = EMPTY_PAGE;
            }
        }
        self.regions[region_slot] = EMPTY_REGION;
        true
    }

    pub fn is_empty(&self) -> bool {
        self.active_region_count() == 0 && self.pages.iter().all(|page| page.virtual_address == 0)
    }
}

impl Default for MmapState {
    fn default() -> Self {
        Self::empty()
    }
}
