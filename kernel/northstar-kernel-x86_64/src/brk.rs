//! Pure validation and page-range calculations for the bounded user `brk` ABI.

pub const PAGE_SIZE: u64 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BreakTransition {
    pub previous: u64,
    pub next: u64,
    /// Mapped heap pages in `[release_start, release_end)` must be reclaimed.
    pub release_start: u64,
    pub release_end: u64,
}

/// Validate an absolute break request. `requested == 0` queries the current
/// value. Invalid requests return `None`, allowing the syscall to preserve and
/// return the previous break without partially changing task state.
pub fn transition(
    heap_start: u64,
    heap_limit: u64,
    current: u64,
    requested: u64,
) -> Option<BreakTransition> {
    if heap_start >= heap_limit
        || heap_start & (PAGE_SIZE - 1) != 0
        || current < heap_start
        || current > heap_limit
    {
        return None;
    }

    let next = if requested == 0 {
        current
    } else if requested < heap_start || requested > heap_limit {
        return None;
    } else {
        requested
    };

    let (release_start, release_end) = if next < current {
        let release_start = align_up(next)?;
        let release_end = align_up(current)?;
        if release_start < release_end {
            (release_start, release_end)
        } else {
            (0, 0)
        }
    } else {
        (0, 0)
    };
    Some(BreakTransition {
        previous: current,
        next,
        release_start,
        release_end,
    })
}

/// Number of virtual pages intersecting `[heap_start, heap_break)`.
#[cfg(test)]
pub fn covered_pages(heap_start: u64, heap_break: u64) -> Option<usize> {
    if heap_start & (PAGE_SIZE - 1) != 0 || heap_break < heap_start {
        return None;
    }
    let bytes = heap_break.checked_sub(heap_start)?;
    let pages = bytes.checked_add(PAGE_SIZE - 1)? / PAGE_SIZE;
    usize::try_from(pages).ok()
}

fn align_up(address: u64) -> Option<u64> {
    address
        .checked_add(PAGE_SIZE - 1)
        .map(|value| value & !(PAGE_SIZE - 1))
}
