//! Fail-closed eligibility checks for reclaiming anonymous zero-fill pages.
//!
//! A page is safe to discard only while its owning ledger still identifies the
//! same frame, the leaf PTE is an ordinary user-writable NX mapping, and x86 has
//! not set the hardware Dirty bit since the frame was zero-filled.

pub const PAGE_ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITABLE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_ACCESSED: u64 = 1 << 5;
pub const PTE_DIRTY: u64 = 1 << 6;
pub const PTE_NO_EXECUTE: u64 = 1 << 63;

/// Whether an accounted anonymous page is still provably its original zero page.
///
/// The caller must also prove that the VA belongs to a live heap or mmap ledger.
/// Only Accessed and Dirty hardware-maintained bits are admitted beyond the
/// required mapping flags; unexpected software or cache-policy bits fail closed.
pub fn clean_zero_page_candidate(
    entry: u64,
    accounted_frame: u64,
    nx_enabled: bool,
    owned_frame_occurrences: usize,
) -> bool {
    let required = PTE_PRESENT | PTE_WRITABLE | PTE_USER;
    let allowed = PAGE_ADDRESS_MASK | required | PTE_ACCESSED | PTE_DIRTY | PTE_NO_EXECUTE;
    accounted_frame != 0
        && accounted_frame & 0xfff == 0
        && owned_frame_occurrences == 1
        && entry & PAGE_ADDRESS_MASK == accounted_frame
        && entry & required == required
        && entry & PTE_DIRTY == 0
        && entry & !allowed == 0
        && (entry & PTE_NO_EXECUTE != 0) == nx_enabled
}

#[cfg(test)]
mod tests {
    use super::{
        clean_zero_page_candidate, PTE_ACCESSED, PTE_DIRTY, PTE_NO_EXECUTE, PTE_PRESENT, PTE_USER,
        PTE_WRITABLE,
    };

    const FRAME: u64 = 0x0123_4000;
    const NX: u64 = PTE_NO_EXECUTE;
    const BASE: u64 = FRAME | PTE_PRESENT | PTE_WRITABLE | PTE_USER | NX;

    #[test]
    fn accepts_only_a_well_owned_clean_zero_fill_user_page() {
        assert!(clean_zero_page_candidate(BASE, FRAME, true, 1));
        assert!(clean_zero_page_candidate(
            BASE | PTE_ACCESSED,
            FRAME,
            true,
            1
        ));
    }

    #[test]
    fn rejects_written_pages_and_pages_without_matching_unique_ownership() {
        assert!(!clean_zero_page_candidate(BASE | PTE_DIRTY, FRAME, true, 1));
        assert!(!clean_zero_page_candidate(BASE, FRAME, true, 0));
        assert!(!clean_zero_page_candidate(BASE, FRAME, true, 2));
        assert!(!clean_zero_page_candidate(BASE, FRAME + 0x1000, true, 1));
        assert!(!clean_zero_page_candidate(BASE, FRAME | 1, true, 1));
    }

    #[test]
    fn rejects_non_user_non_writable_executable_or_unknown_leaf_entries() {
        assert!(!clean_zero_page_candidate(BASE & !PTE_USER, FRAME, true, 1));
        assert!(!clean_zero_page_candidate(
            BASE & !PTE_WRITABLE,
            FRAME,
            true,
            1
        ));
        assert!(!clean_zero_page_candidate(
            BASE & !PTE_NO_EXECUTE,
            FRAME,
            true,
            1
        ));
        assert!(!clean_zero_page_candidate(BASE | (1 << 3), FRAME, true, 1));
        assert!(!clean_zero_page_candidate(BASE | (1 << 9), FRAME, true, 1));
        assert!(!clean_zero_page_candidate(BASE, FRAME, false, 1));
    }

    #[test]
    fn rejects_absent_and_misaligned_backing_frames() {
        assert!(!clean_zero_page_candidate(0, FRAME, true, 1));
        assert!(!clean_zero_page_candidate(BASE, 0, true, 1));
        assert!(!clean_zero_page_candidate(BASE, FRAME + 1, true, 1));
    }
}
