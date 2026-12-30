//! x86-64 leaf page-table entry construction for supervisor and user mappings.
//!
//! The ELF loader rejects non-readable PT_LOAD segments because x86-64 user
//! mappings do not have a leaf bit that disables reads while allowing execution.

use crate::elf_loader::{PF_R, PF_W, PF_X};

const PAGE_MASK: u64 = 0xfff;
const ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
const PRESENT: u64 = 1 << 0;
const WRITABLE: u64 = 1 << 1;
const USER: u64 = 1 << 2;
pub const NO_EXECUTE: u64 = 1 << 63;

/// Build a present supervisor leaf without permitting a writable-executable page.
///
/// Non-executable pages require NX support; executable pages are always read-only.
pub fn supervisor_leaf_entry(
    physical_page: u64,
    writable: bool,
    executable: bool,
    nx_enabled: bool,
) -> Option<u64> {
    if physical_page & PAGE_MASK != 0 || physical_page & !ADDRESS_MASK != 0 {
        return None;
    }
    if writable && executable || !executable && !nx_enabled {
        return None;
    }

    let mut entry = physical_page | PRESENT;
    if writable {
        entry |= WRITABLE;
    }
    if !executable {
        entry |= NO_EXECUTE;
    }
    Some(entry)
}

/// Build a present user leaf for one ELF page or kernel-created user page.
///
/// Returns `None` for malformed permissions/addresses. When NX is unavailable,
/// non-executable mappings are refused rather than silently becoming executable.
pub fn user_leaf_entry(physical_page: u64, flags: u32, nx_enabled: bool) -> Option<u64> {
    if physical_page & PAGE_MASK != 0 || physical_page & !ADDRESS_MASK != 0 {
        return None;
    }
    if flags & !(PF_R | PF_W | PF_X) != 0
        || flags & PF_R == 0
        || flags & (PF_W | PF_X) == (PF_W | PF_X)
    {
        return None;
    }
    if flags & PF_X == 0 && !nx_enabled {
        return None;
    }

    let mut entry = physical_page | PRESENT | USER;
    if flags & PF_W != 0 {
        entry |= WRITABLE;
    }
    if flags & PF_X == 0 {
        entry |= NO_EXECUTE;
    }
    Some(entry)
}
