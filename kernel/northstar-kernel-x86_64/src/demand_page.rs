//! Validation helpers for bounded user-mode demand-zero page faults.

pub const PAGE_SIZE: u64 = 4096;
pub const MAX_DEMAND_PAGES: usize = 16;
pub const PF_PRESENT: u64 = 1 << 0;
pub const PF_WRITE: u64 = 1 << 1;
pub const PF_USER: u64 = 1 << 2;
pub const PF_RESERVED: u64 = 1 << 3;
pub const PF_INSTRUCTION: u64 = 1 << 4;

/// Return the page-aligned virtual address eligible for anonymous zero-fill.
///
/// Only non-present user data accesses below the current break and inside the
/// reserved heap window are eligible. The heap start is page-aligned; the break
/// may be byte-granular. Protection faults, reserved-bit faults, supervisor
/// faults, and instruction fetches remain ordinary contained task faults.
pub fn candidate_page(
    fault_address: u64,
    error_code: u64,
    heap_start: u64,
    heap_end: u64,
) -> Option<u64> {
    if heap_start >= heap_end
        || heap_start & (PAGE_SIZE - 1) != 0
        || heap_end <= heap_start
        || error_code & !(PF_USER | PF_WRITE) != 0
        || error_code & (PF_PRESENT | PF_USER | PF_RESERVED | PF_INSTRUCTION) != PF_USER
        || fault_address < heap_start
        || fault_address >= heap_end
    {
        return None;
    }
    Some(fault_address & !(PAGE_SIZE - 1))
}
