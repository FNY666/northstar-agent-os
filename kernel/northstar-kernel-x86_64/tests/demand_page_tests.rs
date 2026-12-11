#[path = "../src/demand_page.rs"]
mod demand_page;

use demand_page::{
    candidate_page, MAX_DEMAND_PAGES, PF_INSTRUCTION, PF_PRESENT, PF_RESERVED, PF_USER, PF_WRITE,
};

const START: u64 = 0x401e_e000;
const END: u64 = 0x401f_e000;

#[test]
fn accepts_user_nonpresent_read_and_write_inside_window() {
    assert_eq!(MAX_DEMAND_PAGES, 16);
    assert_eq!(candidate_page(START + 7, PF_USER, START, END), Some(START));
    assert_eq!(
        candidate_page(START + 4096 + 0xfff, PF_USER | PF_WRITE, START, END),
        Some(START + 4096)
    );
}

#[test]
fn rejects_protection_faults_and_non_user_or_instruction_accesses() {
    for error in [
        PF_PRESENT | PF_USER,
        PF_PRESENT | PF_USER | PF_WRITE,
        PF_RESERVED | PF_USER,
        PF_INSTRUCTION | PF_USER,
        (1 << 5) | PF_USER,
        0,
        PF_WRITE,
    ] {
        assert_eq!(
            candidate_page(START, error, START, END),
            None,
            "error={error:#x}"
        );
    }
}

#[test]
fn rejects_addresses_outside_window_and_malformed_window() {
    assert_eq!(candidate_page(START - 1, PF_USER, START, END), None);
    assert_eq!(candidate_page(END, PF_USER, START, END), None);
    assert_eq!(candidate_page(START, PF_USER, START + 1, END), None);
    assert_eq!(candidate_page(START, PF_USER, END, START), None);
}

#[test]
fn accepts_only_fault_addresses_below_an_unaligned_current_break() {
    let current_break = START + 2 * 4096 + 17;
    assert_eq!(
        candidate_page(current_break - 1, PF_USER, START, current_break),
        Some(START + 2 * 4096)
    );
    assert_eq!(
        candidate_page(current_break, PF_USER, START, current_break),
        None
    );
}
