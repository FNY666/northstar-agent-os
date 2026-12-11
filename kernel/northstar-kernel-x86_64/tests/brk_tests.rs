#[path = "../src/brk.rs"]
mod brk;

use brk::{covered_pages, transition, BreakTransition, PAGE_SIZE};

const START: u64 = 0x401e_e000;
const LIMIT: u64 = 0x401f_e000;

#[test]
fn zero_queries_and_valid_growth_return_the_effective_break() {
    assert_eq!(
        transition(START, LIMIT, START, 0),
        Some(BreakTransition {
            previous: START,
            next: START,
            release_start: 0,
            release_end: 0,
        })
    );
    assert_eq!(
        transition(START, LIMIT, START, START + PAGE_SIZE + 7)
            .unwrap()
            .next,
        START + PAGE_SIZE + 7
    );
}

#[test]
fn inclusive_heap_limit_covers_exactly_sixteen_pages() {
    let transition = transition(START, LIMIT, START, LIMIT).unwrap();
    assert_eq!(transition.next, LIMIT);
    assert_eq!(covered_pages(START, transition.next), Some(16));
}

#[test]
fn invalid_growth_and_underflow_are_rejected_without_a_transition() {
    for request in [START - 1, LIMIT + 1, u64::MAX] {
        assert_eq!(transition(START, LIMIT, START + 9, request), None);
    }
}

#[test]
fn shrinking_inside_a_page_keeps_that_page_mapped() {
    let current = START + 2 * PAGE_SIZE + 100;
    let shrink = transition(START, LIMIT, current, START + 2 * PAGE_SIZE + 1).unwrap();
    assert_eq!(shrink.release_start, 0);
    assert_eq!(shrink.release_end, 0);
    assert_eq!(covered_pages(START, shrink.next), Some(3));
}

#[test]
fn shrinking_to_a_boundary_releases_only_whole_trailing_pages() {
    let current = START + 3 * PAGE_SIZE + 17;
    let new_break = START + PAGE_SIZE;
    let shrink = transition(START, LIMIT, current, new_break).unwrap();
    assert_eq!(shrink.release_start, new_break);
    assert_eq!(shrink.release_end, START + 4 * PAGE_SIZE);
    assert_eq!(covered_pages(START, new_break), Some(1));
}

#[test]
fn shrinking_within_the_first_page_releases_later_pages_but_keeps_the_partial_page() {
    let current = START + 2 * PAGE_SIZE;
    let new_break = START + 1;
    let shrink = transition(START, LIMIT, current, new_break).unwrap();
    assert_eq!(shrink.release_start, START + PAGE_SIZE);
    assert_eq!(shrink.release_end, current);
    assert_eq!(covered_pages(START, new_break), Some(1));
}

#[test]
fn malformed_heap_state_is_rejected() {
    assert_eq!(transition(START + 1, LIMIT, START + 1, START + 2), None);
    assert_eq!(transition(START, START, START, START), None);
    assert_eq!(transition(START, LIMIT, START - 1, 0), None);
    assert_eq!(covered_pages(START + 1, START + 2), None);
    assert_eq!(covered_pages(START + PAGE_SIZE, START), None);
}
