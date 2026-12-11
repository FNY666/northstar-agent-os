#[path = "../src/elf_loader.rs"]
mod elf_loader;
#[path = "../src/page_table.rs"]
mod page_table;

use elf_loader::{PF_R, PF_W, PF_X};
use page_table::{user_leaf_entry, NO_EXECUTE};

const PHYSICAL: u64 = 0x0123_4000;

#[test]
fn executable_elf_page_is_user_read_only_and_executable() {
    let entry = user_leaf_entry(PHYSICAL, PF_R | PF_X, true).unwrap();
    assert_eq!(entry & 0x7, 0x5, "present + user, with RW clear");
    assert_eq!(entry & NO_EXECUTE, 0);
    assert_eq!(entry & 0x000f_ffff_ffff_f000, PHYSICAL);
}

#[test]
fn read_only_elf_page_is_user_read_only_and_nx() {
    let entry = user_leaf_entry(PHYSICAL, PF_R, true).unwrap();
    assert_eq!(entry & 0x7, 0x5, "present + user, with RW clear");
    assert_ne!(entry & NO_EXECUTE, 0);
}

#[test]
fn writable_elf_page_is_user_rw_and_nx() {
    let entry = user_leaf_entry(PHYSICAL, PF_R | PF_W, true).unwrap();
    assert_eq!(entry & 0x7, 0x7, "present + writable + user");
    assert_ne!(entry & NO_EXECUTE, 0);
}

#[test]
fn non_executable_mapping_fails_closed_without_nx() {
    assert_eq!(user_leaf_entry(PHYSICAL, PF_R, false), None);
    assert_eq!(user_leaf_entry(PHYSICAL, PF_R | PF_W, false), None);
    assert!(user_leaf_entry(PHYSICAL, PF_R | PF_X, false).is_some());
}

#[test]
fn rejects_invalid_flags_and_physical_addresses() {
    assert_eq!(user_leaf_entry(PHYSICAL, PF_W, true), None);
    assert_eq!(user_leaf_entry(PHYSICAL, PF_R | PF_W | PF_X, true), None);
    assert_eq!(user_leaf_entry(PHYSICAL, PF_R | 8, true), None);
    assert_eq!(user_leaf_entry(PHYSICAL + 1, PF_R, true), None);
    assert_eq!(user_leaf_entry(1u64 << 52, PF_R | PF_X, true), None);
}
