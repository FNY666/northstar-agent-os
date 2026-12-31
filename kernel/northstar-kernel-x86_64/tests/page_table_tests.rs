#[path = "../src/elf_loader.rs"]
mod elf_loader;
#[path = "../src/page_table.rs"]
mod page_table;

use elf_loader::{PF_R, PF_W, PF_X};
use page_table::{
    supervisor_leaf_entry, user_leaf_entry, user_leaf_read_only_entry, user_leaf_read_only_matches,
    NO_EXECUTE,
};

const PHYSICAL: u64 = 0x0123_4000;

#[test]
fn supervisor_text_is_read_only_and_executable() {
    let entry = supervisor_leaf_entry(PHYSICAL, false, true, true).unwrap();
    assert_eq!(entry & 0x7, 0x1, "present supervisor read-only leaf");
    assert_eq!(entry & NO_EXECUTE, 0);
    assert_eq!(entry & 0x000f_ffff_ffff_f000, PHYSICAL);
}

#[test]
fn supervisor_rodata_is_read_only_and_nx() {
    let entry = supervisor_leaf_entry(PHYSICAL, false, false, true).unwrap();
    assert_eq!(entry & 0x7, 0x1, "present supervisor read-only leaf");
    assert_ne!(entry & NO_EXECUTE, 0);
}

#[test]
fn supervisor_data_is_writable_and_nx() {
    let entry = supervisor_leaf_entry(PHYSICAL, true, false, true).unwrap();
    assert_eq!(entry & 0x7, 0x3, "present supervisor writable leaf");
    assert_ne!(entry & NO_EXECUTE, 0);
}

#[test]
fn supervisor_leaf_rejects_wx_unaligned_and_unavailable_nx() {
    assert_eq!(supervisor_leaf_entry(PHYSICAL, true, true, true), None);
    assert_eq!(supervisor_leaf_entry(PHYSICAL + 1, false, true, true), None);
    assert_eq!(supervisor_leaf_entry(1u64 << 52, false, true, true), None);
    assert_eq!(supervisor_leaf_entry(PHYSICAL, true, false, false), None);
}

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

#[test]
fn anonymous_user_leaf_downgrade_preserves_frame_user_nx_and_hardware_bits() {
    let writable = user_leaf_entry(PHYSICAL, PF_R | PF_W, true).unwrap() | (1 << 5) | (1 << 6);
    let read_only = user_leaf_read_only_entry(writable, PHYSICAL, true).unwrap();
    assert_eq!(read_only & 0x7, 0x5, "present + user, with RW cleared");
    assert_eq!(read_only & NO_EXECUTE, NO_EXECUTE);
    assert_eq!(read_only & 0x000f_ffff_ffff_f000, PHYSICAL);
    assert_eq!(read_only & ((1 << 5) | (1 << 6)), (1 << 5) | (1 << 6));
    assert_eq!(user_leaf_read_only_entry(read_only, PHYSICAL, true), None);
}

#[test]
fn anonymous_user_leaf_downgrade_rejects_wrong_frame_shape_or_nx_policy() {
    let writable = user_leaf_entry(PHYSICAL, PF_R | PF_W, true).unwrap();
    assert_eq!(
        user_leaf_read_only_entry(writable, PHYSICAL + 4096, true),
        None
    );
    assert_eq!(
        user_leaf_read_only_entry(writable & !NO_EXECUTE, PHYSICAL, true),
        None
    );
    assert_eq!(user_leaf_read_only_entry(writable, PHYSICAL, false), None);
    assert_eq!(
        user_leaf_read_only_entry(writable & !(1 << 2), PHYSICAL, true),
        None
    );
    assert_eq!(
        user_leaf_read_only_entry(writable | (1 << 9), PHYSICAL, true),
        None
    );
}

#[test]
fn anonymous_read_only_leaf_matches_only_exact_user_ro_nx_frame() {
    let writable = user_leaf_entry(PHYSICAL, PF_R | PF_W, true).unwrap();
    let read_only = user_leaf_read_only_entry(writable, PHYSICAL, true).unwrap();
    assert!(user_leaf_read_only_matches(read_only, PHYSICAL, true));
    assert!(user_leaf_read_only_matches(
        read_only | (1 << 5) | (1 << 6),
        PHYSICAL,
        true
    ));
    assert!(!user_leaf_read_only_matches(writable, PHYSICAL, true));
    assert!(!user_leaf_read_only_matches(
        read_only & !NO_EXECUTE,
        PHYSICAL,
        true
    ));
    assert!(!user_leaf_read_only_matches(
        read_only | (1 << 9),
        PHYSICAL,
        true
    ));
    assert!(!user_leaf_read_only_matches(
        read_only,
        PHYSICAL + 4096,
        true
    ));
    assert!(!user_leaf_read_only_matches(read_only, PHYSICAL, false));
}
