//! Dump the code points Rust's `char::is_alphanumeric()` accepts.
//!
//! The generator (`scripts/northstar-authz/gen_unicode_tables.py`) diffs this set against
//! CPython's `str.isalnum()` and writes the difference into
//! `src/unicode_tables.rs`.  Rust and Python disagree on 6167 code points:
//! Rust counts a character as alphabetic when it carries the Unicode
//! `Alphabetic` property, which includes the `Other_Alphabetic` marks
//! (Hebrew points, Arabic marks, Devanagari matras, ...).  Python's
//! `str.isalpha()` is category-based and says no to all of them.
//!
//! Run with:  cargo run --example dump_alnum > /tmp/rust_alnum.txt

fn main() {
    for c in 0u32..=0x10FFFF {
        if let Some(ch) = char::from_u32(c) {
            if ch.is_alphanumeric() {
                println!("{}", c);
            }
        }
    }
}
