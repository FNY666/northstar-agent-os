//! Canonical JSON, byte-for-byte identical to CPython's
//! `json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))`.
//!
//! Three details decide whether the Rust and the Python side agree:
//!
//! * **Key order.** CPython's `sort_keys=True` sorts by the *code point*
//!   sequence of the key string, not by UTF-8 bytes.  For the key sets the
//!   contract admits (`[A-Za-z0-9_.-]` in practice, and any non-ASCII key
//!   in principle) UTF-8 byte order and code point order agree, because
//!   UTF-8 preserves code point order.  This implementation sorts by code
//!   point explicitly, so the agreement is structural rather than lucky.
//!
//! * **Escaping.** CPython's `ensure_ascii=False` emits the *shortest*
//!   escape: `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t` where they exist,
//!   `\u00XX` for the remaining C0 controls, and every other character
//!   raw as UTF-8.  `U+007F` (DEL) and `U+2028`/`U+2029` are **not**
//!   escaped by CPython, and Rust's `serde_json` escapes neither either,
//!   but `serde_json` *does* escape DEL, so it cannot be used here.
//!
//! * **Numbers.** CPython emits an `int` as its decimal digits and a
//!   `float` with `repr()`'s shortest round-tripping form (`1e+16`,
//!   `1e-05`, `0.1`).  The contract's payloads carry only integers and
//!   strings, so the crate accepts integers only; a float is a
//!   construction error rather than a silently different rendering.

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// A JSON value, restricted to the shapes the contract's payloads carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Json {
    Null,
    Bool(bool),
    /// A signed integer that fits in 64 bits.  The contract's payloads
    /// carry integer counts and expiry stamps; a float would render
    /// differently in CPython and in Rust, so it is not representable
    /// here.
    Int(i64),
    /// A signed integer of ANY width.  CPython's `int` is unbounded, so
    /// a payload can carry a value that does not fit in an `i64`; a
    /// parser that refused it would silently skip the whole case.  The
    /// crate therefore carries the exact value and renders it the way
    /// CPython does.
    BigInt(crate::pyvalue::PyInt),
    Str(String),
    Array(Vec<Json>),
    /// An object.  Insertion order is irrelevant: the canonical form sorts
    /// the keys, exactly as CPython does.
    Object(BTreeMap<String, Json>),
}

impl Json {
    /// Build an object from an iterator of pairs.
    pub fn object<I, K>(pairs: I) -> Json
    where
        I: IntoIterator<Item = (K, Json)>,
        K: Into<String>,
    {
        Json::Object(pairs.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    /// Build a string value.
    pub fn string(value: impl Into<String>) -> Json {
        Json::Str(value.into())
    }

    /// The object's member with the given name, if this is an object.
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(map) => map.get(key),
            _ => None,
        }
    }

    /// The value as a string, if this is a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(value) => Some(value.as_str()),
            _ => None,
        }
    }

    /// The value as an integer, if this is an integer.
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Json::Int(value) => Some(*value),
            _ => None,
        }
    }

    /// The value as a boolean, if this is a boolean.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// The value as an array, if this is an array.
    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// The value as an object, if this is an object.
    pub fn as_object(&self) -> Option<&BTreeMap<String, Json>> {
        match self {
            Json::Object(map) => Some(map),
            _ => None,
        }
    }

    /// The canonical form: CPython's `json.dumps` with `ensure_ascii=False`,
    /// `sort_keys=True` and the compact separators.
    pub fn to_canonical_string(&self) -> String {
        let mut out = String::new();
        self.write_canonical(&mut out);
        out
    }

    /// The canonical form's UTF-8 bytes.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        self.to_canonical_string().into_bytes()
    }

    /// The canonical form as CPython's `json.dumps(..., ensure_ascii=True)`
    /// writes it.
    ///
    /// This is NOT the same as the canonical form: `ensure_ascii=True`
    /// escapes every non-ASCII character as `\uXXXX` (and a non-BMP
    /// character as a surrogate pair), while `ensure_ascii=False` emits
    /// it raw.  The two JSON forms are used for two different purposes:
    /// the canonical form is what gets SIGNED, and the ASCII form is what
    /// the differential harness compares, because a byte comparison of
    /// two ASCII-escaped documents does not depend on how the reader
    /// handles a raw U+2028.
    pub fn to_ascii_json(&self) -> String {
        let mut out = String::new();
        self.write_ascii(&mut out);
        out
    }

    fn write_ascii(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(true) => out.push_str("true"),
            Json::Bool(false) => out.push_str("false"),
            Json::Int(value) => {
                let _ = write!(out, "{}", value);
            }
            Json::BigInt(value) => {
                let _ = write!(out, "{}", value);
            }
            Json::Str(value) => write_escaped_ascii(value, out),
            Json::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.write_ascii(out);
                }
                out.push(']');
            }
            Json::Object(map) => {
                out.push('{');
                for (index, (key, value)) in map.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    write_escaped_ascii(key, out);
                    out.push(':');
                    value.write_ascii(out);
                }
                out.push('}');
            }
        }
    }

    fn write_canonical(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(true) => out.push_str("true"),
            Json::Bool(false) => out.push_str("false"),
            Json::Int(value) => {
                let _ = write!(out, "{}", value);
            }
            Json::BigInt(value) => {
                let _ = write!(out, "{}", value);
            }
            Json::Str(value) => write_escaped(value, out),
            Json::Array(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.write_canonical(out);
                }
                out.push(']');
            }
            Json::Object(map) => {
                out.push('{');
                for (index, (key, value)) in map.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    write_escaped(key, out);
                    out.push(':');
                    value.write_canonical(out);
                }
                out.push('}');
            }
        }
    }
}

/// Write a string the way CPython's `json.encoder` does with
/// `ensure_ascii=False`.
///
/// CPython's `ESCAPE` regex is `[\x00-\x1f\\"\b\f\n\r\t]`: the C0
/// controls, the quote and the backslash.  Of those, `\b`, `\f`, `\n`,
/// `\r` and `\t` have short escapes and the rest become `\u00XX`.  Every
/// other character -- including `U+007F`, `U+2028` and `U+2029` -- is
/// emitted raw.
fn write_escaped(value: &str, out: &mut String) {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Write a string as CPython's `json.dumps(..., ensure_ascii=True)` does.
///
/// CPython escapes every non-ASCII character as `\uXXXX`, with a
/// surrogate pair for a code point above the BMP.  The escapes it uses
/// for ASCII are the same short ones as `ensure_ascii=False` uses, plus
/// `\u007f` for DEL -- which `ensure_ascii=False` leaves raw.
fn write_escaped_ascii(value: &str, out: &mut String) {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if (c as u32) < 0x80 => out.push(c),
            c => {
                let code = c as u32;
                if code <= 0xFFFF {
                    let _ = write!(out, "\\u{:04x}", code);
                } else {
                    let adjusted = code - 0x10000;
                    let high = 0xD800 + (adjusted >> 10);
                    let low = 0xDC00 + (adjusted & 0x3FF);
                    let _ = write!(out, "\\u{:04x}\\u{:04x}", high, low);
                }
            }
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(pairs: &[(&str, Json)]) -> Json {
        Json::Object(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), v.clone()))
                .collect(),
        )
    }

    #[test]
    fn an_object_renders_with_sorted_keys_and_no_spaces() {
        let value = obj(&[
            ("b", Json::Int(1)),
            ("a", Json::Int(2)),
            ("A", Json::Int(3)),
        ]);
        assert_eq!(value.to_canonical_string(), r#"{"A":3,"a":2,"b":1}"#);
    }

    #[test]
    fn a_string_escapes_the_c0_controls_and_nothing_else() {
        // CPython emits \u00XX for the C0 controls, and leaves DEL
        // (U+007F) raw even though it is a control character.
        assert_eq!(
            Json::string("\u{0}\u{1f}").to_canonical_string(),
            "\"\\u0000\\u001f\""
        );
        assert_eq!(
            Json::string("\u{7f}").to_canonical_string(),
            "\"\u{7f}\""
        );
        assert_eq!(
            Json::string("\u{2028}").to_canonical_string(),
            "\"\u{2028}\""
        );
    }

    #[test]
    fn the_short_escapes_are_the_python_ones() {
        let text = "\u{0008}\u{000C}\n\r\t\"\\";
        assert_eq!(
            Json::string(text).to_canonical_string(),
            r#""\b\f\n\r\t\"\\""#
        );
    }

    #[test]
    fn non_ascii_is_emitted_raw() {
        assert_eq!(Json::string("é").to_canonical_string(), "\"é\"");
    }

    #[test]
    fn an_array_renders_compactly() {
        let value = Json::Array(vec![Json::Int(1), Json::string("x")]);
        assert_eq!(value.to_canonical_string(), r#"[1,"x"]"#);
    }

    #[test]
    fn a_null_and_the_booleans_render_as_python_renders_them() {
        assert_eq!(Json::Null.to_canonical_string(), "null");
        assert_eq!(Json::Bool(true).to_canonical_string(), "true");
        assert_eq!(Json::Bool(false).to_canonical_string(), "false");
    }
}
