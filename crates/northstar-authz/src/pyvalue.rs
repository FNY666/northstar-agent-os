//! CPython's value rules, as the crate needs them.
//!
//! The Python implementation the crate mirrors is
//! `components/northstar-run-contract/contract.py`, plus the two helpers
//! `components/northstar-host/authorization.py` builds on it.
//!
//! Three Python behaviours are load-bearing and are reproduced here
//! exactly:
//!
//! * **`bool` is an `int`.** `isinstance(True, int)` is `True` in Python,
//!   so a naive port of `isinstance(x, int)` accepts `True` where the
//!   Python side accepts it too -- but the Python side then rejects it with
//!   an *explicit* `or isinstance(expires_at, bool)` clause.  The crate
//!   therefore models booleans as their own type and rejects them where
//!   the Python side rejects them, rather than relying on an `int`/`bool`
//!   split in the type system.
//!
//! * **The id rule's whitespace set.** `_ID_RE = re.compile(r"^[^\s/\\]+$")`
//!   uses CPython's `\s`, which is 29 code points.  Rust's
//!   `char::is_whitespace()` is 25 -- it omits `U+001C`..`U+001F` -- so
//!   the crate uses the generated [`crate::unicode_tables::is_python_space`].
//!
//! * **Length is in code points, not bytes.** Python's `len(str)` counts
//!   code points; Rust's `str::len()` counts bytes and `chars().count()`
//!   counts code points.  Every limit in the contract is a *character*
//!   limit, so the crate uses `chars().count()`.

use crate::unicode_tables::is_python_space;

/// The maximum number of characters in an identifier.
pub const MAX_ID_CHARS: usize = 128;

/// The maximum number of characters in a capability name.
pub const MAX_CAPABILITY_CHARS: usize = 64;

/// The maximum number of entries in a capability list.
pub const MAX_CAPABILITIES: usize = 16;

/// The maximum number of characters in a policy revision.
pub const MAX_REVISION_CHARS: usize = 128;

/// The run-request schema version.
pub const SCHEMA_VERSION: &str = "northstar.run.v1";

/// The policy schema version.
pub const POLICY_SCHEMA_VERSION: &str = "northstar.policy.v1";

/// The authorization schema version.
pub const AUTHORIZATION_SCHEMA_VERSION: &str = "northstar.authorization.v1";

/// The binding schema version.
pub const BINDING_SCHEMA_VERSION: &str = SCHEMA_VERSION;

/// A Python value, as the contract's validators see it.
///
/// The variants the validators distinguish are kept apart.  A `Bool` is
/// NOT an `Int`, because CPython's `isinstance(True, int)` is true but
/// the contract's validators explicitly exclude the bool case, and a port
/// that folded the two together would accept a value the Python side
/// rejects.
#[derive(Clone, Debug, PartialEq)]
pub enum PyValue {
    None,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    List(Vec<PyValue>),
    Dict(Vec<(String, PyValue)>),
}

impl PyValue {
    /// The object's members, if this is a dict.
    pub fn members(&self) -> Option<&[(String, PyValue)]> {
        match self {
            PyValue::Dict(pairs) => Some(pairs.as_slice()),
            _ => None,
        }
    }

    /// The member with the given name, if this is a dict.
    pub fn get(&self, key: &str) -> Option<&PyValue> {
        match self {
            PyValue::Dict(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The value as a string, if this is a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            PyValue::Str(value) => Some(value.as_str()),
            _ => None,
        }
    }

    /// The value as a list, if this is a list.
    pub fn as_list(&self) -> Option<&[PyValue]> {
        match self {
            PyValue::List(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// The value as a Python `int`, if it is one.  A `bool` is **not** an
    /// `int` here: the contract's validators say `isinstance(x, int) and
    /// not isinstance(x, bool)`, and this helper answers that question.
    pub fn as_int(&self) -> Option<i64> {
        match self {
            PyValue::Int(value) => Some(*value),
            _ => None,
        }
    }

    /// The value as a Python `str`, if it is one.
    pub fn is_str(&self) -> bool {
        matches!(self, PyValue::Str(_))
    }

    /// The value as a Python `dict`, if it is one.
    pub fn is_dict(&self) -> bool {
        matches!(self, PyValue::Dict(_))
    }

    /// The value as a Python `list`, if it is one.
    pub fn is_list(&self) -> bool {
        matches!(self, PyValue::List(_))
    }

    /// The type name CPython's `type(value).__name__` returns.
    pub fn type_name(&self) -> &'static str {
        match self {
            PyValue::None => "NoneType",
            PyValue::Bool(_) => "bool",
            PyValue::Int(_) => "int",
            PyValue::Float(_) => "float",
            PyValue::Str(_) => "str",
            PyValue::List(_) => "list",
            PyValue::Dict(_) => "dict",
        }
    }
}

/// Strip the whitespace CPython's `str.strip()` strips.
///
/// CPython's `str.strip()` removes leading and trailing characters in
/// `str.isspace()` -- the 29-code-point set, which includes the four
/// ASCII separator controls `U+001C`..`U+001F` that Rust's
/// `char::is_whitespace()` does not consider whitespace.  A prompt of
/// `"\x1c"` is therefore EMPTY to CPython and non-empty to Rust, and the
/// run request's "prompt must be a non-empty string" check disagrees.
pub fn python_strip(text: &str) -> &str {
    let start = text
        .char_indices()
        .find(|(_, c)| !is_python_space(*c))
        .map(|(index, _)| index)
        .unwrap_or(text.len());
    let end = text
        .char_indices()
        .rev()
        .find(|(_, c)| !is_python_space(*c))
        .map(|(index, c)| index + c.len_utf8())
        .unwrap_or(start);
    &text[start..end]
}

/// The id rule: a non-empty string of at most 128 characters that contains
/// no whitespace, no `/` and no `\`.
///
/// This mirrors `contract._valid_id`.  The error strings are the Python
/// ones, because the differential harness compares them byte for byte.
pub fn valid_id(value: &PyValue, field: &str) -> Vec<String> {
    let text = match value {
        PyValue::Str(text) => text,
        _ => return vec![format!("{} must be a non-empty string", field)],
    };
    if text.is_empty() {
        return vec![format!("{} must be a non-empty string", field)];
    }
    if text.chars().count() > MAX_ID_CHARS {
        return vec![format!("{} is too long", field)];
    }
    if !is_valid_id_text(text) {
        return vec![format!("{} must not contain whitespace, /, or \\", field)];
    }
    Vec::new()
}

/// Whether the text satisfies the id rule's character constraint.
///
/// The rule is `_ID_RE.fullmatch(text)` with `_ID_RE = ^[^\s/\\]+$`, so the
/// text must be non-empty and contain no CPython-whitespace character, no
/// `/` and no `\`.
pub fn is_valid_id_text(text: &str) -> bool {
    if text.is_empty() {
        return false;
    }
    !text
        .chars()
        .any(|c| is_python_space(c) || c == '/' || c == '\\')
}

/// The policy revision rule: the id rule under another name.
///
/// `policy.validate_revision` uses the same regex and the same 128
/// character limit as `contract._valid_id`, but it accepts `None` (a
/// missing revision is not an error) and its error strings differ.
pub fn validate_revision(value: &PyValue) -> Vec<String> {
    if matches!(value, PyValue::None) {
        return Vec::new();
    }
    let text = match value {
        PyValue::Str(text) => text,
        _ => return vec!["policy revision must be a string".to_string()],
    };
    if text.is_empty() {
        return vec!["policy revision must be a non-empty string".to_string()];
    }
    if text.chars().count() > MAX_REVISION_CHARS {
        return vec!["policy revision is too long".to_string()];
    }
    if !is_valid_id_text(text) {
        return vec!["policy revision must not contain whitespace, /, or \\".to_string()];
    }
    Vec::new()
}

/// The policy schema-version rule.
pub fn validate_schema_version(value: &PyValue) -> Vec<String> {
    if matches!(value, PyValue::None) {
        return Vec::new();
    }
    let text = match value {
        PyValue::Str(text) => text,
        other => {
            return vec![format!(
                "policy schema_version must be a string, got {}",
                other.type_name()
            )]
        }
    };
    if text != POLICY_SCHEMA_VERSION {
        return vec![format!(
            "unsupported policy schema_version '{}' - supported: {}",
            text, POLICY_SCHEMA_VERSION
        )];
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(text: &str) -> PyValue {
        PyValue::Str(text.to_string())
    }

    #[test]
    fn a_plain_id_is_valid() {
        assert!(valid_id(&s("run-001"), "run_id").is_empty());
    }

    #[test]
    fn an_empty_id_is_rejected() {
        assert_eq!(
            valid_id(&s(""), "run_id"),
            vec!["run_id must be a non-empty string".to_string()]
        );
    }

    #[test]
    fn a_non_string_id_is_rejected() {
        assert_eq!(
            valid_id(&PyValue::Int(7), "run_id"),
            vec!["run_id must be a non-empty string".to_string()]
        );
    }

    #[test]
    fn an_over_long_id_is_rejected() {
        let text = "a".repeat(MAX_ID_CHARS + 1);
        assert_eq!(
            valid_id(&s(&text), "run_id"),
            vec!["run_id is too long".to_string()]
        );
    }

    #[test]
    fn the_id_length_limit_counts_code_points_not_bytes() {
        // 128 four-byte characters: 512 bytes, 128 code points.  Python's
        // `len()` says 128, so the id is accepted.
        let text = "😀".repeat(MAX_ID_CHARS);
        assert_eq!(text.len(), 512);
        assert!(valid_id(&s(&text), "run_id").is_empty());
    }

    #[test]
    fn the_four_separator_controls_are_whitespace_to_python() {
        // CPython's `\s` includes U+001C..U+001F; Rust's does not.
        for cp in 0x1Cu32..=0x1Fu32 {
            let text = format!("a{}b", char::from_u32(cp).unwrap());
            assert_eq!(
                valid_id(&s(&text), "run_id"),
                vec!["run_id must not contain whitespace, /, or \\".to_string()],
                "U+{:04X} must be whitespace to CPython",
                cp
            );
        }
    }

    #[test]
    fn a_slash_or_backslash_is_rejected() {
        for text in ["a/b", "a\\b", "/", "\\"] {
            assert_eq!(
                valid_id(&s(text), "run_id"),
                vec!["run_id must not contain whitespace, /, or \\".to_string()],
                "{:?}",
                text
            );
        }
    }

    #[test]
    fn a_non_ascii_letter_is_a_valid_id_character() {
        assert!(valid_id(&s("é"), "run_id").is_empty());
    }

    #[test]
    fn a_bool_is_not_an_int_for_the_contract() {
        assert_eq!(PyValue::Bool(true).as_int(), None);
        assert_eq!(PyValue::Int(1).as_int(), Some(1));
    }

    #[test]
    fn the_strip_removes_cpythons_whitespace_including_the_separators() {
        assert_eq!(python_strip("\x1c"), "");
        assert_eq!(python_strip("\x1c payload \x1c"), "payload");
        // U+001B (ESC) is NOT whitespace to CPython.
        assert_eq!(python_strip("\x1b"), "\x1b");
        assert_eq!(python_strip("  x  "), "x");
        assert_eq!(python_strip("\u{00a0}x\u{00a0}"), "x");
    }

    #[test]
    fn a_missing_revision_is_not_an_error() {
        assert!(validate_revision(&PyValue::None).is_empty());
    }

    #[test]
    fn an_unsupported_policy_schema_version_is_named() {
        assert_eq!(
            validate_schema_version(&s("northstar.policy.v2")),
            vec![
                "unsupported policy schema_version 'northstar.policy.v2' - \
                 supported: northstar.policy.v1"
                    .to_string()
            ]
        );
    }

    #[test]
    fn a_non_string_policy_schema_version_names_the_python_type() {
        assert_eq!(
            validate_schema_version(&PyValue::Bool(true)),
            vec!["policy schema_version must be a string, got bool".to_string()]
        );
        assert_eq!(
            validate_schema_version(&PyValue::Int(1)),
            vec!["policy schema_version must be a string, got int".to_string()]
        );
    }
}
