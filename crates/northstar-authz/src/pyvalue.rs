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

/// A Python integer, which is **unbounded**.
///
/// CPython's `int` has no width limit: `json.loads` will happily
/// produce a 100-digit integer, and every comparison the contract
/// makes against one is exact.  The crate's own `i64` would **overflow**
/// on such a value, and the failure is worse than a wrong answer --
/// `text.parse::<i64>()` returns an `Err`, the crate's JSON parser
/// treats that as "this is not a number", the whole document fails to
/// parse, and the conformance adapter **silently skips the case**.
/// A silent skip is indistinguishable from an operation nobody
/// implemented, so the crate cannot afford a bounded integer.
///
/// The representation is a sign plus a magnitude in base 1e9, which
/// keeps addition, comparison and rendering exact for any length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PyInt {
    /// `false` for zero and for positive values.
    negative: bool,
    /// The magnitude, little-endian, base 1_000_000_000.
    /// Zero is the empty vector.
    limbs: Vec<u32>,
}

impl PyInt {
    /// The integer zero.
    pub fn zero() -> PyInt {
        PyInt {
            negative: false,
            limbs: Vec::new(),
        }
    }

    /// Build an integer from a signed 64-bit value.
    pub fn from_i64(value: i64) -> PyInt {
        let negative = value < 0;
        let magnitude = value.unsigned_abs();
        let mut limbs = Vec::new();
        let mut remaining = magnitude;
        while remaining > 0 {
            limbs.push((remaining % 1_000_000_000) as u32);
            remaining /= 1_000_000_000;
        }
        PyInt { negative, limbs }
    }

    /// Parse a decimal integer, optionally signed.  This is the same
    /// grammar CPython's `int()` accepts for a JSON number, and it does
    /// **not** overflow: an arbitrarily long digit string is a valid
    /// integer, exactly as it is in Python.
    pub fn parse(text: &str) -> Option<PyInt> {
        let mut chars = text.chars().peekable();
        let mut negative = false;
        match chars.peek() {
            Some('+') | Some('-') => {
                negative = chars.next() == Some('-');
            }
            None => return None,
            _ => {}
        }
        let mut digits = String::new();
        for c in chars {
            if !c.is_ascii_digit() {
                return None;
            }
            digits.push(c);
        }
        if digits.is_empty() {
            return None;
        }
        // The decimal digits are read in groups of NINE from the RIGHT,
        // because nine decimal digits are exactly one base-1e9 limb.
        // Reading from the right is what makes the conversion exact:
        // every group is a complete limb, with no carry between groups.
        let bytes = digits.as_bytes();
        let mut limbs: Vec<u32> = Vec::new();
        let mut end = bytes.len();
        while end > 0 {
            let start = end.saturating_sub(9);
            let group = std::str::from_utf8(&bytes[start..end]).ok()?;
            let limb: u32 = group.parse::<u32>().ok()?;
            limbs.push(limb);
            end = start;
        }
        let mut result = PyInt { negative, limbs };
        result.trim();
        if result.is_zero() {
            result.negative = false;
        }
        Some(result)
    }

    /// Drop the leading zero limbs.
    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    /// Whether the value is zero.
    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    /// Whether the value is negative.  Zero is not negative.
    pub fn is_negative(&self) -> bool {
        self.negative && !self.is_zero()
    }

    /// Whether the value is positive.  Zero is not positive.
    pub fn is_positive(&self) -> bool {
        !self.negative && !self.is_zero()
    }

    /// The value as an `i64`, if it fits.  `None` means it does not --
    /// and the caller must not treat that as zero.
    pub fn to_i64(&self) -> Option<i64> {
        if self.limbs.len() > 3 {
            return None;
        }
        let mut magnitude: u64 = 0;
        for (index, limb) in self.limbs.iter().enumerate() {
            let factor = 1_000_000_000u64.pow(index as u32);
            magnitude += (*limb as u64) * factor;
        }
        if self.negative {
            if magnitude > (i64::MAX as u64) + 1 {
                return None;
            }
            Some((magnitude as i128 * -1) as i64)
        } else {
            if magnitude > i64::MAX as u64 {
                return None;
            }
            Some(magnitude as i64)
        }
    }

    /// Compare two integers: `None` is less, `Some` is greater, `Some(0)`
    /// is equal.
    pub fn compare(&self, other: &PyInt) -> Option<i32> {
        match (self.is_negative(), other.is_negative()) {
            (false, true) => return Some(1),
            (true, false) => return Some(-1),
            _ => {}
        }
        let magnitude_order = compare_magnitude(&self.limbs, &other.limbs);
        if self.is_negative() {
            Some(-magnitude_order)
        } else {
            Some(magnitude_order)
        }
    }

    /// The sum of two integers, exactly.  CPython's `int` addition never
    /// overflows, so neither does this: the result is widened rather
    /// than wrapped.
    pub fn add(&self, other: &PyInt) -> PyInt {
        if self.is_negative() == other.is_negative() {
            let limbs = add_magnitude(&self.limbs, &other.limbs);
            let negative = self.is_negative();
            let mut result = PyInt { negative, limbs };
            result.trim();
            if result.is_zero() {
                result.negative = false;
            }
            result
        } else {
            // Opposite signs: the larger magnitude decides the sign.
            match compare_magnitude(&self.limbs, &other.limbs) {
                0 => PyInt::zero(),
                1 => {
                    let limbs = sub_magnitude(&self.limbs, &other.limbs);
                    let mut result = PyInt {
                        negative: self.is_negative(),
                        limbs,
                    };
                    result.trim();
                    if result.is_zero() {
                        result.negative = false;
                    }
                    result
                }
                _ => {
                    let limbs = sub_magnitude(&other.limbs, &self.limbs);
                    let mut result = PyInt {
                        negative: other.is_negative(),
                        limbs,
                    };
                    result.trim();
                    if result.is_zero() {
                        result.negative = false;
                    }
                    result
                }
            }
        }
    }

    /// The smaller of two integers.
    pub fn min_of(left: &PyInt, right: &PyInt) -> PyInt {
        match left.compare(right) {
            Some(order) if order <= 0 => left.clone(),
            _ => right.clone(),
        }
    }
}

/// Add two little-endian base-1e9 magnitudes.
fn add_magnitude(left: &[u32], right: &[u32]) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::with_capacity(left.len().max(right.len()) + 1);
    let mut carry: u64 = 0;
    for index in 0..left.len().max(right.len()) {
        let a = left.get(index).copied().unwrap_or(0) as u64;
        let b = right.get(index).copied().unwrap_or(0) as u64;
        let sum = a + b + carry;
        out.push((sum % 1_000_000_000) as u32);
        carry = sum / 1_000_000_000;
    }
    if carry > 0 {
        out.push(carry as u32);
    }
    out
}

/// Subtract two little-endian base-1e9 magnitudes, `left >= right`.
fn sub_magnitude(left: &[u32], right: &[u32]) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::with_capacity(left.len());
    let mut borrow: i64 = 0;
    for index in 0..left.len() {
        let a = left[index] as i64;
        let b = right.get(index).copied().unwrap_or(0) as i64;
        let mut difference = a - b - borrow;
        if difference < 0 {
            difference += 1_000_000_000;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out.push(difference as u32);
    }
    out
}

/// Compare two little-endian base-1e9 magnitudes.
fn compare_magnitude(left: &[u32], right: &[u32]) -> i32 {
    if left.len() != right.len() {
        return if left.len() < right.len() { -1 } else { 1 };
    }
    for index in (0..left.len()).rev() {
        if left[index] != right[index] {
            return if left[index] < right[index] { -1 } else { 1 };
        }
    }
    0
}

/// Render an integer as CPython would render it: the shortest decimal
/// form, with a leading `-` only for negative values.
impl From<i64> for PyInt {
    fn from(value: i64) -> PyInt {
        PyInt::from_i64(value)
    }
}

impl From<i32> for PyInt {
    fn from(value: i32) -> PyInt {
        PyInt::from_i64(value as i64)
    }
}

impl std::fmt::Display for PyInt {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_zero() {
            return write!(formatter, "0");
        }
        // The limbs are little-endian, so they are rendered from the
        // MOST significant down.  Every limb but the most significant is
        // exactly nine digits and must be zero-padded; the most
        // significant is rendered as it is, which is how CPython renders
        // an integer.
        let mut parts: Vec<String> = Vec::with_capacity(self.limbs.len());
        for index in (0..self.limbs.len()).rev() {
            if index == self.limbs.len() - 1 {
                parts.push(format!("{}", self.limbs[index]));
            } else {
                parts.push(format!("{:09}", self.limbs[index]));
            }
        }
        let rendered = parts.join("");
        if self.negative {
            write!(formatter, "-{}", rendered)
        } else {
            write!(formatter, "{}", rendered)
        }
    }
}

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
    Int(PyInt),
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
    pub fn as_int(&self) -> Option<&PyInt> {
        match self {
            PyValue::Int(value) => Some(value),
            _ => None,
        }
    }

    /// The value as an `i64`, if it is an integer that fits.  `None`
    /// means "not an integer that fits", which is **not** the same as
    /// zero -- a caller that wants CPython's semantics must use
    /// [`PyValue::as_int`], which is unbounded.
    pub fn as_i64(&self) -> Option<i64> {
        self.as_int().and_then(PyInt::to_i64)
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

    #[test]
    fn an_integer_of_any_width_round_trips_exactly() {
        // These are the widths the crate used to get wrong: 2^62 fits in
        // an i64, 2^63 does not, and 10^30 is far beyond it.
        for text in [
            "0",
            "1",
            "-1",
            "9223372036854775807",
            "9223372036854775808",
            "-9223372036854775808",
            "-9223372036854775809",
            "1000000000000000000000000000000",
            "-1000000000000000000000000000000",
            "4611686018427387904",
        ] {
            let parsed = PyInt::parse(text).expect(text);
            assert_eq!(parsed.to_string(), text, "round trip of {}", text);
        }
    }

    #[test]
    fn an_integer_beyond_i64_does_not_claim_to_fit() {
        let big = PyInt::parse("1000000000000000000000000000000").unwrap();
        assert_eq!(big.to_i64(), None);
        assert!(big.is_positive());
        assert!(!big.is_negative());
        let small = PyInt::parse("17").unwrap();
        assert_eq!(small.to_i64(), Some(17));
    }

    #[test]
    fn an_integer_compares_by_value_not_by_width() {
        let big = PyInt::parse("1000000000000000000000000000000").unwrap();
        let i64_max = PyInt::from_i64(i64::MAX);
        assert_eq!(big.compare(&i64_max), Some(1));
        assert_eq!(i64_max.compare(&big), Some(-1));
        assert_eq!(big.compare(&big.clone()), Some(0));
        let negative = PyInt::parse("-1").unwrap();
        assert_eq!(negative.compare(&PyInt::zero()), Some(-1));
        assert_eq!(PyInt::zero().compare(&negative), Some(1));
        assert_eq!(negative.compare(&PyInt::zero()), Some(-1));
    }

    #[test]
    fn an_integer_adds_without_wrapping() {
        // The case that mattered: the Python side's unbounded sum and
        // the crate's bounded sum differed here.
        let now = PyInt::from_i64(i64::MAX);
        let ttl = PyInt::from_i64(1);
        assert_eq!(
            now.add(&ttl).to_string(),
            (i64::MAX as i128 + 1).to_string()
        );
        let huge = PyInt::parse("1000000000000000000000000000000").unwrap();
        assert_eq!(
            huge.add(&huge).to_string(),
            "2000000000000000000000000000000"
        );
        assert_eq!(PyInt::from_i64(5).add(&PyInt::from_i64(-5)).to_string(), "0");
        assert_eq!(PyInt::from_i64(-5).add(&PyInt::from_i64(3)).to_string(), "-2");
    }

    #[test]
    fn a_non_integer_is_not_an_integer() {
        assert_eq!(PyInt::parse(""), None);
        assert_eq!(PyInt::parse("abc"), None);
        assert_eq!(PyInt::parse("1.5"), None);
        assert_eq!(PyInt::parse("-"), None);
    }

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
            valid_id(&PyValue::Int(7.into()), "run_id"),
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
        assert_eq!(
            PyValue::Int(1.into()).as_int().map(|v| v.to_i64()),
            Some(Some(1))
        );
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
            validate_schema_version(&PyValue::Int(1.into())),
            vec!["policy schema_version must be a string, got int".to_string()]
        );
    }
}
