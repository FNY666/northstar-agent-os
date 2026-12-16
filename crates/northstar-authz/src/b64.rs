//! base64url, as `components/northstar-run-contract/binding.py` and
//! `components/northstar-host/authorization.py` use it.
//!
//! Both Python modules share one pair of helpers:
//!
//! ```python
//! def _encode(value: bytes) -> str:
//!     return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")
//!
//! def _decode(value: Any) -> bytes:
//!     if not isinstance(value, str) or not value or not all(
//!         char.isalnum() or char in "-_" for char in value
//!     ):
//!         raise ValueError("invalid base64url segment")
//!     if len(value) % 4 == 1:
//!         raise ValueError("invalid base64url padding")
//!     padded = value + "=" * (-len(value) % 4)
//!     try:
//!         return base64.b64decode(padded, altchars=b"-_", validate=True)
//!     except (ValueError, binascii.Error) as error:
//!         raise ValueError("invalid base64url segment") from error
//! ```
//!
//! Four details decide whether the two sides agree, and all of them are
//! order- or width-sensitive.  Each was measured against CPython rather
//! than assumed:
//!
//! * **The charset gate uses CPython's `str.isalnum()`,** which is
//!   `isalpha() or isnumeric()`.  Rust's `char::is_alphanumeric()` accepts
//!   6167 more code points (the Unicode `Other_Alphabetic` marks), so the
//!   crate uses the generated
//!   [`crate::unicode_tables::is_python_alnum`].
//!
//! * **The charset gate runs BEFORE the padding check.**  A one-character
//!   segment therefore produces "invalid base64url padding", while a
//!   segment holding a character outside the alphabet produces "invalid
//!   base64url segment" -- and a segment that is BOTH (one character, and
//!   outside the alphabet) produces the *segment* error, because the
//!   charset gate is first.  Swapping the two checks swaps two error
//!   messages, and the differential harness compares the messages.
//!
//! * **The padding check counts CHARACTERS, not bytes.**  CPython's
//!   `len(value)` on a `str` counts code points, so `"é"` (one character,
//!   two bytes) takes the *padding* branch, while `"éé"` (two characters,
//!   four bytes) takes the *segment* branch.  A Rust port that used
//!   `str::len()` would put `"é"` on the segment branch and diverge.
//!
//! * **Non-zero trailing bits are ACCEPTED.**  CPython's
//!   `b64decode(..., validate=True)` checks the *alphabet*, not the
//!   canonical-ness of the final symbol's discarded bits: `"AB"` decodes
//!!   to `b"\x00"`.  The `base64` crate rejects that by default, so the
//!   crate asks for `decode_allow_trailing_bits(true)`.
//!
//! * **Non-ASCII text fails at the decoder, not at the charset gate.**
//!   CPython's `str.isalnum()` is true for `"é"`, so the gate passes; the
//!   failure comes from `b64decode` ASCII-encoding the padded string and
//!   raising "Only base64 data is allowed".  The crate reproduces that
//!   by refusing to decode a segment that is not ASCII.

use base64::alphabet::URL_SAFE;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::{DecodePaddingMode, Engine};

use crate::unicode_tables::is_python_alnum;

/// The strict URL-safe alphabet: `-` and `_`, no padding accepted.
const STRICT: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true)
        .with_encode_padding(false),
);

/// The error a base64url operation raised, as the Python side names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum B64Error {
    /// The segment is empty, is not a string, or holds a character outside
    /// the alphabet.
    Segment,
    /// The segment's length in code points is congruent to 1 modulo 4.
    Padding,
}

impl B64Error {
    /// The message the Python side raises.
    pub fn message(&self) -> &'static str {
        match self {
            B64Error::Segment => "invalid base64url segment",
            B64Error::Padding => "invalid base64url padding",
        }
    }
}

/// Encode bytes as an unpadded base64url segment.
pub fn encode(value: &[u8]) -> String {
    STRICT.encode(value)
}

/// Decode a base64url segment, exactly as the Python helper does.
///
/// The order of the two checks is the Python order, the padding check
/// counts code points, and the error names are the Python names.
pub fn decode(value: &str) -> Result<Vec<u8>, B64Error> {
    if value.is_empty() {
        return Err(B64Error::Segment);
    }
    if !value
        .chars()
        .all(|c| is_python_alnum(c) || c == '-' || c == '_')
    {
        return Err(B64Error::Segment);
    }
    // CPython's `len()` on a `str` counts code points.
    if value.chars().count() % 4 == 1 {
        return Err(B64Error::Padding);
    }
    // CPython's `b64decode` ASCII-encodes the padded text and raises
    // "Only base64 data is allowed" for anything outside ASCII.
    if !value.is_ascii() {
        return Err(B64Error::Segment);
    }
    STRICT.decode(value).map_err(|_| B64Error::Segment)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_round_trip_holds() {
        // The empty payload is NOT in this list: CPython's `_encode(b"")`
        // is the empty string, and `_decode("")` refuses it with
        // "invalid base64url segment", so the empty payload does not
        // round-trip on the Python side either.
        for payload in [
            &b"a"[..],
            &b"ab"[..],
            &b"abc"[..],
            &b"abcd"[..],
            &b"{}"[..],
            &b"{\"a\":1}"[..],
            &[0u8, 255, 128, 7][..],
        ] {
            let encoded = encode(payload);
            assert!(!encoded.contains('='));
            assert!(!encoded.contains('+'));
            assert!(!encoded.contains('/'));
            assert_eq!(decode(&encoded).unwrap(), payload.to_vec());
        }
    }

    #[test]
    fn an_empty_segment_is_a_segment_error() {
        assert_eq!(decode(""), Err(B64Error::Segment));
    }

    #[test]
    fn a_one_character_segment_is_a_padding_error() {
        assert_eq!(decode("a"), Err(B64Error::Padding));
        assert_eq!(decode("A"), Err(B64Error::Padding));
    }

    #[test]
    fn a_character_outside_the_alphabet_is_a_segment_error() {
        for text in ["a=", "a+", "a/", "a b", "a.b"] {
            assert_eq!(
                decode(text),
                Err(B64Error::Segment),
                "{:?} must be a segment error",
                text
            );
        }
    }

    #[test]
    fn the_charset_gate_runs_before_the_padding_check() {
        // One character AND outside the alphabet: the segment error wins,
        // because CPython tests the alphabet first.
        assert_eq!(decode("="), Err(B64Error::Segment));
        assert_eq!(decode("."), Err(B64Error::Segment));
    }

    #[test]
    fn the_padding_check_counts_characters_not_bytes() {
        // "é" is ONE character: the padding branch.
        assert_eq!(decode("é"), Err(B64Error::Padding));
        // "éé" is TWO characters: it passes the padding check and fails at
        // the decoder, because CPython ASCII-encodes the padded text.
        assert_eq!(decode("éé"), Err(B64Error::Segment));
    }

    #[test]
    fn a_mark_outside_cpythons_alphabet_is_rejected() {
        // U+0345 is alphabetic to Rust and NOT alphabetic to CPython, so a
        // segment holding it passes the Rust charset gate and must not
        // pass this one.
        assert_eq!(decode("\u{0345}"), Err(B64Error::Segment));
    }

    #[test]
    fn a_non_zero_trailing_bit_is_accepted_like_cpythons() {
        // "AB" has non-zero trailing bits; CPython's `validate=True`
        // decoder accepts it and yields one zero byte.
        assert_eq!(decode("AB"), Ok(vec![0u8]));
        assert_eq!(decode("AABB"), Ok(vec![0u8, 0u8, b'A']));
    }
}

