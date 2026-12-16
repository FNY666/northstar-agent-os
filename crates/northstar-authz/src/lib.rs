//! `northstar-authz` -- the Rust landing of Northstar's capability and
//! permission validation boundary.
//!
//! # What this crate is
//!
//! The host's authorization boundary decides whether one run, under one
//! explicit policy, may hold the capabilities it asks for.  That decision
//! is the repository's most security-relevant piece of pure logic: it
//! signs a grant, it verifies a binding, and it refuses everything else.
//! The Python implementation lives in
//! `components/northstar-host/authorization.py` (with its helpers in
//! `components/northstar-run-contract/contract.py`, `policy.py` and
//! `binding.py`).
//!
//! This crate is a second implementation of that boundary, written in
//! Rust, whose behaviour is checked against the Python one vector by
//! vector.  It is a landing, not a replacement: the Python side is
//! unchanged and remains the implementation the host runs.
//!
//! # Why this module and not the audit hash chain
//!
//! The brief offered two candidates: the audit ledger hash chain
//! (`components/northstar-agent-runtime/audit_chain.py`) and the
//! capability/permission validation (`components/northstar-host/authorization.py`).
//! The hash chain is **not** self-contained: it drags in an RFC 8785
//! JCS canonicalizer with UTF-16 key ordering and ES number formatting,
//! Ed25519 signing, HLC causality checks, anchor manifests and a durable
//! writer.  The permission validation is: its only imports are the
//! contract's id rule, the binding's HMAC codec and the standard library.
//! It is the smaller, better-isolated surface, and it has the
//! rejection paths a differential harness needs.
//!
//! # The behaviours that had to be measured, not assumed
//!
//! Each of these was checked against CPython 3.14 before the Rust was
//! written; a port that assumed the "obvious" semantics would diverge
//! on exactly these points:
//!
//! * **CPython's `\s` is 29 code points, Rust's is 25.**  The id rule is
//!   `^[^\s/\\]+$`, so the crate uses the generated
//!   [`unicode_tables::is_python_space`] rather than
//!   `char::is_whitespace()`.
//!
//! * **CPython's `str.isalnum()` is category-based; Rust's
//!   `char::is_alphanumeric()` is property-based.**  They differ on 6167
//!   code points, all of them `Other_Alphabetic` marks.  The base64url
//!   charset gate uses CPython's set, so the crate uses the generated
//!   [`unicode_tables::is_python_alnum`].
//!
//! * **CPython's `len()` on a `str` counts code points.**  Every limit in
//!   the contract is a character limit, so the crate counts characters.
//!
//! * **`isinstance(True, int)` is true in Python,** and the contract's
//!   validators exclude the bool case explicitly.  The crate's
//!   [`pyvalue::PyValue`] keeps `Bool` and `Int` apart, so a bool expiry
//!   is refused with the same message as on the Python side.
//!
//! * **CPython's `base64.b64decode(validate=True)` accepts non-zero
//!   trailing bits** (`"AB"` decodes to one zero byte), and its padding
//!   check counts characters.  The crate asks the `base64` crate for
//!   `decode_allow_trailing_bits(true)` and counts code points.
//!
//! * **CPython's `json.dumps(..., ensure_ascii=False)` emits `U+007F` and
//!   `U+2028` raw.**  `serde_json` escapes `U+007F`, so the crate has its
//!   own canonical writer in [`json`].
//!
//! * **The HMAC covers the base64 SEGMENT, not the decoded payload.**
//!   Signing the bytes would produce a different signature for every
//!   token.

pub mod authz;
pub mod b64;
pub mod json;
pub mod pyvalue;
pub mod unicode_tables;

pub use authz::{
    authorize_run, sign_authorization, sign_binding, validate_authorization, validate_binding,
    validate_run_request, verify_authorization, verify_binding, HostPolicy, TokenValidation,
    Validation,
};
pub use pyvalue::PyValue;

/// The Python module this crate mirrors, and the version of it.
pub const MIRRORED_MODULE: &str = "components/northstar-host/authorization.py";

/// The schema version of the authorization document.
pub const AUTHORIZATION_SCHEMA_VERSION: &str = pyvalue::AUTHORIZATION_SCHEMA_VERSION;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_crate_names_the_module_it_mirrors() {
        assert_eq!(MIRRORED_MODULE, "components/northstar-host/authorization.py");
    }

    #[test]
    fn the_schema_versions_are_the_python_ones() {
        assert_eq!(AUTHORIZATION_SCHEMA_VERSION, "northstar.authorization.v1");
        assert_eq!(pyvalue::SCHEMA_VERSION, "northstar.run.v1");
        assert_eq!(pyvalue::POLICY_SCHEMA_VERSION, "northstar.policy.v1");
    }
}
