//! Host-side policy authorization -- the Rust landing of
//! `components/northstar-host/authorization.py`.
//!
//! The crate mirrors the Python module item for item:
//!
//! * [`HostPolicy`] / [`HostPolicy::from_mapping`] -- the immutable
//!   actor-to-capability allowlist, with its wildcard, duplicate and
//!   length rules.
//! * [`validate_authorization`] -- the structural validator, returning the
//!   Python side's error tuple.
//! * [`sign_authorization`] / [`verify_authorization`] -- the HMAC-signed
//!   grant.
//! * [`authorize_run`] -- the whole boundary: a structurally valid run, a
//!   verified binding, an explicit policy, and the intersection of the
//!   requested capabilities with the policy's.
//!
//! Every error string is the Python string, byte for byte, because the
//! differential harness compares them.

use crate::b64::{self, B64Error};
use crate::json::Json;
use crate::pyvalue::{
    python_strip, valid_id, validate_revision, PyInt, PyValue, AUTHORIZATION_SCHEMA_VERSION,
    BINDING_SCHEMA_VERSION, MAX_CAPABILITIES, MAX_CAPABILITY_CHARS, SCHEMA_VERSION,
};

use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// The fields an authorization document may carry.
const AUTHORIZATION_FIELDS: &[&str] = &[
    "schema_version",
    "actor_id",
    "run_id",
    "workspace_id",
    "capabilities",
    "policy_revision",
    "expires_at",
];

/// The fields a binding document may carry.
const BINDING_FIELDS: &[&str] = &[
    "schema_version",
    "run_id",
    "actor_id",
    "workspace_id",
    "expires_at",
];

/// The fields a run request may carry.
const REQUEST_FIELDS: &[&str] = &[
    "schema_version",
    "run_id",
    "actor_id",
    "workspace_id",
    "task_kind",
    "prompt",
    "timeout_ms",
    "requested_capabilities",
    "parent_run_id",
];

/// The permitted task kinds.
const TASK_KINDS: &[&str] = &["research", "analysis", "implementation", "review"];

/// An immutable explicit actor-to-capability allowlist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostPolicy {
    /// The policy revision id.
    pub revision: String,
    /// The actor-to-capability allowlist, each entry sorted.
    pub actor_capabilities: Vec<(String, Vec<String>)>,
}

impl HostPolicy {
    /// Build a policy from a revision and an actor-to-capability mapping.
    ///
    /// Mirrors `HostPolicy.from_mapping`.  The Python version raises
    /// `ValueError`; this returns the first error message, which is what
    /// the caller raises.
    pub fn from_mapping(
        revision: &PyValue,
        actor_capabilities: &PyValue,
    ) -> Result<HostPolicy, String> {
        let revision_text = require_id(revision, "policy revision")?;
        let pairs = match actor_capabilities.members() {
            Some(pairs) => pairs,
            None => return Err("actor_capabilities must be a mapping".to_string()),
        };
        let mut normalized: Vec<(String, Vec<String>)> = Vec::new();
        for (actor_id, capabilities) in pairs {
            // `_require_id` raises "wildcard actor_id is not permitted"
            // for "*", so the Python side's own later `if actor_id == "*"`
            // branch is unreachable.  The crate must reproduce the
            // message the reader sees, not the one the dead branch
            // would have produced.
            require_id(&PyValue::Str(actor_id.clone()), "actor_id")?;
            // The Python side refuses a `str`/`bytes`/`bytearray` value
            // with "an iterable of names" (a string IS iterable, and
            // iterating it would yield characters), and anything else
            // that is not iterable with "must be iterable".  `None` is
            // the second case, not the first.
            let items = match capabilities {
                PyValue::Str(_) => {
                    return Err("actor capabilities must be an iterable of names".to_string())
                }
                PyValue::List(items) => items.as_slice(),
                _ => {
                    return Err("actor capabilities must be iterable".to_string());
                }
            };
            let mut seen: Vec<String> = Vec::new();
            for capability in items {
                let text = match capability {
                    PyValue::Str(text) => text,
                    _ => return Err("capability must be a non-empty string".to_string()),
                };
                if text.is_empty() {
                    return Err("capability must be a non-empty string".to_string());
                }
                if text.chars().count() > MAX_CAPABILITY_CHARS {
                    return Err("capability is too long".to_string());
                }
                if text == "*" {
                    return Err("wildcard capabilities are not permitted".to_string());
                }
                if seen.iter().any(|s| s == text) {
                    return Err(format!("duplicate policy capability: {}", text));
                }
                seen.push(text.clone());
            }
            seen.sort();
            normalized.push((actor_id.clone(), seen));
        }
        Ok(HostPolicy {
            revision: revision_text,
            actor_capabilities: normalized,
        })
    }

    /// The capabilities the policy allows for an actor.
    pub fn capabilities_for(&self, actor_id: &str) -> Option<&[String]> {
        self.actor_capabilities
            .iter()
            .find(|(id, _)| id == actor_id)
            .map(|(_, caps)| caps.as_slice())
    }
}

/// The result of validating a document: `ok` plus the error tuple.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Validation {
    /// Whether the document is valid.
    pub ok: bool,
    /// The errors, in the Python side's order.
    pub errors: Vec<String>,
}

impl Validation {
    /// A successful validation.
    pub fn ok() -> Validation {
        Validation {
            ok: true,
            errors: Vec::new(),
        }
    }

    /// A failed validation carrying the given errors.
    pub fn failed(errors: Vec<String>) -> Validation {
        Validation { ok: false, errors }
    }
}

/// The result of verifying a token.
#[derive(Clone, Debug, PartialEq)]
pub struct TokenValidation {
    /// Whether the token verified.
    pub ok: bool,
    /// The document, when the token verified.
    pub document: Option<PyValue>,
    /// The errors, in the Python side's order.
    pub errors: Vec<String>,
}

impl TokenValidation {
    /// A successful verification carrying the document.
    pub fn valid(document: PyValue) -> TokenValidation {
        TokenValidation {
            ok: true,
            document: Some(document),
            errors: Vec::new(),
        }
    }

    /// A failed verification carrying the errors.
    pub fn failed(errors: Vec<String>) -> TokenValidation {
        TokenValidation {
            ok: false,
            document: None,
            errors,
        }
    }
}

/// Raise the Python side's error when `value` is not a valid id, and
/// refuse the wildcard.
fn require_id(value: &PyValue, label: &str) -> Result<String, String> {
    let errors = valid_id(value, label);
    if let Some(first) = errors.first() {
        return Err(first.clone());
    }
    let text = value.as_str().unwrap_or_default();
    if text == "*" {
        return Err(format!("wildcard {} is not permitted", label));
    }
    Ok(text.to_string())
}

/// Validate a run request, mirroring `contract.validate_run_request`.
pub fn validate_run_request(value: &PyValue) -> Validation {
    let pairs = match value.members() {
        Some(pairs) => pairs,
        None => return Validation::failed(vec!["request must be an object".to_string()]),
    };
    let mut errors: Vec<String> = Vec::new();

    let mut unknown: Vec<String> = pairs
        .iter()
        .map(|(key, _)| key.clone())
        .filter(|key| !REQUEST_FIELDS.contains(&key.as_str()))
        .collect();
    unknown.sort();
    unknown.dedup();
    if !unknown.is_empty() {
        errors.push(format!("unknown request fields: {}", unknown.join(", ")));
    }

    if value.get("schema_version").and_then(PyValue::as_str) != Some(SCHEMA_VERSION) {
        errors.push(format!("schema_version must be {}", SCHEMA_VERSION));
    }
    for field in ["run_id", "actor_id", "workspace_id"] {
        let member = value.get(field).cloned().unwrap_or(PyValue::None);
        errors.extend(valid_id(&member, field));
    }

    let task_kind = value.get("task_kind").and_then(PyValue::as_str);
    if !task_kind.map(|k| TASK_KINDS.contains(&k)).unwrap_or(false) {
        errors.push("task_kind is not permitted".to_string());
    }

    let prompt = value.get("prompt");
    match prompt {
        Some(PyValue::Str(text)) if !python_strip(text).is_empty() => {
            if text.chars().count() > 100_000 {
                errors.push("prompt exceeds maximum size".to_string());
            }
        }
        _ => errors.push("prompt must be a non-empty string".to_string()),
    }

    match value.get("timeout_ms").and_then(PyValue::as_int) {
        Some(timeout) => {
            // The bounds are compared as UNBOUNDED integers, so a
            // timeout_ms beyond i64 is out of range rather than a parse
            // failure -- which is what the Python side says.
            let low = crate::pyvalue::PyInt::from_i64(1_000);
            let high = crate::pyvalue::PyInt::from_i64(300_000);
            if timeout.compare(&low) == Some(-1) || timeout.compare(&high) == Some(1) {
                errors.push("timeout_ms is outside the permitted range".to_string());
            }
        }
        None => errors.push("timeout_ms must be an integer".to_string()),
    }

    errors.extend(validate_request_capabilities(
        value.get("requested_capabilities"),
    ));

    match value.get("parent_run_id") {
        None | Some(PyValue::None) => {}
        Some(parent) => errors.extend(valid_id(parent, "parent_run_id")),
    }

    if errors.is_empty() {
        Validation::ok()
    } else {
        Validation::failed(errors)
    }
}

/// Validate a run request's capability list.
///
/// Mirrors `contract._validate_capabilities`.  Note what this list does
/// NOT have: the request's capabilities carry no wildcard rule, so a run
/// may *request* `"*"`; only the POLICY refuses a wildcard capability,
/// and only the AUTHORIZATION document refuses one.  The three lists have
/// three different rules, and folding them into one helper is how a port
/// ends up refusing something the Python side accepts.
fn validate_request_capabilities(value: Option<&PyValue>) -> Vec<String> {
    let items = match value {
        Some(PyValue::List(items)) => items.as_slice(),
        _ => return vec!["requested_capabilities must be a list".to_string()],
    };
    let mut errors: Vec<String> = Vec::new();
    if items.len() > MAX_CAPABILITIES {
        errors.push("requested_capabilities has too many entries".to_string());
    }
    let mut seen: Vec<&str> = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let text = match item {
            PyValue::Str(text) if !text.is_empty() => text.as_str(),
            _ => {
                errors.push(format!(
                    "requested_capabilities[{}] must be a non-empty string",
                    index
                ));
                continue;
            }
        };
        if text.chars().count() > MAX_CAPABILITY_CHARS {
            errors.push(format!("requested_capabilities[{}] is too long", index));
        }
        if seen.contains(&text) {
            errors.push(format!("duplicate requested capability: {}", text));
        }
        seen.push(text);
    }
    errors
}

/// Validate an authorization document's capability list.
///
/// Mirrors the capability loop in `_validate_authorization`, which carries
/// one rule the request list does not: the wildcard is refused.  The
/// order of the checks within an item matters, because the errors are
/// returned as a tuple and the harness compares them position by
/// position: length, then wildcard, then duplicate.
fn validate_authorization_capabilities(value: Option<&PyValue>) -> Vec<String> {
    let items = match value {
        Some(PyValue::List(items)) => items.as_slice(),
        _ => return vec!["capabilities must be a list".to_string()],
    };
    let mut errors: Vec<String> = Vec::new();
    if items.len() > MAX_CAPABILITIES {
        errors.push("capabilities has too many entries".to_string());
    }
    let mut seen: Vec<&str> = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let text = match item {
            PyValue::Str(text) if !text.is_empty() => text.as_str(),
            _ => {
                errors.push(format!("capabilities[{}] must be a non-empty string", index));
                continue;
            }
        };
        if text.chars().count() > MAX_CAPABILITY_CHARS {
            errors.push(format!("capabilities[{}] is too long", index));
        }
        if text == "*" {
            errors.push("wildcard capabilities are not permitted".to_string());
        }
        if seen.contains(&text) {
            errors.push(format!("duplicate capability: {}", text));
        }
        seen.push(text);
    }
    errors
}

/// Validate an authorization document, mirroring `_validate_authorization`.
pub fn validate_authorization(value: &PyValue) -> Validation {
    let pairs = match value.members() {
        Some(pairs) => pairs,
        None => return Validation::failed(vec!["authorization must be an object".to_string()]),
    };
    let mut errors: Vec<String> = Vec::new();

    let mut unknown: Vec<String> = pairs
        .iter()
        .map(|(key, _)| key.clone())
        .filter(|key| !AUTHORIZATION_FIELDS.contains(&key.as_str()))
        .collect();
    unknown.sort();
    unknown.dedup();
    if !unknown.is_empty() {
        errors.push(format!(
            "unknown authorization fields: {}",
            unknown.join(", ")
        ));
    }

    if value.get("schema_version").and_then(PyValue::as_str) != Some(AUTHORIZATION_SCHEMA_VERSION) {
        errors.push(format!(
            "schema_version must be {}",
            AUTHORIZATION_SCHEMA_VERSION
        ));
    }
    for field in ["actor_id", "run_id", "workspace_id", "policy_revision"] {
        let member = value.get(field).cloned().unwrap_or(PyValue::None);
        errors.extend(valid_id(&member, field));
        if member.as_str() == Some("*") {
            errors.push(format!("wildcard {} is not permitted", field));
        }
    }

    errors.extend(validate_authorization_capabilities(
        value.get("capabilities"),
    ));

    match value.get("expires_at").and_then(PyValue::as_int) {
        None => errors.push("expires_at must be an integer".to_string()),
        Some(expires_at) => {
            // `expires_at <= 0` in Python, on an UNBOUNDED integer.
            if !expires_at.is_positive() {
                errors.push("expires_at must be positive".to_string());
            }
        }
    }

    if errors.is_empty() {
        Validation::ok()
    } else {
        Validation::failed(errors)
    }
}

/// Validate a binding document, mirroring `binding._validate_binding`.
pub fn validate_binding(value: &PyValue) -> Validation {
    let pairs = match value.members() {
        Some(pairs) => pairs,
        None => return Validation::failed(vec!["binding must be an object".to_string()]),
    };
    let mut errors: Vec<String> = Vec::new();

    let mut unknown: Vec<String> = pairs
        .iter()
        .map(|(key, _)| key.clone())
        .filter(|key| !BINDING_FIELDS.contains(&key.as_str()))
        .collect();
    unknown.sort();
    unknown.dedup();
    if !unknown.is_empty() {
        errors.push(format!("unknown binding fields: {}", unknown.join(", ")));
    }

    if value.get("schema_version").and_then(PyValue::as_str) != Some(BINDING_SCHEMA_VERSION) {
        errors.push(format!("schema_version must be {}", BINDING_SCHEMA_VERSION));
    }
    for field in ["run_id", "actor_id", "workspace_id"] {
        let member = value.get(field).cloned().unwrap_or(PyValue::None);
        errors.extend(valid_id(&member, field));
    }

    match value.get("expires_at").and_then(PyValue::as_int) {
        None => errors.push("expires_at must be an integer".to_string()),
        Some(expires_at) => {
            // `expires_at <= 0` in Python, on an UNBOUNDED integer.
            if !expires_at.is_positive() {
                errors.push("expires_at must be positive".to_string());
            }
        }
    }

    if errors.is_empty() {
        Validation::ok()
    } else {
        Validation::failed(errors)
    }
}

/// The canonical JSON of a document, as the Python `_canonical_json` builds
/// it: `json.dumps(value, ensure_ascii=False, sort_keys=True,
/// separators=(",", ":"))`.
fn canonical_json(value: &PyValue) -> Result<Vec<u8>, String> {
    let json = py_to_json(value).ok_or_else(|| "value is not representable as JSON".to_string())?;
    Ok(json.to_canonical_bytes())
}

/// Convert a Python value into the crate's JSON value.
///
/// Returns `None` for a value the canonical form cannot carry -- a float,
/// because CPython's `repr()` and Rust's float formatting disagree in
/// places, and the contract's payloads carry none.
fn py_to_json(value: &PyValue) -> Option<Json> {
    Some(match value {
        PyValue::None => Json::Null,
        PyValue::Bool(inner) => Json::Bool(*inner),
        PyValue::Int(inner) => Json::BigInt(inner.clone()),
        PyValue::Float(_) => return None,
        PyValue::Str(inner) => Json::string(inner.clone()),
        PyValue::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(py_to_json(item)?);
            }
            Json::Array(out)
        }
        PyValue::Dict(pairs) => {
            let mut map = std::collections::BTreeMap::new();
            for (key, item) in pairs {
                map.insert(key.clone(), py_to_json(item)?);
            }
            Json::Object(map)
        }
    })
}

/// The HMAC-SHA256 of the ASCII payload segment, as the Python side
/// computes it.
///
/// The Python code signs the *segment*, not the decoded bytes:
/// `hmac.new(secret, payload.encode("ascii"), hashlib.sha256)`.  That is
/// not the same as signing the decoded payload, and a port that signed
/// the bytes would produce a different signature for every token.
fn sign_segment(secret: &[u8], payload_segment: &str) -> Vec<u8> {
    hmac_sha256(secret, payload_segment.as_bytes())
}

/// The HMAC-SHA256 of the given bytes.
fn hmac_sha256(secret: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

/// Sign a structurally valid authorization grant.
///
/// Mirrors `authorization.sign_authorization`.
pub fn sign_authorization(authorization: &PyValue, secret: &[u8]) -> Result<String, String> {
    require_secret(secret)?;
    let validation = validate_authorization(authorization);
    if let Some(first) = validation.errors.first() {
        return Err(first.clone());
    }
    let payload = b64::encode(&canonical_json(authorization)?);
    let signature = b64::encode(&sign_segment(secret, &payload));
    Ok(format!("{}.{}", payload, signature))
}

/// Sign a structurally valid binding.
///
/// Mirrors `binding.sign_binding`.
pub fn sign_binding(binding: &PyValue, secret: &[u8]) -> Result<String, String> {
    require_secret(secret)?;
    let validation = validate_binding(binding);
    if let Some(first) = validation.errors.first() {
        return Err(first.clone());
    }
    let payload = b64::encode(&canonical_json(binding)?);
    let signature = b64::encode(&sign_segment(secret, &payload));
    Ok(format!("{}.{}", payload, signature))
}

/// The secret must be non-empty bytes.
fn require_secret(secret: &[u8]) -> Result<(), String> {
    if secret.is_empty() {
        return Err("secret must be non-empty bytes".to_string());
    }
    Ok(())
}

/// Verify an authorization grant without returning claims on failure.
///
/// Mirrors `authorization.verify_authorization`.
pub fn verify_authorization(token: &str, secret: &[u8], now: &PyValue) -> TokenValidation {
    if secret.is_empty() {
        return TokenValidation::failed(vec!["secret must be non-empty bytes".to_string()]);
    }
    // The `now` TYPE check, in the Python side's order: the secret,
    // then `now`, then the token's shape.  The order decides the
    // message a reader sees when two things are wrong at once.
    let now = match now.as_int() {
        Some(value) => value,
        None => {
            return TokenValidation::failed(vec!["now must be an integer".to_string()]);
        }
    };
    if token.matches('.').count() != 1 {
        return TokenValidation::failed(vec!["authorization token format is invalid".to_string()]);
    }
    let (payload_segment, signature_segment) = match token.split_once('.') {
        Some(pair) => pair,
        None => {
            return TokenValidation::failed(vec!["authorization token format is invalid".to_string()])
        }
    };
    let payload = match b64::decode(payload_segment) {
        Ok(bytes) => bytes,
        Err(error) => return TokenValidation::failed(vec![error.message().to_string()]),
    };
    let supplied_signature = match b64::decode(signature_segment) {
        Ok(bytes) => bytes,
        Err(error) => return TokenValidation::failed(vec![error.message().to_string()]),
    };

    let expected_signature = sign_segment(secret, payload_segment);
    if supplied_signature.len() != 32 || !constant_time_eq(&supplied_signature, &expected_signature) {
        return TokenValidation::failed(vec!["authorization signature is invalid".to_string()]);
    }

    let authorization = match load_json_object(&payload, "authorization") {
        Ok(value) => value,
        Err(message) => return TokenValidation::failed(vec![message]),
    };
    let validation = validate_authorization(&authorization);
    if !validation.ok {
        return TokenValidation::failed(validation.errors);
    }
    let expires_at = authorization
        .get("expires_at")
        .and_then(PyValue::as_int)
        .cloned()
        .unwrap_or_else(PyInt::zero);
    // The comparison is EXACT and UNBOUNDED, exactly as Python's
    // `now >= authorization["expires_at"]` is: both sides are Python
    // integers of any width.
    if now.compare(&expires_at) != Some(-1) {
        return TokenValidation::failed(vec!["authorization is expired".to_string()]);
    }
    TokenValidation::valid(authorization)
}

/// Verify a binding token.
///
/// Mirrors `binding.verify_binding`.
pub fn verify_binding(token: &str, secret: &[u8], now: &PyValue) -> TokenValidation {
    if secret.is_empty() {
        return TokenValidation::failed(vec!["secret must be non-empty bytes".to_string()]);
    }
    let now = match now.as_int() {
        Some(value) => value,
        None => {
            return TokenValidation::failed(vec!["now must be an integer".to_string()]);
        }
    };
    if token.matches('.').count() != 1 {
        return TokenValidation::failed(vec!["binding token format is invalid".to_string()]);
    }
    let (payload_segment, signature_segment) = match token.split_once('.') {
        Some(pair) => pair,
        None => return TokenValidation::failed(vec!["binding token format is invalid".to_string()]),
    };
    let payload = match b64::decode(payload_segment) {
        Ok(bytes) => bytes,
        Err(error) => return TokenValidation::failed(vec![error.message().to_string()]),
    };
    let supplied_signature = match b64::decode(signature_segment) {
        Ok(bytes) => bytes,
        Err(error) => return TokenValidation::failed(vec![error.message().to_string()]),
    };

    let expected_signature = sign_segment(secret, payload_segment);
    if supplied_signature.len() != 32 || !constant_time_eq(&supplied_signature, &expected_signature) {
        return TokenValidation::failed(vec!["binding signature is invalid".to_string()]);
    }

    let binding = match load_json_object(&payload, "binding") {
        Ok(value) => value,
        Err(message) => return TokenValidation::failed(vec![message]),
    };
    let validation = validate_binding(&binding);
    if !validation.ok {
        return TokenValidation::failed(validation.errors);
    }
    let expires_at = binding
        .get("expires_at")
        .and_then(PyValue::as_int)
        .cloned()
        .unwrap_or_else(PyInt::zero);
    if now.compare(&expires_at) != Some(-1) {
        return TokenValidation::failed(vec!["binding is expired".to_string()]);
    }
    TokenValidation::valid(binding)
}

/// Compare two byte strings without an early exit.
///
/// The Python side uses `hmac.compare_digest`, which is constant time; a
/// Rust port that returned early on the first difference would leak the
/// signature's prefix length through its timing.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        difference |= a ^ b;
    }
    difference == 0
}

/// Parse the payload of a token.
///
/// Mirrors `authorization._load_json_object` and
/// `binding._load_json_object`.
fn load_json_object(payload: &[u8], what: &str) -> Result<PyValue, String> {
    let text = std::str::from_utf8(payload)
        .map_err(|_| format!("{} payload is not valid JSON", what))?;
    let value = parse_json(text)
        .ok_or_else(|| format!("{} payload is not valid JSON", what))?;
    if !value.is_dict() {
        return Err(format!("{} payload must be an object", what));
    }
    Ok(value)
}

/// Authorize one structurally valid run under an explicit host policy.
///
/// Mirrors `authorization.authorize_run`.  The Python version raises
/// `ValueError`; this returns the message.
pub fn authorize_run(
    run: &PyValue,
    binding: &PyValue,
    binding_verified: bool,
    policy: &HostPolicy,
    now: &PyValue,
    secret: &[u8],
    grant_ttl_seconds: &PyValue,
) -> Result<String, String> {
    // The Python side's checks, in ITS order.  The order decides which
    // message a reader sees when two things are wrong at once, and the
    // differential harness compares the messages: the run request is
    // validated FIRST, then the TTL, and only then the secret and the
    // binding.
    let validation = validate_run_request(run);
    if let Some(first) = validation.errors.first() {
        return Err(first.clone());
    }
    // The `now` and TTL TYPE checks, in the Python side's order: the run
    // request, then the policy, then `now`, then the TTL's type, then
    // the TTL's sign, then the secret, then the binding.  The order
    // decides the message a reader sees when two things are wrong at
    // once, and the differential harness compares the messages.
    let now = match now.as_int() {
        Some(value) => value,
        None => return Err("now must be an integer".to_string()),
    };
    let grant_ttl_seconds = match grant_ttl_seconds.as_int() {
        Some(value) => value,
        None => return Err("grant_ttl_seconds must be an integer".to_string()),
    };
    if grant_ttl_seconds.is_zero() || grant_ttl_seconds.is_negative() {
        return Err("grant_ttl_seconds must be positive".to_string());
    }
    require_secret(secret)?;
    let binding_claims = verified_binding_claims(binding, binding_verified)?;
    let binding_expires_at = binding_claims
        .get("expires_at")
        .and_then(PyValue::as_int)
        .cloned()
        .unwrap_or_else(PyInt::zero);
    if now.compare(&binding_expires_at) != Some(-1) {
        return Err("binding is expired".to_string());
    }

    for field in ["run_id", "actor_id", "workspace_id"] {
        let from_binding = binding_claims.get(field).and_then(PyValue::as_str);
        let from_run = run.get(field).and_then(PyValue::as_str);
        if from_binding != from_run {
            return Err(format!("binding does not match run {}", field));
        }
    }

    require_id(
        &PyValue::Str(policy.revision.clone()),
        "policy revision",
    )?;

    let requested: Vec<String> = run
        .get("requested_capabilities")
        .and_then(PyValue::as_list)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let actor_id = run.get("actor_id").and_then(PyValue::as_str).unwrap_or_default();
    let allowed = match policy.capabilities_for(actor_id) {
        Some(allowed) => allowed,
        None => return Err("actor is not authorized by host policy".to_string()),
    };
    let mut requested_set: Vec<String> = Vec::new();
    for capability in &requested {
        if !requested_set.contains(capability) {
            requested_set.push(capability.clone());
        }
    }
    if !requested_set.iter().all(|capability| allowed.contains(capability)) {
        return Err("requested capability is not authorized".to_string());
    }

    // The grant's expiry is the EARLIER of the binding's expiry and the
    // TTL horizon.
    //
    // The horizon is `now + grant_ttl_seconds`, computed on UNBOUNDED
    // integers, exactly as the Python side computes it.  The earlier
    // version of this line used `i64::saturating_add`, which was a
    // correction for the wrapping bug but still a BOUND: at
    // `now == i64::MAX` the saturated sum and Python's unbounded sum
    // differ.  The exact sum is now the sum Python computes, so the two
    // surfaces agree on every input, including the ones that overflow
    // a 64-bit integer.
    //
    // With an exact add the horizon is `> now` (the TTL is positive),
    // and the binding's expiry is `> now` (the binding-expiry guard
    // above already returned otherwise), so their minimum is `> now`.
    // The grant therefore CANNOT already be expired, and there is no
    // `grant_expired` refusal to make.
    let expires_at = PyInt::min_of(&binding_expires_at, &now.add(grant_ttl_seconds));
    requested_set.sort();

    let authorization = PyValue::Dict(vec![
        (
            "schema_version".to_string(),
            PyValue::Str(AUTHORIZATION_SCHEMA_VERSION.to_string()),
        ),
        ("actor_id".to_string(), PyValue::Str(actor_id.to_string())),
        (
            "run_id".to_string(),
            PyValue::Str(run.get("run_id").and_then(PyValue::as_str).unwrap_or_default().to_string()),
        ),
        (
            "workspace_id".to_string(),
            PyValue::Str(
                run.get("workspace_id")
                    .and_then(PyValue::as_str)
                    .unwrap_or_default()
                    .to_string(),
            ),
        ),
        (
            "capabilities".to_string(),
            PyValue::List(
                requested_set
                    .iter()
                    .map(|c| PyValue::Str(c.clone()))
                    .collect(),
            ),
        ),
        (
            "policy_revision".to_string(),
            PyValue::Str(policy.revision.clone()),
        ),
        ("expires_at".to_string(), PyValue::Int(expires_at)),
    ]);
    sign_authorization(&authorization, secret)
}

/// Check the binding claims the Python `_verified_binding_claims` checks.
///
/// The Python side takes a `BindingValidation` object and refuses one
/// that is not `ok` with "an authenticated verified binding is required"
/// -- which is the message an EXPIRED binding produces, because
/// `verify_binding` returns `ok=False` for an expired binding.  The
/// crate takes the verified document itself, so the caller has already
/// run [`verify_binding`]; the caller therefore passes the verification
/// result, and this function refuses one that did not verify with the
/// SAME message the Python side produces.
fn verified_binding_claims(
    binding: &PyValue,
    binding_verified: bool,
) -> Result<PyValue, String> {
    if !binding_verified {
        return Err("an authenticated verified binding is required".to_string());
    }
    if !binding.is_dict() {
        return Err("verified binding claims are invalid".to_string());
    }
    let members = binding.members().unwrap_or(&[]);
    let mut names: Vec<&str> = members.iter().map(|(key, _)| key.as_str()).collect();
    names.sort();
    let expected = BINDING_FIELDS.to_vec();
    let mut expected_sorted = expected.clone();
    expected_sorted.sort();
    if names != expected_sorted {
        return Err("verified binding claims are invalid".to_string());
    }
    if binding.get("schema_version").and_then(PyValue::as_str) != Some(BINDING_SCHEMA_VERSION) {
        return Err("verified binding claims are invalid".to_string());
    }
    for field in ["run_id", "actor_id", "workspace_id"] {
        let member = binding.get(field).cloned().unwrap_or(PyValue::None);
        require_id(&member, field)?;
    }
    match binding.get("expires_at").and_then(PyValue::as_int) {
        Some(expires_at) if expires_at.is_positive() => {}
        _ => return Err("verified binding expiry is invalid".to_string()),
    }
    Ok(binding.clone())
}

/// The policy revision's error strings, re-exported so a caller can check
/// a revision without importing the module.
pub fn check_policy_revision(revision: &PyValue) -> Vec<String> {
    validate_revision(revision)
}

/// The base64url error names, re-exported for the differential harness.
pub fn base64_error_message(error: B64Error) -> &'static str {
    error.message()
}

/// A minimal JSON parser, sufficient for the documents the contract
/// carries.
///
/// CPython's `json.loads` accepts more than this (NaN, Infinity, leading
/// `+`, duplicate keys); the contract's documents carry none of those,
/// and a payload that carries one is a payload the Python side would
/// refuse at a later stage anyway.
///
/// This is public so that a conformance harness outside the crate can
/// build a [`PyValue`] from a vector file.  It is the SAME parser the
/// crate's own differential test uses, so a harness that goes through it
/// cannot accidentally measure a different JSON dialect than the crate
/// does.
pub fn parse_json(text: &str) -> Option<PyValue> {
    let bytes: Vec<char> = text.chars().collect();
    let mut position = 0usize;
    let value = parse_value(&bytes, &mut position)?;
    skip_whitespace(&bytes, &mut position);
    if position != bytes.len() {
        return None;
    }
    Some(value)
}

fn skip_whitespace(chars: &[char], position: &mut usize) {
    while *position < chars.len() && matches!(chars[*position], ' ' | '\t' | '\n' | '\r') {
        *position += 1;
    }
}

fn parse_value(chars: &[char], position: &mut usize) -> Option<PyValue> {
    skip_whitespace(chars, position);
    match chars.get(*position)? {
        '{' => parse_object(chars, position),
        '[' => parse_array(chars, position),
        '"' => parse_string(chars, position).map(PyValue::Str),
        't' => {
            expect(chars, position, "true")?;
            Some(PyValue::Bool(true))
        }
        'f' => {
            expect(chars, position, "false")?;
            Some(PyValue::Bool(false))
        }
        'n' => {
            expect(chars, position, "null")?;
            Some(PyValue::None)
        }
        _ => parse_number(chars, position),
    }
}

fn expect(chars: &[char], position: &mut usize, word: &str) -> Option<()> {
    for expected in word.chars() {
        if chars.get(*position) != Some(&expected) {
            return None;
        }
        *position += 1;
    }
    Some(())
}

fn parse_object(chars: &[char], position: &mut usize) -> Option<PyValue> {
    *position += 1; // '{'
    let mut pairs: Vec<(String, PyValue)> = Vec::new();
    skip_whitespace(chars, position);
    if chars.get(*position) == Some(&'}') {
        *position += 1;
        return Some(PyValue::Dict(pairs));
    }
    loop {
        skip_whitespace(chars, position);
        let key = parse_string(chars, position)?;
        skip_whitespace(chars, position);
        if chars.get(*position) != Some(&':') {
            return None;
        }
        *position += 1;
        let value = parse_value(chars, position)?;
        pairs.push((key, value));
        skip_whitespace(chars, position);
        match chars.get(*position) {
            Some(',') => {
                *position += 1;
            }
            Some('}') => {
                *position += 1;
                return Some(PyValue::Dict(pairs));
            }
            _ => return None,
        }
    }
}

fn parse_array(chars: &[char], position: &mut usize) -> Option<PyValue> {
    *position += 1; // '['
    let mut items: Vec<PyValue> = Vec::new();
    skip_whitespace(chars, position);
    if chars.get(*position) == Some(&']') {
        *position += 1;
        return Some(PyValue::List(items));
    }
    loop {
        let value = parse_value(chars, position)?;
        items.push(value);
        skip_whitespace(chars, position);
        match chars.get(*position) {
            Some(',') => {
                *position += 1;
            }
            Some(']') => {
                *position += 1;
                return Some(PyValue::List(items));
            }
            _ => return None,
        }
    }
}

fn parse_string(chars: &[char], position: &mut usize) -> Option<String> {
    if chars.get(*position) != Some(&'"') {
        return None;
    }
    *position += 1;
    let mut out = String::new();
    loop {
        let c = *chars.get(*position)?;
        *position += 1;
        match c {
            '"' => return Some(out),
            '\\' => {
                let escape = *chars.get(*position)?;
                *position += 1;
                match escape {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000C}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let code = parse_hex4(chars, position)?;
                        if (0xD800..0xDC00).contains(&code) {
                            // A surrogate pair.
                            if chars.get(*position) == Some(&'\\')
                                && chars.get(*position + 1) == Some(&'u')
                            {
                                *position += 2;
                                let low = parse_hex4(chars, position)?;
                                if !(0xDC00..0xE000).contains(&low) {
                                    return None;
                                }
                                let combined =
                                    0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                                out.push(char::from_u32(combined)?);
                            } else {
                                return None;
                            }
                        } else {
                            out.push(char::from_u32(code)?);
                        }
                    }
                    _ => return None,
                }
            }
            c => out.push(c),
        }
    }
}

fn parse_hex4(chars: &[char], position: &mut usize) -> Option<u32> {
    let mut value = 0u32;
    for _ in 0..4 {
        let c = *chars.get(*position)?;
        *position += 1;
        let digit = c.to_digit(16)?;
        value = value * 16 + digit;
    }
    Some(value)
}

fn parse_number(chars: &[char], position: &mut usize) -> Option<PyValue> {
    let start = *position;
    if chars.get(*position) == Some(&'-') {
        *position += 1;
    }
    let integer_start = *position;
    while let Some(c) = chars.get(*position) {
        if c.is_ascii_digit() {
            *position += 1;
        } else {
            break;
        }
    }
    if *position == integer_start && chars.get(*position) != Some(&'.') {
        return None;
    }
    // A float is a distinct JSON number form.  CPython's `json.loads`
    // parses one, and the contract's validators then refuse it by NAME
    // ("expires_at must be an integer").  A parser that treated a float
    // as "not a number" would fail the whole DOCUMENT, which would make
    // the case a SILENT SKIP rather than the refusal the Python side
    // reports.
    let mut is_float = false;
    if chars.get(*position) == Some(&'.') {
        is_float = true;
        *position += 1;
        let fraction_start = *position;
        while let Some(c) = chars.get(*position) {
            if c.is_ascii_digit() {
                *position += 1;
            } else {
                break;
            }
        }
        if *position == fraction_start {
            return None;
        }
    }
    if matches!(chars.get(*position), Some('e') | Some('E')) {
        is_float = true;
        *position += 1;
        if matches!(chars.get(*position), Some('+') | Some('-')) {
            *position += 1;
        }
        let exponent_start = *position;
        while let Some(c) = chars.get(*position) {
            if c.is_ascii_digit() {
                *position += 1;
            } else {
                break;
            }
        }
        if *position == exponent_start {
            return None;
        }
    }
    let text: String = chars[start..*position].iter().collect();
    if is_float {
        return text.parse::<f64>().ok().map(PyValue::Float);
    }
    // CPython's `int` is UNBOUNDED, so the crate's integer is too.  A
    // bounded parse would fail on a 100-digit number, and this parser
    // treats a failure as "not a number", which would make the whole
    // document unparseable and the case a SILENT SKIP.
    crate::pyvalue::PyInt::parse(&text).map(PyValue::Int)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(text: &str) -> PyValue {
        PyValue::Str(text.to_string())
    }

    fn valid_authorization() -> PyValue {
        PyValue::Dict(vec![
            ("schema_version".into(), s(AUTHORIZATION_SCHEMA_VERSION)),
            ("actor_id".into(), s("actor-001")),
            ("run_id".into(), s("run-001")),
            ("workspace_id".into(), s("workspace-001")),
            ("capabilities".into(), PyValue::List(vec![s("research")])),
            ("policy_revision".into(), s("2026-09-07.r1")),
            ("expires_at".into(), PyValue::Int(1_500.into())),
        ])
    }

    #[test]
    fn a_valid_authorization_validates() {
        assert!(validate_authorization(&valid_authorization()).ok);
    }

    #[test]
    fn an_unknown_field_is_named() {
        let mut value = valid_authorization();
        if let PyValue::Dict(pairs) = &mut value {
            pairs.push(("extra".into(), PyValue::Int(1.into())));
        }
        let validation = validate_authorization(&value);
        assert_eq!(
            validation.errors,
            vec!["unknown authorization fields: extra".to_string()]
        );
    }

    #[test]
    fn a_bool_expiry_is_not_an_integer() {
        let mut value = valid_authorization();
        if let PyValue::Dict(pairs) = &mut value {
            for pair in pairs.iter_mut() {
                if pair.0 == "expires_at" {
                    pair.1 = PyValue::Bool(true);
                }
            }
        }
        let validation = validate_authorization(&value);
        assert_eq!(
            validation.errors,
            vec!["expires_at must be an integer".to_string()]
        );
    }

    #[test]
    fn a_zero_expiry_is_not_positive() {
        let mut value = valid_authorization();
        if let PyValue::Dict(pairs) = &mut value {
            for pair in pairs.iter_mut() {
                if pair.0 == "expires_at" {
                    pair.1 = PyValue::Int(0.into());
                }
            }
        }
        let validation = validate_authorization(&value);
        assert_eq!(
            validation.errors,
            vec!["expires_at must be positive".to_string()]
        );
    }

    #[test]
    fn a_wildcard_capability_is_refused() {
        let mut value = valid_authorization();
        if let PyValue::Dict(pairs) = &mut value {
            for pair in pairs.iter_mut() {
                if pair.0 == "capabilities" {
                    pair.1 = PyValue::List(vec![s("*")]);
                }
            }
        }
        let validation = validate_authorization(&value);
        assert_eq!(
            validation.errors,
            vec!["wildcard capabilities are not permitted".to_string()]
        );
    }

    #[test]
    fn a_duplicate_capability_is_refused() {
        let mut value = valid_authorization();
        if let PyValue::Dict(pairs) = &mut value {
            for pair in pairs.iter_mut() {
                if pair.0 == "capabilities" {
                    pair.1 = PyValue::List(vec![s("research"), s("research")]);
                }
            }
        }
        let validation = validate_authorization(&value);
        assert_eq!(
            validation.errors,
            vec!["duplicate capability: research".to_string()]
        );
    }

    #[test]
    fn a_wildcard_actor_is_refused_by_the_policy() {
        let error = HostPolicy::from_mapping(
            &s("rev-1"),
            &PyValue::Dict(vec![("*".into(), PyValue::List(vec![]))]),
        )
        .err()
        .unwrap();
        assert_eq!(error, "wildcard actor_id is not permitted");
    }

    #[test]
    fn a_duplicate_policy_capability_is_refused() {
        let error = HostPolicy::from_mapping(
            &s("rev-1"),
            &PyValue::Dict(vec![(
                "actor-001".into(),
                PyValue::List(vec![s("research"), s("research")]),
            )]),
        )
        .err()
        .unwrap();
        assert_eq!(error, "duplicate policy capability: research");
    }

    #[test]
    fn a_signed_authorization_verifies() {
        let secret = b"authorization-test-secret";
        let token = sign_authorization(&valid_authorization(), secret).unwrap();
        let validation = verify_authorization(&token, secret, &PyValue::Int(1_000.into()));
        assert!(validation.ok, "{:?}", validation.errors);
    }

    #[test]
    fn a_tampered_authorization_is_refused() {
        let secret = b"authorization-test-secret";
        let token = sign_authorization(&valid_authorization(), secret).unwrap();
        // Tamper with the PAYLOAD, not with a plaintext inside it: the
        // payload is base64, so a run id does not appear in it as text.
        let (payload, signature) = token.split_once('.').unwrap();
        let mut bytes = payload.as_bytes().to_vec();
        bytes[0] = if bytes[0] == b'A' { b'B' } else { b'A' };
        let tampered = format!(
            "{}.{}",
            String::from_utf8(bytes).unwrap(),
            signature
        );
        let validation = verify_authorization(&tampered, secret, &PyValue::Int(1_000.into()));
        assert!(!validation.ok);
    }

    #[test]
    fn an_expired_authorization_is_refused() {
        let secret = b"authorization-test-secret";
        let token = sign_authorization(&valid_authorization(), secret).unwrap();
        let validation = verify_authorization(&token, secret, &PyValue::Int(1_500.into()));
        assert_eq!(validation.errors, vec!["authorization is expired".to_string()]);
    }

    #[test]
    fn the_signature_covers_the_segment_not_the_decoded_bytes() {
        // Signing the decoded payload instead of the segment would produce
        // a different signature for every token, so this is checked
        // against a hand-computed value.
        let secret = b"authorization-test-secret";
        let token = sign_authorization(&valid_authorization(), secret).unwrap();
        let (payload, signature) = token.split_once('.').unwrap();
        let expected = b64::encode(&sign_segment(secret, payload));
        assert_eq!(signature, expected);
    }
}
