//! The Rust authorization crate's adapter for the kernel-boundary
//! conformance suite.
//!
//! The crate is **not** changed by this slice's contract work: this
//! binary reads the same vector file the Python surface reads, evaluates
//! each case against the crate, and reports the outcome under the
//! contract's **reason codes**.
//!
//! The mapping mirrors `scripts/kernel-contract/python_surface.py`: each
//! contract code is tied to the exact message the crate produces.  The
//! crate's messages are the Python side's messages (that is what slice 1
//! measured), so the two mappings agree by construction -- but they are
//! written independently, so a divergence between the two surfaces'
//! behaviour would show up as a code mismatch rather than as a silent
//! agreement.
//!
//! The crate's own error strings are the Python's; this binary translates
//! them into codes.  A message with no code is reported as `unmapped:` and
//! the runner counts that as a MISMATCH.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};

use northstar_authz::authz::{
    parse_json, sign_authorization, sign_binding, validate_authorization, validate_binding,
    validate_run_request, verify_authorization, verify_binding, HostPolicy,
};
use northstar_authz::json::Json;
use northstar_authz::pyvalue::{validate_revision, validate_schema_version, PyValue};

const CONTRACT_VERSION: &str = "northstar.kernel.contract.v1";

/// Translate one message into contract codes.
///
/// The codes are matched by prefix where the message carries an index or
/// a value, because two different codes share some prefixes.
fn codes_for(message: &str, op: &str) -> Vec<String> {
    // Operation-scoped prose: the host's policy builder reuses the
    // contract's id rule and the authorization validator's wildcard
    // prose, so the same sentence means a different refusal depending on
    // the caller.
    match (op, message) {
        ("host_policy", "wildcard actor_id is not permitted") => {
            return vec!["policy_wildcard_actor".to_string()]
        }
        ("host_policy", "wildcard capabilities are not permitted") => {
            return vec!["policy_wildcard_capability".to_string()]
        }
        ("validate_authorization", "wildcard capabilities are not permitted") => {
            return vec!["capabilities_wildcard".to_string()]
        }
        _ => {}
    }

    let exact: &[(&str, &str)] = &[
        ("request must be an object", "request_not_object"),
        ("authorization must be an object", "authorization_not_object"),
        ("binding must be an object", "binding_not_object"),
        ("schema_version must be northstar.run.v1", "schema_version_mismatch"),
        (
            "schema_version must be northstar.authorization.v1",
            "schema_version_mismatch",
        ),
        ("task_kind is not permitted", "task_kind_not_permitted"),
        ("prompt must be a non-empty string", "prompt_invalid"),
        ("prompt exceeds maximum size", "prompt_too_long"),
        ("timeout_ms must be an integer", "timeout_not_integer"),
        ("timeout_ms is outside the permitted range", "timeout_out_of_range"),
        ("requested_capabilities must be a list", "capabilities_not_list"),
        (
            "requested_capabilities has too many entries",
            "capabilities_too_many",
        ),
        ("capabilities must be a list", "capabilities_not_list"),
        ("capabilities has too many entries", "capabilities_too_many"),
        ("capability must be a non-empty string", "capability_not_string"),
        ("capability is too long", "capability_too_long"),
        ("wildcard capabilities are not permitted", "capabilities_wildcard"),
        ("expires_at must be an integer", "expires_at_not_integer"),
        ("expires_at must be positive", "expires_at_not_positive"),
        ("policy revision must be a string", "revision_not_string"),
        (
            "policy revision must be a non-empty string",
            "revision_invalid",
        ),
        ("policy revision is too long", "revision_too_long"),
        (
            "policy revision must not contain whitespace, /, or \\",
            "revision_invalid",
        ),
        (
            "actor_capabilities must be a mapping",
            "policy_actor_capabilities_not_mapping",
        ),
        (
            "actor capabilities must be an iterable of names",
            "policy_capabilities_not_iterable",
        ),
        (
            "actor capabilities must be iterable",
            "policy_capabilities_not_iterable",
        ),
        ("invalid base64url segment", "base64url_segment_invalid"),
        ("invalid base64url padding", "base64url_padding_invalid"),
        ("secret must be non-empty bytes", "secret_invalid"),
        ("authorization token format is invalid", "token_malformed"),
        ("binding token format is invalid", "token_malformed"),
        ("authorization signature is invalid", "signature_mismatch"),
        ("binding signature is invalid", "signature_mismatch"),
        ("authorization is expired", "authorization_expired"),
        ("binding is expired", "binding_expired"),
        ("authorization payload is not valid JSON", "json_invalid"),
        ("binding payload is not valid JSON", "json_invalid"),
        ("now must be an integer", "now_not_integer"),
        (
            "an authenticated verified binding is required",
            "binding_required",
        ),
        ("verified binding claims are invalid", "binding_claims_invalid"),
        (
            "verified binding expiry is invalid",
            "binding_claims_invalid",
        ),
        (
            "actor is not authorized by host policy",
            "actor_not_authorized",
        ),
        (
            "requested capability is not authorized",
            "capability_not_authorized",
        ),
        (
            "grant_ttl_seconds must be an integer",
            "grant_ttl_invalid",
        ),
        ("grant_ttl_seconds must be positive", "grant_ttl_invalid"),
        // NOTE: there is deliberately NO `grant_expired` entry.  The
        // grant expiry is the earlier of the binding's expiry and the
        // TTL horizon, and the binding-expiry guard has already refused
        // any binding that is not in the future -- so the computed grant
        // CANNOT already be expired.  The registry carries no
        // unreachable refusal.
    ];
    for (text, code) in exact {
        if message == *text {
            return vec![code.to_string()];
        }
    }

    // Indexed prose: `capabilities[0] must be a non-empty string`.
    let indexed: &[(&str, &str, &str)] = &[
        (
            "capabilities[",
            " must be a non-empty string",
            "capability_not_string",
        ),
        ("capabilities[", " is too long", "capability_too_long"),
        (
            "requested_capabilities[",
            " must be a non-empty string",
            "capability_not_string",
        ),
        ("requested_capabilities[", " is too long", "capability_too_long"),
    ];
    for (prefix, suffix, code) in indexed {
        if message.starts_with(prefix) && message.ends_with(suffix) {
            return vec![code.to_string()];
        }
    }

    // Prefixed prose.
    let prefixed: &[(&str, &str)] = &[
        ("unknown request fields: ", "unknown_field"),
        ("unknown authorization fields: ", "unknown_field"),
        ("unknown binding fields: ", "unknown_field"),
        ("duplicate requested capability: ", "capability_duplicate"),
        ("duplicate capability: ", "capability_duplicate"),
        ("duplicate policy capability: ", "policy_duplicate_capability"),
        ("wildcard actor_id is not permitted", "id_wildcard"),
        ("policy schema_version must be a string", "schema_version_malformed"),
        (
            "unsupported policy schema_version ",
            "schema_version_mismatch",
        ),
        ("binding does not match run ", "binding_mismatch"),
    ];
    for (prefix, code) in prefixed {
        if message.starts_with(prefix) {
            return vec![code.to_string()];
        }
    }

    // Per-field identifier prose: `run_id must be a non-empty string`.
    for field in ["run_id", "actor_id", "workspace_id", "parent_run_id"] {
        let forms: &[(&str, &str)] = &[
            (&format!("{field} must be a non-empty string"), "id_invalid"),
            (&format!("{field} is too long"), "id_too_long"),
            (
                &format!("{field} must not contain whitespace, /, or \\"),
                "id_invalid",
            ),
            (&format!("wildcard {field} is not permitted"), "id_wildcard"),
        ];
        for (text, code) in forms {
            if message == *text {
                return vec![code.to_string()];
            }
        }
    }

    vec![format!("unmapped:{message}")]
}

/// The contract-version rule, implemented once per surface.
fn check_contract_version(value: &PyValue) -> Vec<String> {
    let raw = match value {
        PyValue::Dict(pairs) => pairs
            .iter()
            .find(|(key, _)| key == "contract_version")
            .map(|(_, item)| item.clone()),
        _ => None,
    };
    match raw {
        None => vec!["contract_version_missing".to_string()],
        Some(PyValue::Str(text)) if text.is_empty() => {
            vec!["contract_version_missing".to_string()]
        }
        Some(PyValue::Str(text)) if text != CONTRACT_VERSION => {
            vec!["contract_version_unsupported".to_string()]
        }
        Some(PyValue::Str(_)) => Vec::new(),
        Some(_) => vec!["contract_version_malformed".to_string()],
    }
}

/// Build a result object.
fn result(kind: &str, codes: Vec<String>) -> Json {
    let code_items: Vec<Json> = codes.into_iter().map(Json::string).collect();
    Json::object([
        ("kind", Json::string(kind)),
        ("codes", Json::Array(code_items)),
    ])
}

fn evaluate(case: &BTreeMap<String, PyValue>) -> Json {
    let op = case
        .get("op")
        .and_then(|value| value.as_str())
        .unwrap_or_default()
        .to_string();
    // The case's own JSON text is not kept, so the input is rebuilt from
    // the parsed value.  Rebuilding through `to_ascii_json` and re-parsing
    // would change numbers (there are none) and is wasteful; instead the
    // input is read directly out of the parsed case.
    let payload = case.get("input").cloned().unwrap_or_else(|| PyValue::None);

    match op.as_str() {
        "check_contract_version" => {
            let value = payload.clone();
            let codes = check_contract_version(&value);
            let kind = if codes.is_empty() { "accept" } else { "refuse" };
            result(kind, codes)
        }
        "validate_run_request" => {
            let value = payload.clone();
            let validation = validate_run_request(&value);
            if validation.ok {
                result("accept", Vec::new())
            } else {
                let codes = validation
                    .errors
                    .iter()
                    .flat_map(|message| codes_for(message, &op))
                    .collect();
                result("refuse", codes)
            }
        }
        "validate_authorization" => {
            let value = payload.clone();
            let validation = validate_authorization(&value);
            if validation.ok {
                result("accept", Vec::new())
            } else {
                let codes = validation
                    .errors
                    .iter()
                    .flat_map(|message| codes_for(message, &op))
                    .collect();
                result("refuse", codes)
            }
        }
        "validate_binding" => {
            let value = payload.clone();
            let validation = validate_binding(&value);
            if validation.ok {
                result("accept", Vec::new())
            } else {
                let codes = validation
                    .errors
                    .iter()
                    .flat_map(|message| codes_for(message, &op))
                    .collect();
                result("refuse", codes)
            }
        }
        "validate_revision" => {
            let value = payload.clone();
            let errors = validate_revision(&value);
            if errors.is_empty() {
                result("accept", Vec::new())
            } else {
                let codes = errors
                    .iter()
                    .flat_map(|message| codes_for(message, &op))
                    .collect();
                result("refuse", codes)
            }
        }
        "validate_schema_version" => {
            let value = payload.clone();
            let errors = validate_schema_version(&value);
            if errors.is_empty() {
                result("accept", Vec::new())
            } else {
                let codes = errors
                    .iter()
                    .flat_map(|message| codes_for(message, &op))
                    .collect();
                result("refuse", codes)
            }
        }
        "host_policy" => {
            let revision = payload
                .get("revision")
                .cloned()
                .unwrap_or_else(|| PyValue::None);
            let capabilities = payload
                .get("actor_capabilities")
                .cloned()
                .unwrap_or_else(|| PyValue::None);
            match HostPolicy::from_mapping(&revision, &capabilities) {
                Ok(_) => result("accept", Vec::new()),
                Err(message) => {
                    let codes = codes_for(&message, &op);
                    result("refuse", codes)
                }
            }
        }
        "base64url_decode" => {
            let text = payload.as_str().unwrap_or_default();
            match northstar_authz::b64::decode(text) {
                Ok(_) => result("accept", Vec::new()),
                Err(error) => {
                    let codes = codes_for(error.message(), &op);
                    result("refuse", codes)
                }
            }
        }
        "base64url_encode" => {
            let text = payload.as_str().unwrap_or_default();
            let _ = northstar_authz::b64::encode(text.as_bytes());
            result("accept", Vec::new())
        }
        "canonical_json" => match &payload {
            PyValue::Dict(_) => result("accept", Vec::new()),
            _ => result("refuse", vec!["canonical_json_not_object".to_string()]),
        },
        "sign_authorization" => {
            let document = payload.get("document").cloned().unwrap_or_else(|| PyValue::None);
            let secret = secret_bytes(payload.get("secret"));
            match sign_authorization(&document, &secret) {
                Ok(_) => result("accept", Vec::new()),
                Err(message) => {
                    let codes = codes_for(&message, &op);
                    result("refuse", codes)
                }
            }
        }
        "sign_binding" => {
            let document = payload.get("document").cloned().unwrap_or_else(|| PyValue::None);
            let secret = secret_bytes(payload.get("secret"));
            match sign_binding(&document, &secret) {
                Ok(_) => result("accept", Vec::new()),
                Err(message) => {
                    let codes = codes_for(&message, &op);
                    result("refuse", codes)
                }
            }
        }
        "verify_authorization" => {
            let token = payload.get("token").and_then(PyValue::as_str).unwrap_or_default();
            let secret = secret_bytes(payload.get("secret"));
            // The RAW value, not a coerced one: the crate's `now`
            // type check must fire on a bool, a float, a string or a
            // missing value, exactly as the Python side's does.
            let now = payload.get("now").cloned().unwrap_or(PyValue::None);
            let validation = verify_authorization(token, &secret, &now);
            if validation.ok {
                result("accept", Vec::new())
            } else {
                let codes = validation
                    .errors
                    .iter()
                    .flat_map(|message| codes_for(message, &op))
                    .collect();
                result("refuse", codes)
            }
        }
        "verify_binding" => {
            let token = payload.get("token").and_then(PyValue::as_str).unwrap_or_default();
            let secret = secret_bytes(payload.get("secret"));
            let now = payload.get("now").cloned().unwrap_or(PyValue::None);
            let validation = verify_binding(token, &secret, &now);
            if validation.ok {
                result("accept", Vec::new())
            } else {
                let codes = validation
                    .errors
                    .iter()
                    .flat_map(|message| codes_for(message, &op))
                    .collect();
                result("refuse", codes)
            }
        }
        "authorize_run" => authorize_run(&payload, &op),
        "host_admission" => host_admission(&payload, &op),
        _ => result("not_implemented", Vec::new()),
    }
}

/// The case's secret, as bytes.
///
/// An absent secret is the EMPTY secret, so the case that asks for the
/// `secret_invalid` refusal does not need a special spelling.
fn secret_bytes(value: Option<&PyValue>) -> Vec<u8> {
    match value {
        Some(PyValue::Str(text)) => text.as_bytes().to_vec(),
        _ => Vec::new(),
    }
}

/// The host's own `authorize_run`, under the contract's codes.
fn authorize_run(payload: &PyValue, op: &str) -> Json {
    let run = payload.get("run").cloned().unwrap_or_else(|| PyValue::None);
    let policy_spec = payload
        .get("policy")
        .cloned()
        .unwrap_or_else(|| PyValue::None);
    let revision = policy_spec
        .get("revision")
        .cloned()
        .unwrap_or_else(|| PyValue::None);
    let capabilities = policy_spec
        .get("actor_capabilities")
        .cloned()
        .unwrap_or_else(|| PyValue::None);
    let policy = match HostPolicy::from_mapping(&revision, &capabilities) {
        Ok(policy) => policy,
        Err(message) => {
            let codes = codes_for(&message, op);
            return result("refuse", codes);
        }
    };

    // The binding is either already verified (the case says so) or the
    // case carries a token the crate verifies itself.
    let binding_spec = payload
        .get("binding")
        .cloned()
        .unwrap_or_else(|| PyValue::None);
    let mut binding_claims = binding_spec
        .get("document")
        .cloned()
        .unwrap_or_else(|| PyValue::None);
    let mut binding_verified = false;
    if matches!(
        binding_spec.get("verified"),
        Some(PyValue::Bool(true))
    ) {
        binding_verified = true;
    } else if let Some(token) = binding_spec.get("token").and_then(PyValue::as_str) {
        let secret = secret_bytes(binding_spec.get("secret"));
        let now = binding_spec
            .get("now")
            .cloned()
            .unwrap_or_else(|| payload.get("now").cloned().unwrap_or(PyValue::None));
        let validation = verify_binding(token, &secret, &now);
        binding_verified = validation.ok;
        binding_claims = validation.document.unwrap_or(PyValue::None);
    }

    // The RAW values, not coerced ones, so the crate's type checks
    // fire and the two surfaces answer the same way.
    let now = payload.get("now").cloned().unwrap_or(PyValue::None);
    let secret = secret_bytes(payload.get("secret"));
    let ttl = payload
        .get("grant_ttl_seconds")
        .cloned()
        .unwrap_or(PyValue::Int(northstar_authz::pyvalue::PyInt::from_i64(300)));

    match northstar_authz::authz::authorize_run(
        &run,
        &binding_claims,
        binding_verified,
        &policy,
        &now,
        &secret,
        &ttl,
    ) {
        Ok(_) => result("accept", Vec::new()),
        Err(message) => {
            let codes = codes_for(&message, op);
            result("refuse", codes)
        }
    }
}

/// The ADMISSION SEAM, end to end, under the contract's codes.
///
/// This is the seam operation: a payload that carries a
/// `contract_version` travels through the crate's own chain --
///
///     run request -> binding token -> verified binding -> authorized
///     grant -> verified grant
///
/// -- and the contract's version rule is applied at the seam.  The
/// version is checked FIRST, because a payload that claims a contract
/// version this surface does not implement must be refused before any
/// of its fields are read.
///
/// The crate has no audit surface; its reply boundary is the VERIFIED
/// grant, which is what the Python side's reply surface is built from.
/// Nothing here is wired into the live host.
fn host_admission(payload: &PyValue, op: &str) -> Json {
    let run = payload.get("run").cloned().unwrap_or_else(|| PyValue::None);
    if !run.is_dict() {
        return result("refuse", vec!["request_not_object".to_string()]);
    }

    // The contract's version rule, at the seam.
    let document = payload
        .get("document")
        .cloned()
        .unwrap_or_else(|| PyValue::None);
    let version_codes = check_contract_version(&document);
    if !version_codes.is_empty() {
        return result("refuse", version_codes);
    }

    // The RAW values, not coerced ones: the crate's type checks must
    // fire at the seam exactly as they do on the Python side.
    let now = payload.get("now").cloned().unwrap_or(PyValue::None);
    let secret = secret_bytes(payload.get("secret"));
    let binding_secret = match payload.get("binding_secret") {
        Some(PyValue::Str(text)) => text.as_bytes().to_vec(),
        _ => secret.clone(),
    };
    let ttl = payload
        .get("grant_ttl_seconds")
        .cloned()
        .unwrap_or(PyValue::Int(northstar_authz::pyvalue::PyInt::from_i64(300)));

    // The binding, verified by the crate itself.
    let binding_token = payload
        .get("binding_token")
        .and_then(PyValue::as_str)
        .unwrap_or_default();
    let verification = verify_binding(binding_token, &binding_secret, &now);
    if !verification.ok {
        let codes = verification
            .errors
            .iter()
            .flat_map(|message| codes_for(message, op))
            .collect();
        return result("refuse", codes);
    }
    let binding_claims = verification.document.unwrap_or(PyValue::None);

    // The policy.
    let policy_spec = payload
        .get("policy")
        .cloned()
        .unwrap_or_else(|| PyValue::None);
    let revision = policy_spec
        .get("revision")
        .cloned()
        .unwrap_or_else(|| PyValue::None);
    let capabilities = policy_spec
        .get("actor_capabilities")
        .cloned()
        .unwrap_or_else(|| PyValue::None);
    let policy = match HostPolicy::from_mapping(&revision, &capabilities) {
        Ok(policy) => policy,
        Err(message) => {
            let codes = codes_for(&message, op);
            return result("refuse", codes);
        }
    };

    // The grant.
    let grant_token = match northstar_authz::authz::authorize_run(
        &run,
        &binding_claims,
        true,
        &policy,
        &now,
        &secret,
        &ttl,
    ) {
        Ok(token) => token,
        Err(message) => {
            let codes = codes_for(&message, op);
            return result("refuse", codes);
        }
    };

    // The reply surface: the grant, verified.
    let grant = verify_authorization(&grant_token, &secret, &now);
    if !grant.ok {
        let codes = grant
            .errors
            .iter()
            .flat_map(|message| codes_for(message, op))
            .collect();
        return result("refuse", codes);
    }
    result("accept", Vec::new())
}

fn main() {
    let mut input = String::new();
    if io::stdin().read_to_string(&mut input).is_err() {
        std::process::exit(2);
    }
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in input.split('\n') {
        if line.trim().is_empty() {
            continue;
        }
        let parsed = parse_json(line);
        let case = match parsed {
            Some(PyValue::Dict(pairs)) => pairs.into_iter().collect::<BTreeMap<_, _>>(),
            _ => continue,
        };
        let id = case
            .get("id")
            .and_then(|value| value.as_str())
            .unwrap_or_default()
            .to_string();
        let answer = evaluate(&case);
        let record = Json::object([("id", Json::string(id)), ("result", answer)]);
        let _ = writeln!(out, "{}", record.to_ascii_json());
    }
}
