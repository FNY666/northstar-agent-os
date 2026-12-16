//! The differential harness: the Rust half.
//!
//! The same vector file is evaluated by the Python implementation
//! (`scripts/northstar-authz/differential_python.py`) and by this crate, and the two
//! results must be identical -- byte for byte, including the ORDER of an
//! error tuple, the EXACT text of an error message, and every byte of a
//! signed token.
//!
//! # Why the harness shells out instead of embedding the answers
//!
//! The obvious shortcut is to record the Python side's answers once and
//! compare the Rust against the recording.  That shortcut measures the
//! Rust against a SNAPSHOT, and a snapshot goes stale the moment the
//! Python side changes -- at which point the harness is comparing the
//! Rust against an old Python, and reporting agreement that no longer
//! exists.  So the harness runs the Python side LIVE, on the same
//! vectors, in the same test.
//!
//! # Why the comparison is on serialized bytes
//!
//! The two sides produce results in different shapes -- a Python list of
//! errors and a Rust `Vec<String>` are the same thing only by
//! convention.  The harness therefore reduces each result to a canonical
//! JSON string on BOTH sides and compares the strings.  A difference in
//! an error's position in the tuple, in a message's wording, or in one
//! byte of a token all show up as a difference in the string.
//!
//! # The vectors are generated
//!
//! `vectors/vectors.jsonl` is the output of `scripts/northstar-authz/gen_vectors.py`, and
//! the `the_vector_file_is_the_generator_output` test checks that the
//! committed file is the generator's CURRENT output.  A hand-edited
//! vector file would fail that test, so the vector set cannot drift away
//! from the generator that documents its shape.
//!
//! # The Python side must be present
//!
//! The harness needs `python3` and the repository's Python components.  If
//! `python3` is missing the test PANICS rather than skipping: a skipped
//! differential test is an absent observation, and an absent observation
//! is not a passing observation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use northstar_authz::authz;
use northstar_authz::json::Json;
use northstar_authz::pyvalue::{self, PyValue};

/// The repository root, derived from this file's location.
fn repo_root() -> PathBuf {
    // crates/northstar-authz/tests/differential.rs -> the repository root
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("the crate lives two directories below the repository root")
        .to_path_buf()
}

/// The vector file.
fn vectors_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("vectors")
        .join("vectors.jsonl")
}

/// The minimum number of vectors the brief requires.
const MINIMUM_VECTORS: usize = 50;

/// Parse a JSON document into the crate's [`PyValue`].
///
/// The vectors are JSON, and the Python side's inputs are Python values,
/// so the vector's JSON is read as a Python value.  A JSON `true` is a
/// Python `True`, a JSON number is an `int` when it has no fraction and
/// a `float` when it has one, and a JSON string is a Python `str`.
fn parse_json(text: &str) -> Option<PyValue> {
    let chars: Vec<char> = text.chars().collect();
    let mut position = 0usize;
    let value = parse_value(&chars, &mut position)?;
    skip_whitespace(&chars, &mut position);
    if position != chars.len() {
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
    *position += 1;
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
            Some(',') => *position += 1,
            Some('}') => {
                *position += 1;
                return Some(PyValue::Dict(pairs));
            }
            _ => return None,
        }
    }
}

fn parse_array(chars: &[char], position: &mut usize) -> Option<PyValue> {
    *position += 1;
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
            Some(',') => *position += 1,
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
                            if chars.get(*position) == Some(&'\\')
                                && chars.get(*position + 1) == Some(&'u')
                            {
                                *position += 2;
                                let low = parse_hex4(chars, position)?;
                                if !(0xDC00..0xE000).contains(&low) {
                                    return None;
                                }
                                let combined = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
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
        value = value * 16 + c.to_digit(16)?;
    }
    Some(value)
}

fn parse_number(chars: &[char], position: &mut usize) -> Option<PyValue> {
    let start = *position;
    if chars.get(*position) == Some(&'-') {
        *position += 1;
    }
    let mut is_float = false;
    while let Some(c) = chars.get(*position) {
        if c.is_ascii_digit() {
            *position += 1;
        } else if *c == '.' || *c == 'e' || *c == 'E' || *c == '+' || *c == '-' {
            is_float = true;
            *position += 1;
        } else {
            break;
        }
    }
    if *position == start {
        return None;
    }
    let text: String = chars[start..*position].iter().collect();
    if is_float {
        text.parse::<f64>().ok().map(PyValue::Float)
    } else {
        // CPython's `int` is unbounded, so the harness's parser is too.
        // A bounded parse would make a huge integer unparseable, and
        // the differential harness would then compare NOTHING for that
        // vector -- a silent skip that looks like agreement.
        northstar_authz::pyvalue::PyInt::parse(&text).map(PyValue::Int)
    }
}

/// Evaluate one vector against the Rust crate.
///
/// The result is a canonical JSON object, matching what the Python side
/// prints for the same vector.
fn evaluate(vector: &PyValue) -> Json {
    let kind = vector
        .get("kind")
        .and_then(PyValue::as_str)
        .unwrap_or_default()
        .to_string();
    let payload = vector.get("payload").cloned().unwrap_or(PyValue::None);

    match kind.as_str() {
        "valid_id" => {
            let field = vector
                .get("field")
                .and_then(PyValue::as_str)
                .unwrap_or_default();
            let errors = pyvalue::valid_id(&payload, field);
            Json::object([
                ("kind", Json::string("ok")),
                (
                    "value",
                    Json::Array(errors.into_iter().map(Json::string).collect()),
                ),
            ])
        }
        "validate_revision" => {
            let errors = pyvalue::validate_revision(&payload);
            Json::object([
                ("kind", Json::string("ok")),
                (
                    "value",
                    Json::Array(errors.into_iter().map(Json::string).collect()),
                ),
            ])
        }
        "validate_schema_version" => {
            let errors = pyvalue::validate_schema_version(&payload);
            Json::object([
                ("kind", Json::string("ok")),
                (
                    "value",
                    Json::Array(errors.into_iter().map(Json::string).collect()),
                ),
            ])
        }
        "validate_run_request" => {
            let validation = authz::validate_run_request(&payload);
            Json::object([
                ("kind", Json::string("errors")),
                (
                    "errors",
                    Json::Array(validation.errors.into_iter().map(Json::string).collect()),
                ),
            ])
        }
        "validate_authorization" => {
            let validation = authz::validate_authorization(&payload);
            Json::object([
                ("kind", Json::string("errors")),
                (
                    "errors",
                    Json::Array(validation.errors.into_iter().map(Json::string).collect()),
                ),
            ])
        }
        "validate_binding" => {
            let validation = authz::validate_binding(&payload);
            Json::object([
                ("kind", Json::string("errors")),
                (
                    "errors",
                    Json::Array(validation.errors.into_iter().map(Json::string).collect()),
                ),
            ])
        }
        "host_policy" => {
            let revision = vector.get("revision").cloned().unwrap_or(PyValue::None);
            let actors = vector
                .get("actor_capabilities")
                .cloned()
                .unwrap_or(PyValue::None);
            match authz::HostPolicy::from_mapping(&revision, &actors) {
                Err(message) => Json::object([
                    ("kind", Json::string("message")),
                    ("message", Json::string(message)),
                ]),
                Ok(policy) => {
                    let mut actor_map: BTreeMap<String, Json> = BTreeMap::new();
                    for (actor, capabilities) in &policy.actor_capabilities {
                        actor_map.insert(
                            actor.clone(),
                            Json::Array(
                                capabilities.iter().cloned().map(Json::string).collect(),
                            ),
                        );
                    }
                    Json::object([
                        ("kind", Json::string("ok")),
                        ("revision", Json::string(policy.revision.clone())),
                        ("actors", Json::Object(actor_map)),
                    ])
                }
            }
        }
        "sign_authorization" => {
            let secret = vector.get("secret").and_then(PyValue::as_str).unwrap_or_default();
            match authz::sign_authorization(&payload, secret.as_bytes()) {
                Err(message) => Json::object([
                    ("kind", Json::string("message")),
                    ("message", Json::string(message)),
                ]),
                Ok(token) => Json::object([
                    ("kind", Json::string("ok")),
                    ("token", Json::string(token)),
                ]),
            }
        }
        "sign_binding" => {
            let secret = vector.get("secret").and_then(PyValue::as_str).unwrap_or_default();
            match authz::sign_binding(&payload, secret.as_bytes()) {
                Err(message) => Json::object([
                    ("kind", Json::string("message")),
                    ("message", Json::string(message)),
                ]),
                Ok(token) => Json::object([
                    ("kind", Json::string("ok")),
                    ("token", Json::string(token)),
                ]),
            }
        }
        "verify_authorization" => {
            let secret = vector.get("secret").and_then(PyValue::as_str).unwrap_or_default();
            let now = vector.get("now").cloned().unwrap_or(PyValue::None);
            let token = payload.as_str().unwrap_or_default();
            let validation = authz::verify_authorization(token, secret.as_bytes(), &now);
            Json::object([
                ("kind", Json::string("ok")),
                ("valid", Json::Bool(validation.ok)),
                (
                    "errors",
                    Json::Array(validation.errors.into_iter().map(Json::string).collect()),
                ),
            ])
        }
        "verify_binding" => {
            let secret = vector.get("secret").and_then(PyValue::as_str).unwrap_or_default();
            let now = vector.get("now").cloned().unwrap_or(PyValue::None);
            let token = payload.as_str().unwrap_or_default();
            let validation = authz::verify_binding(token, secret.as_bytes(), &now);
            Json::object([
                ("kind", Json::string("ok")),
                ("valid", Json::Bool(validation.ok)),
                (
                    "errors",
                    Json::Array(validation.errors.into_iter().map(Json::string).collect()),
                ),
            ])
        }
        "authorize_run" => {
            let secret = vector.get("secret").and_then(PyValue::as_str).unwrap_or_default();
            let now = vector.get("now").cloned().unwrap_or(PyValue::None);
            let ttl = vector
                .get("grant_ttl_seconds")
                .cloned()
                .unwrap_or(PyValue::Int(northstar_authz::pyvalue::PyInt::from_i64(300)));
            let policy_spec = vector.get("policy").cloned().unwrap_or(PyValue::None);
            let revision = policy_spec
                .get("revision")
                .cloned()
                .unwrap_or(PyValue::None);
            let actors = policy_spec
                .get("actor_capabilities")
                .cloned()
                .unwrap_or(PyValue::None);
            let policy = match authz::HostPolicy::from_mapping(&revision, &actors) {
                Ok(policy) => policy,
                Err(message) => {
                    return Json::object([
                        ("kind", Json::string("message")),
                        ("message", Json::string(message)),
                    ])
                }
            };
            let run = vector.get("run").cloned().unwrap_or(PyValue::None);
            let binding_document = vector.get("binding").cloned().unwrap_or(PyValue::None);
            let token = match authz::sign_binding(&binding_document, secret.as_bytes()) {
                Ok(token) => token,
                Err(message) => {
                    return Json::object([
                        ("kind", Json::string("message")),
                        ("message", Json::string(message)),
                    ])
                }
            };
            let binding = authz::verify_binding(&token, secret.as_bytes(), &now);
            let claims = binding.document.clone().unwrap_or(PyValue::None);
            match authz::authorize_run(
                &run,
                &claims,
                binding.ok,
                &policy,
                &now,
                secret.as_bytes(),
                &ttl,
            ) {
                Err(message) => Json::object([
                    ("kind", Json::string("message")),
                    ("message", Json::string(message)),
                ]),
                Ok(token) => Json::object([
                    ("kind", Json::string("ok")),
                    ("token", Json::string(token)),
                ]),
            }
        }
        "canonical_json" => {
            let json = py_to_json(&payload).expect("the canonical form carries no float");
            Json::object([
                ("kind", Json::string("ok")),
                ("canonical", Json::string(json.to_canonical_string())),
            ])
        }
        "base64url_encode" => {
            let hex = payload.as_str().unwrap_or_default();
            let bytes = from_hex(hex);
            Json::object([
                ("kind", Json::string("ok")),
                ("encoded", Json::string(northstar_authz::b64::encode(&bytes))),
            ])
        }
        "base64url_decode" => {
            let text = payload.as_str().unwrap_or_default();
            match northstar_authz::b64::decode(text) {
                Err(error) => Json::object([
                    ("kind", Json::string("message")),
                    ("message", Json::string(error.message())),
                ]),
                Ok(bytes) => Json::object([
                    ("kind", Json::string("ok")),
                    ("decoded", Json::string(to_hex(&bytes))),
                ]),
            }
        }
        other => panic!("unknown vector kind: {}", other),
    }
}

/// Convert a Python value into the crate's JSON value.
fn py_to_json(value: &PyValue) -> Option<Json> {
    Some(match value {
        PyValue::None => Json::Null,
        PyValue::Bool(inner) => Json::Bool(*inner),
        PyValue::Int(inner) => Json::BigInt(inner.clone()),
        // A float has no representation in the canonical writer: CPython's
        // `repr()` and Rust's float formatting disagree in places, and the
        // contract's payloads carry none.
        PyValue::Float(inner) => Json::string(format!("{:?}", inner)),
        PyValue::Str(inner) => Json::string(inner.clone()),
        PyValue::List(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(py_to_json(item)?);
            }
            Json::Array(out)
        }
        PyValue::Dict(pairs) => {
            let mut map = BTreeMap::new();
            for (key, item) in pairs {
                map.insert(key.clone(), py_to_json(item)?);
            }
            Json::Object(map)
        }
    })
}

/// Decode a hex string into bytes.
fn from_hex(text: &str) -> Vec<u8> {
    let chars: Vec<char> = text.chars().collect();
    let mut bytes = Vec::with_capacity(chars.len() / 2);
    let mut index = 0;
    while index + 1 < chars.len() {
        let high = chars[index].to_digit(16).expect("the vector holds hex") as u8;
        let low = chars[index + 1].to_digit(16).expect("the vector holds hex") as u8;
        bytes.push((high << 4) | low);
        index += 2;
    }
    bytes
}

/// Encode bytes as hex.
fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from_digit((byte >> 4) as u32, 16).unwrap());
        out.push(char::from_digit((byte & 0x0f) as u32, 16).unwrap());
    }
    out
}

/// Run the Python side over the vector file and return its output lines.
fn run_python_side(vectors: &Path) -> Vec<String> {
    // The Python half lives in the repository's ``scripts/`` directory,
    // not in the crate: the repository's duplicate-definition guard
    // requires every TRACKED Python file to be inside its scan surface,
    // and ``crates/`` is not one of the directories it walks.
    let script = repo_root()
        .join("scripts")
        .join("northstar-authz")
        .join("differential_python.py");
    let output = Command::new("python3")
        .arg(&script)
        .arg(vectors)
        .current_dir(repo_root())
        .output()
        .expect("python3 must be present: a skipped differential test is an absent observation");
    assert!(
        output.status.success(),
        "the Python side failed (exit {:?}):\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("the Python side prints UTF-8")
        .split('\n')
        .map(|line| line.to_string())
        .filter(|line| !line.is_empty())
        .collect()
}

/// The whole differential test: the Rust and the Python agree on every
/// vector.
#[test]
fn the_rust_and_the_python_agree_on_every_vector() {
    let vectors = vectors_path();
    let python_lines = run_python_side(&vectors);

    let text = std::fs::read_to_string(&vectors).expect("the vector file is committed");
    // Split on "\n" ONLY: `str::lines()` also splits on U+2028, and the
    // vector file deliberately carries that character.
    let vector_lines: Vec<&str> = text.split('\n').filter(|l| !l.is_empty()).collect();

    assert!(
        vector_lines.len() >= MINIMUM_VECTORS,
        "the brief requires at least {} differential vectors; the file holds {}",
        MINIMUM_VECTORS,
        vector_lines.len()
    );
    assert_eq!(
        vector_lines.len(),
        python_lines.len(),
        "the Python side evaluated a different number of vectors than the file holds"
    );

    let mut disagreements: Vec<String> = Vec::new();
    for (index, line) in vector_lines.iter().enumerate() {
        let vector = parse_json(line).expect("every vector is JSON");
        let id = vector
            .get("id")
            .and_then(PyValue::as_str)
            .unwrap_or("<no id>")
            .to_string();
        let rust = evaluate(&vector);
        // The comparison is on the ASCII-escaped JSON, so that a
        // difference in a raw character (a U+2028, a surrogate pair) is
        // a difference in the ESCAPED text too, and the two sides'
        // bytes can be compared directly.
        let rust_line = Json::object([
            ("id", Json::string(id.clone())),
            ("result", rust),
        ])
        .to_ascii_json();

        let python_line = &python_lines[index];
        if rust_line != *python_line {
            disagreements.push(format!(
                "vector {}:\n  rust:   {}\n  python: {}",
                id, rust_line, python_line
            ));
        }
    }

    assert!(
        disagreements.is_empty(),
        "{} of {} vectors disagree between the Rust and the Python:\n{}",
        disagreements.len(),
        vector_lines.len(),
        disagreements.join("\n")
    );
}

/// The vector file is the generator's current output.
///
/// A hand-edited vector file would let a vector be tuned until the Rust
/// matched it, which is the one thing a differential harness must not
/// allow.  This test compares the committed file with the generator's
/// output, so the vector set cannot drift.
#[test]
fn the_vector_file_is_the_generator_output() {
    let script = repo_root()
        .join("scripts")
        .join("northstar-authz")
        .join("gen_vectors.py");
    let output = Command::new("python3")
        .arg(&script)
        .current_dir(repo_root())
        .output()
        .expect("python3 must be present");
    assert!(
        output.status.success(),
        "the vector generator failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let generated = String::from_utf8(output.stdout).expect("the generator prints UTF-8");
    let committed = std::fs::read_to_string(vectors_path()).expect("the vector file is committed");
    assert_eq!(
        committed, generated,
        "the committed vector file is not the generator's current output, so \
         the vector set has been hand-edited away from its generator"
    );
}

/// The vectors cover the rejection paths.
///
/// A differential harness made only of acceptance vectors would agree
/// with a Rust implementation that refuses everything.  This test counts
/// the vectors that end in a rejection -- an error tuple, an error
/// message, or an invalid token -- and requires a stated minimum.
#[test]
fn the_vectors_cover_the_rejection_paths() {
    let vectors = vectors_path();
    let python_lines = run_python_side(&vectors);
    let mut rejections = 0usize;
    for line in &python_lines {
        if line.contains("\"kind\":\"errors\"")
            || line.contains("\"kind\":\"message\"")
            || line.contains("\"valid\":false")
        {
            rejections += 1;
        }
    }
    assert!(
        rejections >= MINIMUM_VECTORS,
        "the vectors hold only {} rejection paths; the brief requires the \
         differential set to include rejection paths, and a set of \
         acceptance vectors would agree with an implementation that refuses \
         everything",
        rejections
    );
}
