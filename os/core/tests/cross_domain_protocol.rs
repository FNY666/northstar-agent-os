//! Task 33: deterministic protocol tests for the cross-domain wire format, sealed state,
//! and witness decision rules. These exercise the pure functions that the real witness process
//! runs. They do not stand in for the cross-process RW01–RW12 evidence, which is produced by
//! `scripts/rw33/driver.py` against separate processes.

#![forbid(unsafe_code)]

use northstar_os_core::cross_domain::{
    exec_mac, hex, seal, unseal, witness_handle, EffState, Effect, Fields, Keys, WState,
};

fn keys() -> Keys {
    Keys {
        witness: [7u8; 32],
        executor: [9u8; 32],
    }
}

fn baseline() -> String {
    hex(&[3u8; 32])
}

/// CLAIM and return the granted fields (8 tokens) and receipt MAC (hex).
fn claim(
    st: &mut WState,
    k: &Keys,
    task: u64,
    attempt: u64,
    owner: u64,
    expected: u64,
) -> Result<(Vec<String>, String), String> {
    let b = baseline();
    let line = format!("CLAIM {task} {attempt} {owner} {expected} {b} 1 1");
    let req: Vec<&str> = line.split_whitespace().collect();
    let (resp, _) = witness_handle(st, k, &req);
    let t: Vec<&str> = resp.split_whitespace().collect();
    if t.first() == Some(&"OK") && t.len() == 11 {
        Ok((
            t[2..10].iter().map(|s| s.to_string()).collect(),
            t[10].to_string(),
        ))
    } else {
        Err(resp)
    }
}

fn run(st: &mut WState, k: &Keys, line: &str) -> String {
    let req: Vec<&str> = line.split_whitespace().collect();
    witness_handle(st, k, &req).0
}

#[test]
fn seal_roundtrip_and_empty_body() {
    let body = "now 4\nx 1\n";
    assert_eq!(unseal(&seal(body)), Ok(body));
    assert_eq!(unseal(&seal("")), Ok(""));
}

#[test]
fn unseal_rejects_body_edit_and_truncation() {
    let sealed = seal("now 4\n");
    let edited = sealed.replace("now 4", "now 5");
    assert_eq!(unseal(&edited), Err("checksum mismatch".into()));
    let truncated = &sealed[..sealed.len() / 2];
    assert!(unseal(truncated).is_err());
    assert!(unseal("").is_err());
}

#[test]
fn state_roundtrip_keeps_every_effect_state() {
    let f = Fields {
        task: 1,
        attempt: 1,
        gen: 1,
        rev: 1,
        owner: 1,
        baseline: [3u8; 32],
        policy: 1,
        verifier: 1,
    };
    let mut st = WState {
        now: 5,
        ..WState::default()
    };
    st.effects.insert(
        10,
        Effect {
            f: f.clone(),
            grant: [1u8; 32],
            state: EffState::Granted,
        },
    );
    st.effects.insert(
        11,
        Effect {
            f: f.clone(),
            grant: [2u8; 32],
            state: EffState::Consumed,
        },
    );
    st.effects.insert(
        12,
        Effect {
            f,
            grant: [4u8; 32],
            state: EffState::Done([5u8; 32]),
        },
    );
    let back = WState::decode(&st.encode()).expect("decodes");
    assert_eq!(back.now, 5);
    assert_eq!(back.effects.len(), 3);
    assert_eq!(back.effects[&12].state, EffState::Done([5u8; 32]));
    assert_eq!(back.effects[&11].state, EffState::Consumed);
}

#[test]
fn state_decode_refuses_tampered_body() {
    let st = WState {
        now: 2,
        ..WState::default()
    };
    let sealed = st.encode().replace("now 2", "now 0");
    assert!(WState::decode(&sealed).is_err());
}

#[test]
fn fields_parse_rejects_wrong_arity() {
    assert!(Fields::parse(&["1", "1", "1"]).is_none());
}

#[test]
fn claim_gens_are_monotonic_and_lease_is_enforced() {
    let k = keys();
    let mut st = WState::default();
    let (f1, _) = claim(&mut st, &k, 1, 1, 1, 0).expect("first claim");
    assert_eq!(f1[2], "1");
    // Live lease: another owner is denied at the same time.
    assert_eq!(
        run(&mut st, &k, &format!("CLAIM 1 2 2 1 {} 1 1", baseline())),
        "DENY lease_live"
    );
    // Same owner is denied as self_owned.
    assert_eq!(
        run(&mut st, &k, &format!("CLAIM 1 2 1 1 {} 1 1", baseline())),
        "DENY self_owned"
    );
    run(&mut st, &k, "TICK");
    run(&mut st, &k, "TICK");
    let (f2, _) = claim(&mut st, &k, 1, 2, 2, 1).expect("takeover after lease");
    assert_eq!(f2[2], "2", "generation advances on takeover");
}

#[test]
fn forged_receipt_mac_is_denied_and_valid_grant_is_idempotent() {
    let k = keys();
    let mut st = WState::default();
    let (f, mac) = claim(&mut st, &k, 1, 1, 1, 0).expect("claim");
    let fw = f.join(" ");
    let bad_mac = "00".repeat(32);
    assert!(run(&mut st, &k, &format!("GRANT 5 {fw} {bad_mac}")).starts_with("DENY forged_receipt"));
    let ok = run(&mut st, &k, &format!("GRANT 5 {fw} {mac}"));
    assert!(ok.starts_with("OK "), "{ok}");
    // Same receipt while still granted returns the same grant and changes nothing.
    assert_eq!(run(&mut st, &k, &format!("GRANT 5 {fw} {mac}")), ok);
}

#[test]
fn consume_needs_executor_key_and_happens_once() {
    let k = keys();
    let mut st = WState::default();
    let (f, mac) = claim(&mut st, &k, 1, 1, 1, 0).expect("claim");
    let fw = f.join(" ");
    let grant_line = run(&mut st, &k, &format!("GRANT 5 {fw} {mac}"));
    let grant = grant_line.trim_start_matches("OK ").to_string();
    let msg = format!("CONSUME|5|{fw}|{grant}");
    let wrong = hex(&exec_mac(&[1u8; 32], &msg));
    assert!(run(&mut st, &k, &format!("CONSUME 5 {fw} {grant} {wrong}"))
        .starts_with("DENY forged_executor"));
    let good = hex(&exec_mac(&k.executor, &msg));
    assert_eq!(
        run(&mut st, &k, &format!("CONSUME 5 {fw} {grant} {good}")),
        "OK"
    );
    assert!(run(&mut st, &k, &format!("CONSUME 5 {fw} {grant} {good}"))
        .starts_with("DENY already_consumed"));
}

#[test]
fn old_receipt_is_denied_after_takeover() {
    let k = keys();
    let mut st = WState::default();
    let (f1, mac1) = claim(&mut st, &k, 1, 1, 1, 0).expect("claim gen1");
    run(&mut st, &k, "TICK");
    run(&mut st, &k, "TICK");
    claim(&mut st, &k, 1, 2, 2, 1).expect("takeover gen2");
    let fw = f1.join(" ");
    assert!(run(&mut st, &k, &format!("GRANT 6 {fw} {mac1}")).starts_with("DENY stale_authority"));
}

#[test]
fn done_digest_conflict_is_denied() {
    let k = keys();
    let mut st = WState::default();
    let (f, mac) = claim(&mut st, &k, 1, 1, 1, 0).expect("claim");
    let fw = f.join(" ");
    let grant = run(&mut st, &k, &format!("GRANT 5 {fw} {mac}"))
        .trim_start_matches("OK ")
        .to_string();
    let msg = format!("CONSUME|5|{fw}|{grant}");
    run(
        &mut st,
        &k,
        &format!(
            "CONSUME 5 {fw} {grant} {}",
            hex(&exec_mac(&k.executor, &msg))
        ),
    );
    let d1 = "11".repeat(32);
    let d2 = "22".repeat(32);
    let m1 = hex(&exec_mac(&k.executor, &format!("DONE|5|{d1}")));
    let m2 = hex(&exec_mac(&k.executor, &format!("DONE|5|{d2}")));
    assert_eq!(run(&mut st, &k, &format!("DONE 5 {d1} {m1}")), "OK");
    assert!(run(&mut st, &k, &format!("DONE 5 {d2} {m2}")).starts_with("DENY digest_conflict"));
}
