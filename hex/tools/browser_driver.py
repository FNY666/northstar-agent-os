#!/usr/bin/env python3
"""HEX -- BROWSER DRIVER: pipeline commands, browser as hands.

Slice 39 (2026-12-17): the session bridge without moving cookies.
The pipeline emits a deterministic instruction packet (read challenge,
start instance, probe, submit-after-human-confirmation); the browser
task executes it in the logged-in session and returns evidence.  Each
instruction carries an idempotency key and expected evidence shape;
results that do not match the shape are refused, not trusted.
"""
import hashlib
import json
import sys


def instruction(kind, challenge_id, payload=None):
    body = {"kind": kind, "challenge_id": challenge_id,
            "payload": payload or {}}
    body["idempotency_key"] = hashlib.sha256(json.dumps(
        body, sort_keys=True).encode()).hexdigest()[:16]
    body["expects"] = {
        "read_challenge": ["title", "description"],
        "start_instance": ["instance_url"],
        "probe": ["status", "body_excerpt"],
        "submit_flag": ["accepted"],
    }[kind]
    if kind == "submit_flag" and not (payload or {}).get(
            "human_confirmed"):
        raise ValueError("submit instruction requires human confirmation")
    return body


def validate_result(instr, result):
    missing = [k for k in instr["expects"] if k not in result]
    return {"valid": not missing, "missing": missing,
            "idempotency_key": instr["idempotency_key"]}


def plan(challenge_id, flag=None, human_confirmed=False):
    steps = [instruction("read_challenge", challenge_id),
             instruction("start_instance", challenge_id),
             instruction("probe", challenge_id)]
    if flag:
        steps.append(instruction(
            "submit_flag", challenge_id,
            {"flag_hash": hashlib.sha256(flag.encode()).hexdigest(),
             "human_confirmed": human_confirmed}))
    return steps


def main(argv):
    print(json.dumps(plan(argv[1] if len(argv) > 1 else "demo"),
                     ensure_ascii=False, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
