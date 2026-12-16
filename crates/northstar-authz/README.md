# northstar-authz

The Rust landing of Northstar's **capability and permission validation
boundary**.

The host's authorization boundary decides whether one run, under one
explicit policy, may hold the capabilities it asks for. It signs a grant,
it verifies a binding, and it refuses everything else. That decision is
the repository's most security-relevant piece of pure logic, and it is
now implemented twice: once in Python, which is what the host runs, and
once here, in Rust, whose behaviour is checked against the Python one
vector by vector.

**This crate does not replace the Python implementation.** The Python
side is unchanged and remains the implementation the host runs. This is a
second implementation whose agreement with the first is a measured
property, not an assumption.

## The module it mirrors

| | |
|---|---|
| Python | `components/northstar-host/authorization.py` (317 lines) |
| Helpers | `components/northstar-run-contract/contract.py`, `policy.py`, `binding.py` |
| Rust | `crates/northstar-authz/src/` |

### Why this module and not the audit hash chain

The brief that authorised this slice offered two candidates: the audit
ledger hash chain (`components/northstar-agent-runtime/audit_chain.py`,
1176 lines) and the capability/permission validation.

The hash chain is **not** self-contained. It pulls in an RFC 8785 JCS
canonicalizer with UTF-16 key ordering and ES number formatting, Ed25519
signing, HLC causality checks, anchor manifests and a durable writer — a
large, high-risk surface to reimplement. The permission validation pulls
in the contract's id rule, the binding's HMAC codec and the standard
library. It is the smaller, better-isolated surface, and it has the
rejection paths a differential harness needs.

## The behaviours that had to be measured, not assumed

Every one of these was checked against CPython before the Rust was
written. A port that assumed the "obvious" semantics diverges on exactly
these points, and each of them is a mutation the mutant harness kills.

| Behaviour | CPython | Rust's default | What the crate does |
|---|---|---|---|
| `\s` / whitespace | 29 code points | 25 (`char::is_whitespace`) | uses the generated table |
| `str.isalnum()` | category-based | property-based, 6167 more code points | uses the generated table |
| `len(str)` | code points | bytes (`str::len`) | counts characters |
| `isinstance(True, int)` | true | n/a | keeps `Bool` and `Int` apart |
| `b64decode(validate=True)` | accepts non-zero trailing bits | rejects them | asks for `decode_allow_trailing_bits(true)` |
| base64url padding check | counts characters | counts bytes | counts characters |
| base64url gate order | charset first, then padding | n/a | same order, same messages |
| `json.dumps(ensure_ascii=False)` | leaves DEL and U+2028 raw | `serde_json` escapes DEL | its own canonical writer |
| the HMAC covers | the base64 **segment** | n/a | signs the segment's characters |

## Layout

```
crates/northstar-authz/
├── Cargo.toml
├── src/
│   ├── lib.rs            # the crate's overview and the re-exports
│   ├── authz.rs          # the boundary: policy, validation, signing, authorize_run
│   ├── b64.rs            # the base64url codec
│   ├── json.rs           # the canonical JSON writer
│   ├── pyvalue.rs        # CPython's value rules (the id rule, the bool/int split)
│   └── unicode_tables.rs # GENERATED: CPython's whitespace and alnum sets
├── tests/differential.rs # the differential harness (the Rust half)
├── examples/dump_alnum.rs # dumps Rust's alphanumeric set for the generator
└── vectors/vectors.jsonl  # the differential vectors (GENERATED)
```

The Python half of the harness lives in the repository's `scripts/`
directory rather than in the crate:

```
scripts/northstar-authz/
├── differential_python.py  # the differential harness (the Python half)
├── gen_vectors.py          # the vector generator
├── gen_unicode_tables.py   # the Unicode table generator
└── mutants.py              # the mutant harness
```

That placement is not a preference. The repository's
duplicate-definition guard requires every **tracked** Python file to be
inside its scan surface, and `crates/` is not one of the eight
directories it walks — so a Python tool inside the crate would make that
guard fail, and the guard is right to fail: a tracked Python file
outside the scan is a hole, because a duplicate definition in it is
invisible.

## Running it

```sh
cd crates/northstar-authz

cargo test                       # the unit tests and the differential harness

# regenerate the vectors
python3 ../../scripts/northstar-authz/gen_vectors.py > vectors/vectors.jsonl

# regenerate the Unicode tables
cargo run --example dump_alnum > /tmp/rust_alnum.txt
python3 ../../scripts/northstar-authz/gen_unicode_tables.py /tmp/rust_alnum.txt \
    > src/unicode_tables.rs

# the mutant harness
python3 ../../scripts/northstar-authz/mutants.py
```

`cargo test` needs `python3` and the repository's Python components: the
differential harness runs the Python side live, in the same test. If
`python3` is missing the test **panics** rather than skipping — a skipped
differential test is an absent observation, and an absent observation is
not a passing observation.

## The differential harness

The harness evaluates the **same vector file** on both sides and compares
the results byte for byte, including the order of an error tuple, the
exact text of an error message, and every byte of a signed token.

It runs the Python side **live** rather than comparing against a recorded
snapshot. A snapshot would measure the Rust against an old Python, and
report agreement that no longer exists the moment the Python side
changes.

The vectors are **generated** (`scripts/northstar-authz/gen_vectors.py`), and a test
asserts that the committed file is the generator's current output — so a
vector cannot be hand-tuned until the Rust matches it.

## The mutant harness

`scripts/northstar-authz/mutants.py` plants semantic mutations in the crate's
source, runs
the differential test, and checks that the kill is attributable to the
vector the mutation breaks. A mutation that only makes the code raise is
caught for the wrong reason, and the harness rejects that.

Current state: **26 mutants, 26 killed, each by its named witness.**

## Regenerating the Unicode tables

`src/unicode_tables.rs` is generated from two sources: CPython's own
predicates, and Rust's. The Rust set is produced by a Rust program
(`examples/dump_alnum.rs`) rather than assumed, because the whole point
of the table is the *difference* between two implementations, and a
difference measured against a guess is not a measurement.

## The kernel boundary contract

`crates/northstar-authz` is one of **three** surfaces bound by
`docs/contracts/kernel-boundary-contract.md`: the Python host, this
crate, and the native x86_64 Rust kernel (`kernel/northstar-kernel-core`
on the branch `native/kernel-x86_64-v0`).

The contract is measured, not asserted.  `scripts/kernel-contract/` holds
the conformance vectors and the runner:

```sh
python3 scripts/kernel-contract/run_conformance.py \
    scripts/kernel-contract/conformance.v1.jsonl
```

```
surface native-kernel  72 pass, 0 mismatch, 113 undecided
surface python-host    113 pass, 0 mismatch, 72 undecided
surface rust-authz     113 pass, 0 mismatch, 72 undecided
```

**The Rust surface is built in `--release` mode**, deliberately.  A
debug build has Rust's overflow checks on, so an arithmetic overflow
panics the surface process — and a runner that sees a dead process
reports a *named surface failure*, not a *named mismatch*.  A wrong
answer and a crash are different findings, and only the release build
can tell them apart.
`scripts/kernel-contract/parity_guard.py` **proves** that distinction:
it builds the same mutated source in both profiles and shows the
release build answering where the debug build dies and is named.

**The crate's integers are unbounded.**  A Python `int` has no width
limit, so the crate models one as `PyInt` — a sign-and-magnitude
integer of base-1e9 limbs with an exact `add`, an exact `compare` and an
exact `min_of`.  The `now` and `grant_ttl_seconds` **type checks live
in the crate**, not in the adapter, so the library owns the contract
and no adapter can coerce a bool or a string into a `0` behind its
back.

This crate's adapter is `examples/conformance.rs`.  It maps the crate's
refusals to the contract's **reason codes**; the codes are the contract,
the prose is not.  `scripts/kernel-contract/teeth.py` proves the suite
can fail, by breaking this crate's adapter in a scratch copy and
requiring the runner to catch it by name.

See `REPORT-KERNEL-CONTRACT-01.md` for the first slice's measurements,
`REPORT-KERNEL-CONTRACT-02.md` for the second, which mapped every one of
the kernel's fourteen operations into conformance cases, and
`REPORT-KERNEL-CONTRACT-03.md` for the third, which reached the
kernel's `identifier_exhausted` refusal by name through a test-only
seeded construction, corrected the previous slice's "dead code" finding
about `grant_expired` (it was a live divergence between the two host
surfaces, and a panic in a debug build), and added the `host_admission`
seam that carries `contract_version` through the host reply surface on
both authorization surfaces.
`REPORT-KERNEL-CONTRACT-04.md` for the fourth, which audited every
arithmetic site on a time/TTL/counter value, closed the
overflow-divergence class by making the crate's integers unbounded,
proved `principal_table_full` unreachable by construction through the
measured check order, and added the debug/release parity guard.
