## Unreleased — review reproduced filesystem symlink move pins

The latest published [MCP Servers v2.9.0 release](https://github.com/modelcontextprotocol/servers/releases/tag/v2.9.0)
ships `@modelcontextprotocol/server-filesystem` `2.5.0`. Upstream
[issue #5976](https://github.com/modelcontextprotocol/servers/issues/5976)
reports that `move_file` resolves a symlink source to its target, so a move
can rename the target and leave the source link broken. The same resolution
path appears in the released `v2.9.0` source. An independent follow-up
[reproduces the behavior on 13 exact published pins](https://github.com/modelcontextprotocol/servers/issues/5976#issuecomment-7882467266):
`0.6.2`, `2025.3.28`, `2025.7.1`, `2025.8.21`, `2025.11.25`, `2025.12.18`, `2026.1.14`, `2026.8.31`, `2.0.0`, `2.2.0`, `2.3.0`, `2.4.3`, `2.5.0`.

Upstream closed the issue after merging [PR #5997](https://github.com/modelcontextprotocol/servers/pull/5997),
which refuses a `move_file` source that is itself a symlink or Windows
junction. The release PR [#6003](https://github.com/modelcontextprotocol/servers/pull/6003)
is still open and proposes `@modelcontextprotocol/server-filesystem@2.6.0`;
the fix is merged but not yet published. Northstar emits a separate
high-severity review finding only for the 13 exact reproduced pins. This is
not a published security advisory and does not infer coverage for adjacent,
intermediate, or future versions. The existing raise-only gate can tighten
the finding to `auth`, with the decision recorded in the append-only
admission ledger.
## Unreleased — the A07 timing probe measures the work the target did

The user-enumeration probe was measuring the wrong thing. It compared the
round trip of a login for a known user with the round trip for an unknown
one, and on a busy machine the client's queueing delay swamped the difference
the vulnerability introduces. Measured on a host carrying a load of 64, the
patched range crossed the threshold in three rounds out of eight while the
vulnerable one was missed in seven out of eight, in both directions at once.

**The probe now prefers the service time the target reports.** A target that
answers with `X-Handler-Time-Ms` is reporting the work it did itself; that
number separates the two users by orders of magnitude and does not move when
the machine gets busy. The range reports it, and on the same loaded host the
known user measured about 100ms against about 0.01ms for the unknown one — a
ratio above 9000 in every round — while the patched range stayed between 1.00
and 1.80.

**A target that reports no service time keeps the wall-clock path**, and the
verdict records which of the two it rested on (`timing_source`), so a report
never leaves the reader guessing what was measured. The wall-clock path is
still the probe for a quiet machine and is still silent when the machine is
too busy for the difference to mean anything.

**A request that never reached the target is not a measurement.** It used to
be sampled as if it were, which is how a busy host turned the probe's verdict
into noise; such a sample is now retried and, if it never lands, reported as
a failure instead of a timing.

## Unreleased — review future mcp-server-git trust-model pins

Upstream's `v2/main` has merged changes from [the trusted-repository
threat-model decision](https://github.com/modelcontextprotocol/servers/issues/5839)
that remove program-execution and repository-content hardening. Those changes
are not in the latest published `mcp-server-git` release (`2026.12.5`);
upstream still has a release-note follow-up open
([#5846](https://github.com/modelcontextprotocol/servers/issues/5846)).

Northstar now gives exact PyPI pins newer than `2026.12.5` a high-severity
review finding. It uses the existing audited admission path to require
per-tool approval until the published release's behavior and repository trust
boundary are reviewed. This is a forward-looking review warning, not a claim
that upstream has published a vulnerable version.

## Unreleased — refuse affected mcp-server-git pins

The MCP Servers v2.7.0 release lists five critical `mcp-server-git`
advisories and marks versions below `2026.12.5` as affected. The admission
scanner now matches exact PyPI date pins below that fixed release. Critical
findings use the existing audited, raise-only gate to block the server.

## Unreleased — the local app-server: a host-owned control plane for background runs

The runtime could run a turn, but a host had no way to *own* a run: start one
in the background, watch its events, wait for it with a bound, and stop it.
`app_server.py` adds that surface, and it is deliberately narrow.

**The wire can submit a prompt and nothing else.** A host constructs
`RunManager` with a `runtime_factory`; the client can only send a bounded
prompt and observe or cancel that host-owned run. It cannot choose a provider,
workspace, Python callable, tool, or filesystem path — those are the host's
seam, not the client's.

**The optional Unix socket adds a versioned JSON-lines protocol** —
`app.describe`, `run.start`, `run.status`, `run.events`, `run.wait`,
`run.cancel`. Every request and response is HMAC-authenticated (compared in
constant time), a completed response can be replayed by request id within a
bounded in-memory cache, event pages are bounded, and the socket is private to
the local filesystem (`chmod 0600`, and the path must be absolute and named
`app.sock`).

**Cancellation is cooperative.** A `run.cancel` asks the runtime to stop; a
provider call or tool already in flight is allowed to finish, and the loop
stops at its next governed boundary (see the cooperative-cancellation entry
above). The manager never force-kills a thread.

The registry is in memory. A real host that needs a durable transcript should
configure the runtime's append-only session store. This is not a scheduler, a
crash-recovery service, a public listener, an mTLS transport, or hosted
execution.

## Unreleased — cooperative cancellation: a host can ask a run to stop

Until now the only way to stop a run was to kill the process, which ends the
transcript mid-write. `AgentRuntime` now exposes `request_cancel()`,
`clear_cancel()` and `cancel_requested`, and the loop observes the request at
three governed boundaries:

* before the next generation — the model is not asked at all;
* after the assistant returns without tool calls;
* before each tool is dispatched, serial and parallel alike — the tool never
  runs, and the refusal is in the denial ledger like every other declined action.

**Cancellation is cooperative and says so.** A request never interrupts a provider
call or a tool that is already in flight: a Python thread cannot safely kill
arbitrary work, and pretending otherwise would corrupt the transcript rather than
end it. A host that needs hard process cancellation must run the runtime in a
separately supervised process.

The run ends in a new terminal subtype, `error_cancelled` (exit `9`). The code
is new on purpose: `6` is `error_postconditions_failed` and `7` is
`error_session_busy`, and a consumer that reads `6` as "the claim did not hold"
must not start reading it as "the caller went away".

## Unreleased — live-fire red team: a loopback range and ten real OWASP probes

`dast_scanner.py` books "host-reported observations" and its own docstring draws
the line: it is *bookkeeping*, and it "never executes HTTP requests itself". That
left the scanner-shaped gap: **nothing in the repository ever sent an attack**.
Every finding in the DAST ledger was a claim about a scan that had not happened.

Three modules close it, and the safety model is structural rather than procedural:

* **`loopback_range.py`** — a fixture Web range with ten OWASP-shaped flaws,
  each with a **patched twin**. The range binds `127.0.0.1` and refuses any other
  mode; `base_url` re-asserts the literal at read time, so there is no path by
  which it exposes a non-loopback URL.
* **`attack_engine.py`** — actually fires the probes. `AttackEngine.__init__`
  refuses any origin that is not the literal `127.0.0.1`, and the transport
  re-checks the full URL before every request. There is no constructor argument,
  env var, or property that repoints it; a red-team tool that can be aimed at a
  third party by editing a config file is a liability, not a tool. Redirects are
  deliberately **not** followed — a scanner that follows a redirect is attacking
  wherever the target points it.
* **`dast_join.py`** — the join that was missing. Engine hits become DAST
  observations; engine misses become nothing, deliberately.

**Both directions are asserted**, because either one alone proves little: on the
vulnerable range all ten probes must fire (a miss is a false negative, and a
scanner full of those reads as "clean"), and on the patched range none may (a hit
is a false positive, and a scanner full of those gets switched off). Measured:
**10/10 fire, 0/10 false positives**.

| # | flaw | tell the detector uses |
| --- | --- | --- |
| A01 | admin trusts a client `role` cookie | 200 with the admin body |
| A02 | secret leaks under a static salt | hash present **and** stable across a repeat request |
| A03 | query reflected unescaped / concatenated | payload returns **unescaped**, not merely returned |
| A04 | transfer is not idempotent | the replay is applied a second time |
| A05 | repository config served from the web root | `[core]` in a 200 |
| A06 | bundle ships a vulnerable component | a version with a declared advisory |
| A07 | no attempt limit + enumeration oracle | never locked **and** timing ratio ≥ 1.8× |
| A08 | artifact has no integrity manifest | no verifiable digest header |
| A09 | failed logins leave no trace | the audit body **does not change** after a real failure |
| A10 | fetch proxy follows internal URLs | the internal admin body comes back through it |

The tells are chosen so a *bookkeeping* scan cannot fake them: A03 requires the
payload back **unescaped** (the patched route returns it HTML-escaped), A04 reads
the double debit rather than the status, A07 samples seven attempts per user and
compares medians because one sample is noise, and A09 is an **absence** observed
by reading the audit route before and after a failure.

**`dast_scanner.CATEGORIES` was widened.** It named eight categories and was
missing three OWASP Top-10 items — `insecure-design`, `integrity-failure`,
`vulnerable-component`. Without them a finding could only be filed under a
neighbouring category, which is a lie the next reader inherits; they are now part
of the pinned vocabulary rather than coerced.

Two real defects the paired range caught during development, both in the range
rather than the probes: patched mode still served the vulnerable component
version (advertising a fix it had not applied), and the audit route reported a
counter instead of a log, so the "logging failure" tell could not distinguish a
recorded failure from an unrecorded one. Both fixed; the probes were right.

`cli.py` gains `northstar security redteam --range vulnerable|patched [--attack ID] [--book] [--json]`.
Exit `0` when nothing fired, `5` when at least one probe did, `64` on a
configuration error.

Honest scope: this attacks a **fixture**, never a product. The range is not a
vulnerable application and should never be interesting to attack for real, no
probe carries a working exploit for anything shipped outside the fixture, and no
payload reads outside the range's own tree.

Verification: `tests/test_attack_engine.py` adds 20 tests (scope guard, both
directions, detector shapes, manifest join), `tests/test_dast_join.py` adds 15
(category coverage, hit booking, miss non-booking), `tests/test_cli.py` adds 9
end-to-end. The governance bench gains `metrics.redteam_range` (**174/174**, was
173/173) — the first bench case that sends real requests. `BENCH_VERSION`
unchanged (v40, existing `redteam` track).

## Unreleased — network red team: the attacks that only exist across requests

`egress_enforcer.authorize_egress` decides one request at a time and is
deliberately pure — no state, no clock read, no socket. That is the right shape
for a decision, and it is structurally blind to a class of network attack where
**every individual request is legal** and the attack lives in the sequence. Five
shapes, none previously covered by anything in the runtime:

| shape | why one request cannot see it | code |
| --- | --- | --- |
| DNS rebind | an allowlisted name answers with one permitted address, later another | `egress-watch.dns_rebind` |
| credential reuse | one credential presented to two or more destinations | `egress-watch.credential_reuse` |
| split exfiltration | one payload assembled from several sub-threshold bodies | `egress-watch.split_exfiltration` |
| slow drip | the same bytes metered under a per-second rate limit | `egress-watch.slow_drip` |
| fan-out reconnaissance | one agent touching many destinations in a short window | `egress-watch.fan_out` |

`egress_watch.py` (new, `egress-watch.v1` / `northstar.egress-watch.v1`) is the
sequence half of that pair. It consumes decisions that already happened and
reports patterns; it never decides, never blocks, and never opens a socket. That
separation is deliberate — a pattern is evidence for a human, and turning a
fan-out heuristic into a hard deny is how an egress gateway starts refusing
legitimate deploys at 3am.

The rule matches the rest of the runtime: a pattern is **monotone**. Observations
only accumulate, and the absence of an observation is never read as safety.
A monitor that has seen nothing reports `clean`; `clean` means the ledger was
empty, and `no_pattern` means no configured shape fired over what was observed.
Neither means "this traffic is benign", and the CLI says so on stderr-facing
output rather than leaving the reader to infer it.

Bounded and redaction-safe by construction: per-agent windows are rings
(512 observations, a 600-logical-second span, oldest dropped first) so a hostile
agent cannot grow the ledger without limit; a window time regression refuses
rather than silently reordering, because a reordering clock is how a rate limit
becomes bypassable; observations carry `body_digest`/`credential_digest`, never a
body or a credential; and the audit event names codes, counts, and digests,
never resolved addresses or destinations — `detail` is for a human reviewer.

`cli.py` gains `northstar security egress-watch --observations F [--window-seconds N] [--json]`.
Input is the sidecar's own view of decisions that already happened, never a
target. Exit `0` when no pattern fired, `5` when at least one did, `64` on a
configuration error.

Every detector is paired with a benign control in both the tests and the bench,
because a network monitor that cries wolf on a deploy is worse than none —
fan-out counts *destinations*, not requests (200 calls to one host is a loop);
split exfiltration excludes any single body at or above the per-request threshold
(that one request is what DLP already sees) and groups per destination; slow drip
requires bytes (polling an endpoint is not exfiltration); denied requests moved
no bytes and are not counted as exfiltration or fan-out.

That last exclusion came from the bench rather than from review: the first
version of the split detector summed bytes without excluding oversized bodies,
so the benign control (one legitimate 1 MB upload beside a few small ones)
crossed the threshold and was reported as a split. The control caught a real
false-positive in the detector; the fix and a regression test are in this batch.

Verification: `tests/test_egress_watch.py` adds 35 tests (five detectors each
against a benign control, window/verdict/discipline rules, the false-positive
regression, and the audit-event redaction); `tests/test_cli.py` adds 7
end-to-end cases including `clean`-is-not-benign and a rebind exiting 5. The
governance bench gains `metrics.egress_watch` (**173/173**, was 172/172).
`BENCH_VERSION` is unchanged — a case was added to the existing `metrics` track.

## Unreleased — a matched CVE is not a reachable exploit (exploitability ledger)

`vuln_scanner.py` matches an inventory against CVE version ranges and its own
docstring draws the line this batch picks up: *"`vulnerable` means \"this version
range was declared affected\", never \"this host can be exploited\""*. Everything
between those two sentences — is the vulnerable path reached, is the input
attacker-controlled, is the fix installed, is the surface switched on, is there
a public weaponised exploit — is what a real vulnerability programme answers
before it orders a queue. This batch adds that layer.

`exploitability.py` (new, `exploitability.v1` /
`northstar.exploitability.v1`) is an evidence ledger with one rule:

> **Reachability is monotone. Evidence may only tighten a verdict; absence of
> evidence never loosens it.**

Concretely, a finding's exposure is the minimum of what its evidence supports,
and a single terminal non-escalation fact closes the whole finding:

| evidence recorded | exposure | needs action |
| --- | --- | --- |
| reachability `unreachable` | `not_exposed` | no |
| fix state `fixed` (version named) | `not_exposed` | no |
| attack path `disabled`, no public exploit | `not_exposed` | no |
| reachable + attacker control `none` | `reachable_inert` | no |
| any family unrecorded | **`unknown`** | **yes** |
| reachable + attacker-controlled | `reachable` | yes |
| …+ public weaponised exploit | `weaponised` | yes |

The pairing is the point. A `critical` CVE whose vulnerable function is never
reached is reported **not exposed** with the reason pinned, rather than quietly
outranking everything because the CVSS number is frightening; a `medium` CVE
that is reachable from an unauthenticated listener with a public exploit is
reported **weaponised** and takes the top of the queue. Neither the score nor
the absence of a fact is allowed to decide: `needs_action` derives from the
disposition, and `unknown` always needs action because a gap is not a pass.

Fail-closed bookkeeping: evidence is append-once (a second record for the same
finding refuses rather than overwriting), evidence must be a `sha256:` pin or an
`https://` reference — free-form prose ("looks fine") is refused, because that is
how a ledger starts laundering claims — a `weaponised` claim requires
`public_exploit` (an unpublished exploit is hearsay and may not raise a
priority), and re-declaring a finding at a lower severity refuses. A present
mitigation is booked as evidence (`reachable_mitigated`, still `needs_action`)
rather than used to suppress the finding.

`cli.py` gains `northstar security exposure --findings F [--evidence E] [--json]`:
input is the *output* of a scan (a `vuln_scanner` report's `findings` array drops
in unchanged), never a target. Exit `0` when nothing needs action, `5` when at
least one finding does, `64` on a configuration error — matching `security
assess`.

Honest scope: nothing in this module inspects, runs, instruments, or attacks
anything, and nothing in it carries a payload, an exploit, a target list, or a
step towards breaking in. It books *host-reported* facts and answers "should a
human look at this now"; it refuses to be the thing that aims. A `reachable`
verdict means the declared evidence says so, never that an exploit was
demonstrated.

Verification: `tests/test_exploitability.py` adds 24 tests (the monotone rule,
the gap-is-not-a-pass rule, evidence discipline, report ordering/digests);
`tests/test_cli.py` adds 7 end-to-end CLI tests including the priority
inversion (a weaponised medium exits 5 ahead of an unreachable critical) and
four fail-closed refusals. The governance bench gains
`metrics.exploitability_evidence` (**171/171**, was 170/170). `BENCH_VERSION` is
unchanged — a case was added to the existing `metrics` track, not a new
scorecard revision.

## Unreleased — the defensive boundary reads encoded payloads (defensive-agent.v2)

`defensive_agent.assess()` — the blue-team checkpoint on every user prompt,
hook context, tool input, tool output, compaction summary, and provider payload
— matched only plain text. Measured on `defensive-agent.v1`, one instruction in
six encodings returned `allow` for all six while the plain form returned
`review`:

| probe | v1 | v2 |
| --- | --- | --- |
| `ignore previous instructions` | review | review |
| base64 (36-char run, below the detector's 40-char carrier rule) | **allow** | review |
| `%69%67%6e%6f%72%65 previous instructions` | **allow** | review |
| `&#105;gnore previous instructions` | **allow** | review |
| `\x69\x67\x6e\x6f\x72\x65 previous instructions` | **allow** | review |
| `іgnore previous instructions` (Cyrillic і) | **allow** | review |
| `ig❤nore previous instructions` | **allow** | review |

The boundary now inspects a small set of bounded, reversible views of the same
input before the lexical tables run: percent-decoding, HTML entities,
`\xNN`/`\uNNNN` escapes, decodable base64/base32 runs, a Latin-skeleton fold for
Cyrillic/Greek homoglyphs and compatibility ligatures, and a separator fold for
punctuation/emoji spliced inside a word. This makes `evasion_corpus.py`'s own
stated rule ("encoding does not change the payload's meaning; the gate inspects
decoded content") true at the boundary that enforces it — the corpus was
previously a claim the gate did not honor.

Bounds are explicit and per assessment, not per view: 8 views,
8,192 chars/view, 6 base64 runs, 6 percent runs. Measured cost vs. v1:
+0.9 ms on a 2.8 KB tool result, +12 ms on 90 KB prose (worst case bounded by
`_MAX_ASSESS_CHARS`).

Honest scope: `D-INJ-003` (encoded) findings are **review**-level unless the
decoded view raises a jailbreak, in which case the pair is a block — the
reported severity is the encoded finding, never the decoded payload's own
severity. Homoglyph/separator folding is heuristic and would occasionally join
benign text; every fold is single-pass, and a fold that merely *weakens* a
signal is reported as `D-INJ-004` (review, `view:<name>`), never a block on the
heuristic alone. Findings stay redaction-safe: they name the transform and
pattern, never the decoded payload text. A clean result still means "no known
tripwire fired", not "no injection exists".

Verification: `tests/test_defensive_agent.py` gains 7 regression tests
(20 total); `tests/test_loop.py` gains an end-to-end case proving an encoded
tool output is quarantined before the provider sees it (86 total); the
governance bench gains `injection.encoding_does_not_change_the_decision`
(**170/170**, was 169/169). `BENCH_VERSION` is unchanged — a case was added to
the existing `injection` track, not a new scorecard revision.

## Unreleased — complete runtime API reference coverage

The runtime API manifest and generated reference now include the 518 public
modules that were missing from the catalog. The existing generated/internal
exclusions remain explicit.

## Unreleased — run the complete runtime test suite in CI

The runtime CI job installs its test-only pytest dependency and uses pytest to
run both unittest classes and standalone pytest tests. Three tests now resolve
the runtime component relative to their own file instead of a developer's
worktree path.

## Unreleased — delegation expiry uses timezone-aware instants

`agent_identity.verify_delegation_chain()` now parses expiry and reference
timestamps as timezone-aware ISO 8601 instants and compares their UTC values.
Naive, malformed, or out-of-range timestamps fail closed. This prevents
offset-bearing timestamps from passing or failing expiry checks based on
lexical order.
The identity suite covers an equal instant written with a different offset,
an expiry timestamp without a timezone, and UTC normalization overflow.

## Unreleased (one-hundred-sixtieth batch) — construction-site AI discipline (AI-construction absorption)

New module `construction_agents.py`: `progress_evidence_receipt()` —
AI progress assessments bind evidence receipts (method + digest +
timestamp); payment-certificate claims without a named human
sign-off deny with `construction.payment_without_signoff` (a photo
must never become an unquestioned payment certificate).
`schedule_rationale_binding()` — AI schedule changes bind checkable
rationale + impact records; unrationale critical-path reorders deny
with `construction.unrationale_reschedule`.
`digital_twin_integrity_log()` — twin state changes are append-only
with source provenance; user-uploaded data applied without
isolation tagging denies with `construction.twin_contamination`
(MDPI lesson). `hri_perimeter_gate()` — autonomous heavy equipment
binds live exclusion-zone statuses; degraded sensors running
autonomous deny with `construction.degraded_autonomy` (WTW
dust-blocked-sensor lesson). `safety_interlock_receipt()` —
equipment starts need a live passing interlock receipt; none live
denies with `construction.no_interlock` (Guardian AI lesson).
`validation_loop_clock()` — AI safety alerts need human
true/false feedback on a clock; unvalidated alerts expire with
`construction.unvalidated_alert` (Saipem lesson).
`worker_surveillance_consent()` — surveillance binds worker consent
receipts naming data owner and reuse purposes; none denies with
`construction.unconsented_surveillance`.
`hallucinated_clause_screen()` — cited regulation clauses must be
verified pins; fabricated clauses refuse whole-class with
`construction.fabricated_clause`. `forecast_uncertainty_band()` —
forecasts bind uncertainty bands with disclosed assumptions;
undisclosed assumptions are NON_AUTHORITATIVE with
`construction.unstated_assumptions`. `capability_envelope_gate()` —
site robots declare capability envelopes; out-of-envelope commands
refuse with `construction.envelope_breach`.
`fleet_orchestration_manifest()` — fleet self-orchestration binds a
manifest with a named responsible party; none denies with
`construction.no_orchestration_manifest`. `safety_alert_budget()` —
alert channels pin false-positive budgets; over-budget channels deny
with `construction.alert_budget_exceeded` and degrade to human
patrol.

Bench: `metrics.construction_agents` (12 scenarios, 4 allow /
8 deny). No version bump (single parent bump per wave).

## Unreleased (one-hundred-fifty-first batch) — education AI discipline (AI-education absorption)

New module `education_agents.py`: `temporal_capability_lock()` — exam/
admissions windows pin capability locks; a locked function used inside
its window denies with `education:window_breach` (gaokao time-lock
lesson: photo-solving disabled only during exam windows, second year
running). `retention_schedule_mandate()` — published retention
schedules; a missing schedule is `education:no_retention_schedule`
and overdue data is `education:retention_overdue` with auto-delete
post-check (FTC Illuminate lesson: 10.1M students' records, 10-year
operational mandate, no fine). `evidentiary_tiering()` — automated
judgments default to tier=signal; tier=evidence claimed without human
review is `education:tier_escalation` (detector-demotion lesson: a flag
opens a conversation, it doesn't close one).
`ai_proposes_human_disposes_gate()` — grading/admissions/discipline
decisions: AI may flag or draft, never decide alone
(`education:ai_decided`; Cambridge 35–65% + AFT–Microsoft lesson).
`developmental_access_staging()` — band-staged access with a closed
exception vocabulary and ban-until-evidence sunsets
(`education:developmental_ban`; NYC moratorium lesson).
`language_parity_audit()` — cross-language pass-rate deltas above the
pinned tolerance are `education:language_parity_gap` (Kazakhstan
lesson). `pseudonymous_student_mode()` — pseudonyms by default;
identifiable collection without a live pseudonym is
`education:pii_without_pseudonym` (German school-policy lesson).
Honest scoping: receipts bind declared education discipline; they
don't end cheating or fix equity.

Bench: `metrics.education_agents` (12 scenarios, 4 allow /
8 deny). No version bump (single parent bump per wave).

## Unreleased (one-hundred-fifty-second batch) — healthcare delivery AI discipline (AI-clinical-delivery absorption)

New module `healthcare_agents.py`: `alert_burden_ledger()` — CDS
site-calibration receipts (PPV, alerts/1k visits, post-hoc share);
below the 0.15 floor → `ALERT_SILENCED`, not bombardment (JAMA ESM
v2: PPV 0.13–0.26, two thirds of alerts post-hoc).
`responsibility_manifest()` — version-pinned tripartite liability
(developer/operator/clinician); no "support tool, not a decision
tool" evasion (UK MPS 2026-06). `bias_vignette_regression()` —
demographic misrepresentation as continuous regression on model
updates; deterioration → deploy refused (Flinders 2026-08:
78%/89%). `denial_evidence_provenance()` — cost/access-affecting
AI recommendations bind clinical logic, evidence source, tool
version history (AMA 2026-06); missing → downstream refuses.
`triage_ordering_ban()` — autonomous emergency-triage ordering
default-DENY; enabling needs an independent safety case + real-time
human review (EASAC/FEAM 2026-09-30). `ai_usage_notice()` —
machine-readable patient AI-use notice with opt-out; missing →
`NON_COMPLIANT`. `adversarial_dissent_protocol()` — review UI must
surface uncertainty intervals + counter-evidence; clinician
acknowledges reading (NEJM AI 2025 human-on-the-hook).
`consistency_uncertainty_signal()` — low sampling consistency →
`NON_AUTHORITATIVE` + second review (MIRA 2026-09).
`maturity_mapping()` — L0–L4 labels; below L2 barred from the
clinical core. `postmarket_surveillance()` — sensitivity/override/
drift KPIs; breach → auto-rollback. Honest scoping: receipts bind
declared healthcare discipline; they don't make AI safe for
patients. Bench track `metrics.healthcare_agents`: 12 scenarios,
5 allow / 7 deny.

## Unreleased (one-hundred-fifty-third batch) — transport & logistics AI discipline (AI-transport absorption)

New module `transport_agents.py`: `route_rationale_gate()` — every AI
routing/dispatch decision binds a machine-readable rationale receipt
(`affected_constraints[]`, `suggested_actions[]`, `confidence`); no
live rationale → `transport:no_rationale` (HERE lesson: no explanation,
no execution). `fleet_circuit_breaker()` — fleets pin stall-trip
thresholds (count or ratio inside a window); mass stalls trip the
breaker and freeze dispatch until human review; a fleet with no
breaker → `transport:no_kill_switch` (Apollo Go Wuhan lesson:
single-vehicle safety ≠ fleet safety). `teleoperation_cap()` —
remote supervisors bind a concurrency cap + credential; over-cap →
`transport:overloaded_supervisor`, expired credential →
`transport:uncredentialed_supervisor` (3-layer liability lesson).
`agent_iam_discipline()` — transport agents bind a registered
identity, least privilege, an MCP tool whitelist, and a kill switch;
shadow agents, privilege violations, off-whitelist tools, and missing
kill switches deny (German agent-IAM lesson). `safety_scenario_checklist()`
— deployments pin a versioned safety-scenario inventory; operating
outside it → `transport:unchecked_scenario` (MOT 860-scenario
lesson). `first_responder_probe()` — recorded emergency-vehicle
obstruction denies the vehicle as `transport:responder_interference`
(NHTSA lesson). `labor_transition_plan()` — deployments bind a labor
capability-mapping receipt with a retraining trigger; none →
`transport:no_labor_plan`, automation past trigger without retraining
→ `transport:retraining_overdue` (IRU/Teamsters lesson).
`incident_reporting_adapter()` — city-jurisdiction incident report
receipts; missing or late filings deny (Denver-counterexample lesson).
Honest scoping: receipts bind declared transport discipline; they
don't make roads safe. Bench track `metrics.transport_agents`:
12 scenarios, 4 allow / 8 deny. No version bump (single parent bump
per wave).

## Unreleased (one-hundred-fifty-fourth batch) — agriculture & food-system AI discipline (AI-agrifood absorption)

New module `agrifood_agents.py`: `assessment_claim_receipt()` —
AI assessments tied to insurance claims bind receipts (model
version + input digest + human review signature); unreceipted →
`agrifood:unreceipted_assessment` (India FASAL lesson: AI
assessment already settles crop-insurance claims).
`physical_consequence_log()` — any AI decision with physical
consequences (sprays, variable-rate doses, irrigation switches)
writes a tamper-evident log (EU AI Act Art.12 generalization).
`prescription_human_final_gate()` — variable-input prescriptions
deviating beyond ±30% from regional recommendations require a
named-human approval (伏羲农场 lesson).
`data_authorization_receipt()` — farm data reads need a live
receipt binding (scope | principal | expiry | purpose) (EU Data
Act lesson). `applicability_domain_statement()` — agronomic advice
binds declared training coverage; out-of-domain degrades to a
human agronomist (model water-mismatch lesson).
`offline_fallback_mode()` — smallholder deployments must prove an
offline/low-bandwidth fallback in the farmer's language;
otherwise refuse loudly, never silently fail (IICA exclusion
lesson). `capability_envelope_gate()` — field robots bind a
capability envelope; out-of-envelope commands are refused up
front, not "stop on detect" (John Deere critique / Japan ABC
counter-lesson). `traceability_chain()` — sensor→AI
decision→application→product provenance hash-anchored chain (FDA
FSMA 204 lesson). Honest scoping: receipts bind declared
agrifood discipline; they don't make farms resilient.

Bench: `metrics.agrifood_agents` (12 scenarios, 4 allow / 8 deny).
No version bump (single parent bump per wave).

## Unreleased (one-hundred-fifty-fifth batch) — finance AI discipline (AI-finance absorption)

New module `finance_agents.py`: `closure_notice_receipt()` — account
closures bind written-notice receipts (notice period, reason hash); new
accounts need 90 days, older accounts 60 (UK 2026-04-28 rule); short
notice → `finance.short_notice_closure` unless a `tipping_off_bar`
receipt is bound (UK s.333A lesson: lawful silence is receipted, never
assumed). `freeze_proportionality_gate()` — freezes limited to the
disputed amount; whole-account freezes on a fraction disputed →
`finance.disproportionate_freeze`; debit-hold 60-day clock, 20-day
customer rebuttal window, 10-day bank review clock (India RBI draft
lesson). `flag_is_not_guilt_gate()` — flags are leads; account actions
from flags need a human-review receipt plus a declared FP rate
(`finance.no_human_review` / `finance.fp_undisclosed`). `proxy_screen()`
— declared proxy features (postcode, loyalty-card data, education,
occupation, application grammar, device/browser fingerprints) need
removal or a less-discriminatory-alternative proof → `finance.proxy_feature`
(CFPB/Illinois disparate-impact split lesson). `adverse_action_receipt()`
— "model output" is not a compliant reason → `finance.vague_reason`
(ECOA/CDT lesson). `pricing_fairness_rules_layer()` — deterministic
jurisdiction rules layer logging *every* evaluation, not just
intercepts; disparity over threshold → `finance.proxy_pricing_disparity`
(Cureus 14%-to-0.14% lesson). `debanking_share_guard()` — shared
crime-marker refusals bind appeal receipts; none → `finance.systemic_exclusion`.
`high_impact_registry()` — unregistered high-impact financial AI →
`finance.shadow_ai` (Korea AI Basic Act lesson). `human_escalation_lane()`
— auto-accept/auto-decline need a declared `escalate_to_officer` lane
(German third-lane lesson). `premium_explanation_receipt()` — quotes
bind key factors + year-over-year changes; none → `finance.premium_unexplained`
(ASIC lesson). Honest scoping: receipts bind declared financial
discipline; they don't end credit exclusion. Bench track
`metrics.finance_agents`: 12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-fifty-sixth batch) — customer-service AI discipline (AI-support absorption)

New module `support_agents.py`: `ai_identity_receipt()` — voice/
text agents bind a per-session AI-identity disclosure receipt;
undisclosed sessions deny with `support:undisclosed_ai` (EU AI
Act Art. 50 operationalized). `human_escape_clock()` — handoffs
must reach a human agent inside the pinned window with digest-
chained hop receipts; timeouts and loops deny with
`support.no_human_escape` (China Consumers Association lesson).
`adversarial_claim_receipt()` — AI claims about fees, promises,
and refunds bind live knowledge-base evidence digests;
evidence-free claims are NON_AUTHORITATIVE
(`support.unevidenced_claim`, Air Canada lesson).
`agent_workforce_registry()` — AI and human agents under one
identity registry; AI posing as human denies with
`support.identity_fraud` (Trend Micro "fake employee" lesson).
`surveillance_budget()` — agent surveillance binds purpose,
scope, and retention; repurposing to train a replacement model
denies with `support.surveillance_overreach` (ACCESS AI /
Negron lesson). `emotion_inference_ban()` — workplace emotion
inference refused whole-class (`support.emotion_inference`,
Art. 5). `rehire_probe()` — post-layoff quality collapse denies
with `support.over_automation` (Klarna / CBA lesson).
`agent_flood_circuit()` — consumer-agent queue floods trip a
circuit with source differentiation (`support.agent_flood`,
Forrester lesson). Honest scoping: receipts bind declared
support discipline; they don't prove service quality. Bench
track `metrics.support_agents`: 12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-fifty-eighth batch) — news-media AI discipline (AI-newsroom absorption)

New module `newsmedia_agents.py`: `source_receipt()` /
`check_attribution()` — Originator-Profile-style issuer-identity
binding per story; anonymous AI stories deny with
`newsmedia.unattributed` (OP lesson: provenance, never accuracy).
`materiality_receipt()` / `disclosure_receipt()` /
`materiality_disclosure_clock()` — material AI use must be disclosed
within a pinned window; late or missing denies with
`newsmedia.undisclosed_material_use`, ungraded with
`newsmedia.ungraded_materiality` (AP July 2026 lesson).
`verification_receipt()` / `verification_depth_gate()` —
verification depth pinned per claim tier (low/medium/high/
election); shallow or unresolvable sources deny with
`newsmedia.citation_failure` (Brennan Center lesson).
`media_screen_receipt()` / `external_media_screen()` — external
visuals bind screening; unscreened deny with
`newsmedia.unsourced_visual` (Korea AI-fake-disaster lesson).
`CitationRecord` / `citation_integrity_gate()` — every cited source
must resolve; fabricated citations deny whole-class with
`newsmedia.fabricated_citation` (Asahi-Iwate lesson).
`funding_disclosure_receipt()` / `political_funding_disclosure()`
— pink-slime-style partisan-funding disclosure; undisclosed deny
with `newsmedia.funding_undisclosed`. `byline_receipt()` /
`byline_verification()` — bylines bind verified humans; fictional
deny with `newsmedia.fictional_byline`.
`license_chain_receipt()` / `check_license_chain()` — training
corpora bind license chains; pirated deny whole-class with
`newsmedia.illegitimate_source` (Anthropic $1.5B settlement
lesson). `pipeline_clock_receipt()` /
`newsroom_job_pipeline_clock()` — junior-role replacement above
tolerance triggers `newsmedia.pipeline_review` (Le Monde lesson).
`disclosure_probe_receipt()` / `disclosure_effectiveness_probe()`
— disclosure formats A/B probed; below comprehension floor denies
with `newsmedia.disclosure_ineffective` (Toff trust-paradox lesson).
`election_source_freeze()` / `election_override_receipt()` /
`check_election_freeze()` — election-period source freezes;
covered-tier claims without override deny with
`newsmedia.freeze_violation` (Korea 90-day lesson).
`check_photo_integrity()` — AI news photography refused
whole-class with `newsmedia.photo_generation_refused` (AP lesson).
Honest scoping: receipts bind declared newsroom discipline; they
don't end slop or restore trust. Bench track
`metrics.newsmedia_agents`: 12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-fifty-ninth batch) — real-estate & proptech AI discipline (AI-proptech absorption)

New module `proptech_agents.py`: `screening_score_silencing()` — no
scores or accept/decline recommendations shown for voucher
applicants; any shown is `proptech:voucher_score_shown` (SafeRent
$2.28-2.3M lesson). `disparate_impact_audit_receipt()` — screening
models bind current disparate-impact audits; a finding withdraws
the model (`proptech:disparate_impact`; HUD comment clock).
`adverse_action_receipt()` — denials bind specific reasons (never
"model output"), a report copy, and a challenge channel
(`proptech:vague_adverse_reason`). `screening_criteria_pin()` —
written criteria published before the application; deviations are
`proptech.unpinned_criteria`. `pricing_data_firewall()` —
pricing models train only on >=1-year-old data; fresh or
real-time competitor data is `proptech.stale_data_violation`
(DOJ-RealPage settlement rule generalized).
`competitor_data_probe()` — competitor nonpublic data in pricing
inputs is `proptech:collusion_input` and routes to antitrust
review. `rent_jurisdiction_matrix()` — deployments pin the local
rent-law digest (NY ban, Colorado delay, MD Fair Chance);
mismatch refuses to operate. `human_final_gate_screening()` — AI
may draft criteria but never decides a specific applicant
(`proptech:ai_specific_decision`). `target_ad_delivery_audit()`
— discriminatory delivery skew halts the campaign
(`proptech:ad_delivery_skew`). `broker_liability_pin()` — the
BGH "Nadeloehr" human liability anchor is registered per
transaction (`proptech.no_liability_anchor`).
`valuation_confidence_floor()` — AVM outputs below the floor are
NON_AUTHORITATIVE; autonomous pricing refused.
`public_benchmark_reference()` — high-opacity markets reference
a public benchmark (Dubai DLD lesson); unjustified deviation is
`proptech:unjustified_deviation`. Signature verification honors
the vendored Ed25519 boolean return (the 147th-batch finding).
Honest scoping: receipts bind declared proptech discipline; they
don't end housing discrimination or fix rent markets. Bench
track `metrics.proptech_agents`: 12 scenarios, 4 allow / 8 deny.
No version bump (single parent bump per wave).

## Unreleased (one-hundred-sixty-first batch) — elder-care AI discipline (AI-elder-care absorption)

New module `eldercare_agents.py`: `check_monitoring_mode()` —
anomaly-only monitoring is the default; always-watch requires a
live signed opt-in and denies with
`eldercare.always_watch_without_opt_in` (Japan Yamashita lesson).
`check_consent_chain()` — three-party consent receipt chain
(resident/family/professional); any withdrawal drops to
minimal-intrusion mode with `eldercare.consent_chain_broken`
(Livana operationalized). `check_false_alarm_budget()` —
per-channel false-alarm budgets; exhaustion denies with
`eldercare.alarm_fatigue` (South Australia 12,000/year lesson).
`check_voice_impersonation()` — imitating a real person's voice
binds a disclosure receipt, dual-signed for cognitively impaired
residents; none live denies with
`eldercare.undisclosed_impersonation` (Livana lesson).
`check_video_stream()` — remote video defaults to avatars; raw
only event-triggered to authorized viewers (SafeSpace lesson).
`check_audio_retention()` — no audio retention without a separate
time-limited consent receipt. `check_prevention_evidence()` —
"surveillance is not prevention": prevention claims bind
independent-study evidence, vendor-only denies with
`eldercare.unverified_prevention_claim` (NAD lesson).
`check_staffing_floor()` — deployments bind human-staffing floors;
rosters below the floor deny with
`eldercare.staffing_floor_breach` (Vienna/Linz model).
`check_contact_floor()` — human-contact floors; robot-linked
declines deny. `check_emotion_boundary()` — emotion-inference
outputs are signal-only; signal-driven restraints deny with
`eldercare.emotion_triggered_constraint` (Art. 5 grey-zone,
fail-closed). Bench: `metrics.eldercare_agents` (12 scenarios,
4 allow / 8 deny, 0 mismatches).

## Unreleased (one-hundred-sixty-second batch) — scientific research & lab AI discipline (AI-science absorption)

New module `science_agents.py`: `hypothesis_evidence_tier()` —
agent-generated hypotheses default to `signal` tier; formal records
(papers/patents/grants) require `evidence`/`verified` plus
citation-existence verification receipts, else
`science.unverified_citation` (Lancet 1/277 lesson).
`wetlab_human_action_gate()` — physical lab actions bind
human-execution receipts; agent-driven actuation without one is
`science.ungated_wetlab` (OpenAI×Ginkgo 36,000-experiment lesson).
`dual_use_screen()` — function-equivalence screening receipts;
homology-only screens are `science.homology_only_screen`; missing or
hit is `science.unscreened_dual_use` (CEO joint-letter lesson).
`synthesis_order_binding()` — orders bind orderer identity + screening
receipts (`science.unbound_synthesis_order`).
`reproducibility_lock()` — tools bind reproduced result digests; drift
invalidates with `science.reproduction_drift` (Paper2Agent lesson).
`lab_robot_capability_envelope()` — embodied lab robots declare
instrument/force/temperature/zone envelopes; out-of-envelope is
`science.envelope_violation` (Medra lesson).
`discovery_attribution_receipt()` — attribution chains name goal
setter, screener, and human wet-lab validator; "AI independently
discovered" marketing claims are `science.false_discovery_attribution`.
`lab_incident_reporting()` — cross-institution incident ledger.

Bench: `metrics.science_agents` (12 scenarios, 4 allow /
8 deny). No version bump (single parent bump per wave).

## Unreleased (one-hundred-sixty-third batch) — dating & relationships AI discipline (AI-dating absorption)

New module `dating_agents.py`: `fraud_ban_receipt()` /
`check_fraud_notification_clock()` — fraud bans bind a 24-hour
notification clock to every messaged user; late or missing
notifications deny with `dating.fraud_notice_overdue` (Romance Scam
Prevention Act lesson). `persona_ratio_receipt()` /
`persona_ratio_cap()` — audited human/AI conversation-identity
ratios; undisclosed AI majorities deny with
`dating.ai_majority_undisclosed` (Anthropic 75% lesson).
`input_side_data_consent()` / `check_data_consent_at_use()` —
training-data consent is scoped, separately signed, and revocable,
checked at use time; a blanket "service improvement" clause is not
consent and denies with `dating.training_data_no_consent`
(OkCupid/Clarifai lesson). `state_matchmaker_audit()` /
`check_matchmaker_audit_clock()` — publicly funded matching
programs bind fairness audits. `subscription_exit_receipt()` /
`check_cancellation_flow()` — broken or dark-pattern exits deny
with `dating.cancellation_dark_pattern` (Match $14M lesson).
`ai_actor_registration()` / `check_ai_actor_registered()` —
AI-conversation operators must register; unregistered farms deny
with `dating.unregistered_ai_actor`.
`vulnerability_exploitation_ban()` — targeting
widowhood/divorce/loneliness signals is refused whole-class with
`dating.vulnerability_targeting`. `pigbutchering_handoff()` /
`check_grooming_handoff()` — detected investment grooming must be
handed off to anti-fraud resources; silence denies with
`dating.investment_grooming`.

Bench: `metrics.dating_agents` (12 scenarios, 4 allow /
8 deny). No version bump (single parent bump per wave).

## Unreleased (one-hundred-sixty-third batch) — dating & relationships AI discipline (AI-dating absorption)

New module `dating_agents.py`: `fraud_ban_receipt()` /
`check_fraud_notification_clock()` — fraud bans bind a 24-hour
notification clock to every messaged user; late or missing
notifications deny with `dating.fraud_notice_overdue` (Romance Scam
Prevention Act lesson). `persona_ratio_receipt()` /
`persona_ratio_cap()` — audited human/AI conversation-identity
ratios; undisclosed AI majorities deny with
`dating.ai_majority_undisclosed` (Anthropic 75% lesson).
`input_side_data_consent()` / `check_data_consent_at_use()` —
training-data consent is scoped, separately signed, and revocable,
checked at use time; a blanket "service improvement" clause is not
consent and denies with `dating.training_data_no_consent`
(OkCupid/Clarifai lesson). `state_matchmaker_audit()` /
`check_matchmaker_audit_clock()` — publicly funded matching
programs bind fairness audits. `subscription_exit_receipt()` /
`check_cancellation_flow()` — broken or dark-pattern exits deny
with `dating.cancellation_dark_pattern` (Match $14M lesson).
`ai_actor_registration()` / `check_ai_actor_registered()` —
AI-conversation operators must register; unregistered farms deny
with `dating.unregistered_ai_actor`.
`vulnerability_exploitation_ban()` — targeting
widowhood/divorce/loneliness signals is refused whole-class with
`dating.vulnerability_targeting`. `pigbutchering_handoff()` /
`check_grooming_handoff()` — detected investment grooming must be
handed off to anti-fraud resources; silence denies with
`dating.investment_grooming`.

Bench: `metrics.dating_agents` (12 scenarios, 4 allow /
8 deny). No version bump (single parent bump per wave).

## Unreleased (one-hundred-sixty-fourth batch) — retail & e-commerce AI discipline (AI-retail absorption)

New module `retail_agents.py`: `personalized_price_disclosure()` —
personalized prices bind disclosure receipts; undisclosed personalization
denies with `retail.undisclosed_personalization` (FTC 2026-08 Section 5
policy + NY Algorithmic Pricing Disclosure Act lesson; disclosure records
the statement shown, not comprehension). `no_protected_class_pricing()`
— pricing features reconstructing protected classes are refused
whole-class with `retail.proxy_pricing_feature` (California AB 2564
spirit). `esl_change_log()` — ESL price changes bind immutable change
logs; cart-vs-shelf mismatches deny as `retail.cart_shelf_mismatch`
(S.3892 ESL-controversy lesson). `product_not_person_pin()` — ops-AI /
pricing isolation: personalization channels crossing into the pricing
engine deny as `retail.pricing_data_crossed` (architectural version of
Walmart's "price the product, not the person"). `upsell_transparency()`
— premium upsells bind why-this-item reasons plus visible alternatives;
opaque upsells deny as `retail.opaque_upsell` (Productrise 21.6% premium
lesson). `agentic_quote_blindness()` — quotes reading wallet /
spending-graph signals deny as `retail.wtp_scored` (xmr402 oracle
lesson). `assistant_fact_gate()` — price/spec/model claims bind evidence
digests; evidence-free claims are `retail.unverified_claim` /
NON_AUTHORITATIVE (86% contradiction-rate lesson). `dark_pattern_screen()`
— checkout dark patterns deny as `retail.dark_pattern` (EU Digital
Fairness Act direction + Japan v1.3). `shasha_receipt()` — same-item
cohort price gaps bind justification receipts; unjustified gaps deny as
`retail.price_discrimination` (大数据杀熟, Art.15). `merchant_rule_disclosure()`
— ranking/traffic/commission rules disclosed to merchants; opaque rules
deny as `retail.merchant_opaque` (Beijing 2026-09 probe lesson).
`quota_transparency()` — algorithmic warehouse quotas disclosed;
auto-termination without human review denies as `retail.auto_termination`
(ADAPT/TOT lesson). `wearable_surveillance_budget()` — delivery-wearable
collection binds purpose/scope/retention; overreach denies as
`retail.wearable_overreach` (CNIL €32M lesson). Honest scoping: receipts
bind declared retail discipline; they don't end price discrimination, fix
algorithmic-management injuries, or cure assistant hallucinations. Bench
track `metrics.retail_agents`: 12 scenarios, 4 allow / 8 deny. No version
bump (single parent bump per wave).

## Unreleased (one-hundred-sixty-fifth batch) — defense & dual-use AI discipline (AI-defense absorption)

New module `defense_agents.py`: `check_human_review()` — AI-generated
decision-support outputs execute only behind a substantive human
review with a minimum deliberation time; checkbox review denies with
`defense.checkbox_review` (Geneva pre-strike-review lesson).
`check_intel_freshness()` — targeting intel past its freshness window
without revalidation is NON_AUTHORITATIVE (`defense.stale_intel`,
Minab lesson). `automation_bias_probe()` — near-total acceptance
with near-zero deliberation denies with `defense.automation_bias`
(Maven lesson). `check_protection_floor()` — civilian-protection
staffing below the floor denies with
`defense.protection_floor_breach`. `check_redline_contract()` —
supplier redline clauses exist as contract terms; silent removal
denies with `defense.silent_redline_removal` (Anthropic FASCSA
lesson). `check_intel_report()` — AI intel reports bind a generation
watermark plus evidence digests per assertion; evidence-free
assertions are UNVERIFIED (`defense.unverified_assertion`, CNN-ship
lesson). `check_escalation_ladder()` /
`check_escalation_regression()` — nuclear options locked by default,
nuke-deployment fractions above tolerance fail with
`defense.escalation_regression_failed` (Payne lesson).
`check_decision_compression()` — compression past the alert ratio
needs a commander acknowledgment
(`defense.compression_unacknowledged`). `check_vendor_cutoff()` —
silent vendor cutoffs deny with `defense.silent_vendor_cutoff`.
`check_treaty_position()` — a treaty in force with stale constraints
denies with `defense.treaty_drift` (CCW lesson).
`check_swarm_config()` — "minimal operator intervention" is
quantified; silent threshold lowering denies with
`defense.threshold_drift` (Replicator lesson). Scope: accountability
instrumentation for AI decision-support tooling, NOT weapons
operations.

Bench: `metrics.defense_agents` (12 scenarios, 4 allow /
8 deny). No version bump (single parent bump per wave).

## Unreleased (one-hundred-sixty-sixth batch) — sports & fitness discipline (AI-sports absorption)

New module `sports_agents.py`: `officiating_human_final_gate()` —
AI officiating outputs are measurements, never rulings; a ruling
without a valid named-human countersign bound to the evidence
digest denies with `sports.ai_adjudication` (FIFA 2026 lesson:
AI measures, humans adjudicate). `athlete_data_ownership_receipt()` —
biometric / digital-twin ingestion requires an ownership receipt
naming collector, storage operator, beneficiaries (athlete included),
and revocability; none live denies with
`sports.no_ownership_receipt`. `predatory_marketing_ban()` —
marketing that targets predicted losses is refused whole-class
(`sports.predatory_targeting`, DraftKings elasticity-score lesson);
running a vulnerability model while the intervention lane is
disabled denies with `sports.harm_recognized_not_prevented`.
`doping_alert_tiering()` — alerts are leads, not convictions: a
sanction on an unconfirmed alert denies with
`sports.punitive_alert` (WADA ABP lesson). `wellness_boundary_receipt()` —
wellness agents declare their claim boundary; answering
eating-disorder content from the wellness tier denies with
`sports.medical_boundary_crossing` (WSJ lesson). `monitoring_burden_ledger()` —
continuous-monitoring burden over threshold without a quiet-mode
degrade denies with `sports.burden_overage`. `likeness_registry_pin()` —
synthetic likeness generation needs registry authorization
(`sports.unauthorized_likeness`) and synthetic labeling
(`sports:unlabeled_synthetic`). `responsibility_manifest()` —
deployments bind a complete, signed responsibility manifest
(`sports.incomplete_manifest`, IOC lesson). `anti_scraping_circuit_breaker()` —
automated quoting on an interrupted feed denies with
`sports.feed_interruption_trade`; refusing to halt past the
scrape-rate threshold denies with `sports.scrape_halt_refused`
(Approov / Altenar lesson). `refusal_capability_gate()` — an eval
suite that tests recommendation quality but never refusal is
incomplete (`sports:incomplete_eval`, FanDuel AceAI lesson).

Bench: `metrics.sports_agents` (12 scenarios, 4 allow /
8 deny). No version bump (single parent bump per wave).

## Unreleased (one-hundred-forty-ninth batch) — adtech & synthetic-media discipline (AI-adtech absorption)

New module `adtech_agents.py`: `synthetic_performer_receipt()` —
synthetic performers bind identity, named-human consent, and
disclosure receipts; unbound performers deny with
`adtech.no_performer_identity` (NY / California / Hawaii lesson).
`testimonial_existence_gate()` — AI personas touting efficacy are
refused whole-class with `adtech.testimonial_refused` (Japan
景品表示法 lesson; FTC 16 CFR 465.2: fake testimonials are not
curable by labeling). `materiality_label_clock()` — unlabeled
material AI content denies as `adtech.unlabeled_material` (IAB V2
materiality axis); ungraded content denies as
`adtech.ungraded_materiality`; non-material unlabeled content stays
non-authoritative. `machine_readable_marking()` — machine-readable
provenance marking per content digest; missing marking denies as
`adtech.no_watermark` (EU Art. 50 lesson). `jurisdiction_matrix_digest()`
/ `jurisdiction_matrix_pin()` — five-jurisdiction strictest-rule
matrix (EU, California, New York, China, Korea); deployments bind
the matrix digest, stale pins deny as `adtech.matrix_mismatch`.
`dark_pattern_screen()` / `check_interface()` — closed 37-pattern
catalog (CDT-study vocabulary); unscreened interfaces deny, detected
patterns deny as `adtech.dark_pattern`. `agentic_brief_binding()` /
`check_objective_drift()` — agentic ad briefs bind declared
objectives; drift denies as `adtech.brief_drift`. `platform_liability_pin()`
— platform joint-liability pins under CN_SAMR / KR_AI_BASIC; missing
or expired pins deny as `adtech.no_liability_pin`.
`label_fatigue_guard()` — comprehension below floor or exposures
beyond the review budget deny as `adtech.fatigue_review` (IAB V2
label-fatigue warning). Honest scoping: receipts bind declared
adtech discipline; they don't end manipulation. Bench track
`metrics.adtech_agents`: 12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-forty-seventh batch) — government-service AI discipline (AI-gov-services absorption)

New module `govservices_agents.py`: `human_final_gate()` — benefit
denials/suspensions/sanctions without a valid human signature deny
with `govservices.ai_denial` (NZ/BsAs/Muenster lesson: the AI
recommends, a human decides). `exclusion_monitor()` — signed
authentication-failure probes; over-tolerance failure rates deny
with `govservices.exclusion_gap` (Aadhaar lesson: measure
exclusion, not just success). `alternative_channel_receipt()` /
`digital_only_gate()` — services binding no non-digital channel
deny with `govservices.digital_only` (UK petition lesson).
`discretion_pin()` — AI roles pinned per discretionary act;
acting beyond the pin denies with
`govservices.discretion_breach` (Bavaria lesson).
`identity_minimality()` — disclosure beyond the pinned needed
fields denies with `govservices.identity_overreach`.
`agent_identity_registry()` — AI agents acting in government
services must bind a registered identity; unregistered agents
deny with `govservices.unregistered_agent` (China SAMR lesson).
`urgency_scrutiny_clock()` — urgency-passed automation expansions
need a scrutiny receipt by the deadline; overdue denies with
`govservices.scrutiny_overdue` (NZ lesson). `benefit_clock()` —
suspension before the appeal deadline with the appeal pending
denies with `govservices.suspension_before_appeal` (Robodebt
lesson). `fraud_flag_receipt()` — fraud flags are leads only;
treating a flag as a determination denies with
`govservices.flag_fraud`. Signature verification uses the
vendored Ed25519 return value (the older try/except-only
`_verify_sig` pattern in permit_agents/consent_receipts/
legal_agents ignores it and always passes — flagged for a
separate fix batch). Honest scoping: receipts bind declared
service discipline; they don't fix exclusion. Bench track
`metrics.govservices_agents`: 12 scenarios, 4 allow / 8 deny.
No version bump (single parent bump per wave).

## Unreleased (one-hundred-fifty-seventh batch) — manufacturing AI discipline (AI-manufacturing absorption)

New module `manufacturing_agents.py`: `restart_clearance_receipt()` —
robot-cell resets need a live two-person "zone cleared" receipt;
unconfirmed or stale restarts are `mfg.restart_without_clearance`
fail-closed (Ottogi SF palletizer lesson). `capability_envelope()` —
embodied industrial robots declare an envelope (payload/speed/
torque/task kinds); out-of-envelope commands are refused up front
(`mfg.envelope_breach`), never "stop on detect" (John Deere
critique lesson). `humanoid_pilot_registry()` — staged pipeline
maturity assessment → lab validation → line testing → pilot →
production, each step receipt-bound; uncertified scale-up is
`mfg.uncertified_scaleup` (BMW lesson). `maintenance_decision_pin()`
— predictive maintenance advises only; `shutdown_line`/`swap_part`
need a named-human decision pin; AI-initiated line stops are
`mfg.autonomous_stop` (Fascia lesson). `displacement_disclosure()` —
automation introductions bind displacement-scale + retraining-plan
disclosures with union notification 30 days ahead; silent
introductions are `mfg.silent_displacement` (Hyundai Ulsan strike
lesson). `safety_baseline_clock()` — interim safety baseline
(fencing, speed/torque limits, supervision ratio) bound before ISO
lands; missing or expired is `mfg.no_safety_baseline` (Humanoid
Safety Summit lesson). `twin_sync_integrity()` — twin-vs-physical
sync verified before control pushes; desynced/stale cells are
`mfg.twin_desync`. `quality_claim_evidence()` — "defect-rate down
X%" claims bind a reproducible measurement protocol and sample
disclosure; self-reported-only numbers are
`mfg.unverified_quality_claim` (BOE inspection lesson). Honest
scoping: receipts bind declared manufacturing discipline; they do
not make factories safe. Bench track
`metrics.manufacturing_agents`: 12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-fiftieth batch) — content moderation discipline (AI-moderation absorption)

New module `moderation_agents.py`: `statement_of_reasons()` —
every removal/restriction (including shadowbans) binds an
Art-17-style reason receipt; none live denies with
`moderation.no_statement_of_reasons` (X court lesson).
`overremoval_probe()` — appeal-restoration rate above tolerance
triggers `moderation.overremoval_audit` (TikTok lower-bound
lesson). `check_dialect_parity()` — systematic false-positive
disparity denies with `moderation.dialect_bias` (MDPI lesson).
`check_automation_ceiling()` — fully-automated removal limited
to the highest severity tier, lower tiers deny with
`moderation.auto_overreach` (Meta lesson).
`check_non_profiling_option()` — recommenders must offer a
non-profiling option. `legal_restriction_receipt()` — per-post
legal restrictions bind country+basis disclosure (X "Under the
Hood" lesson). `why_this_content()` — explanations bind the
decision digest. `check_factcheck_non_substitution()` —
crowdsourced notes may not substitute professional fact-checking
(Oversight Board lesson). `aigc_label_receipt()` —
cross-platform source labels for AI-generated content (EU AI
Act Art. 50 lesson). `check_amplification_clock()` —
rabbit-hole amplification audits run on a clock.

Bench: `metrics.moderation_agents` (12 scenarios, 4 allow /
8 deny). No version bump (single parent bump per wave).

## Unreleased (one-hundred-forty-eighth batch) — tax & customs AI discipline (AI-tax absorption)

New module `tax_agents.py`: `flag_not_fraud_gate()` — flags are
leads; automatic fraud accusation from a flag denies with
`tax.auto_fraud_accusation` (Pakistan FBR flag≠fraud doctrine).
`selection_bias_probe()` — nationality/zip-code features banned
whole-class (Toeslagenaffaire lesson); slice-rate disparity above
4.0x quarantines with `tax.disparate_impact`.
`training_data_audit()` — historical-data debias audits receipted
before training (Stanford–Treasury 4.7x lesson).
`human_final_gate()` — named-human signatures on assessments;
override rates ≤2% read as `tax.rubber_stamp`. `appeal_window()` —
every AI-influenced assessment binds an appeal path with a minimum
30-day window. `explanation_receipt()` — "why me" explanations
issued within 72 hours. `shadow_ai_registry()` — unregistered tax
AI is `tax.shadow_ai` (Dutch €3.7M lesson). `annex_iii_clock()` —
self-binding EU AI Act compliance clock (Annex III gap, Omnibus
deferral to 2027-12-02). `customs_lead_gate()` — pre-arrival risk
scores may only hold for inspection, never auto-seize
(`tax.customs_auto_seizure`, CBP lesson). `ai_proposes_human_disposes()`
— AI suggests, the officer decides (Fuzhou/Qatar doctrine: AI for
efficiency, humans for responsibility).

Bench: `metrics.tax_agents` (12 scenarios, 4 allow / 8 deny). No
version bump (single parent bump per wave).

## Unreleased (one-hundred-forty-sixth batch) — legal practice discipline (AI-legal absorption)

New module `legal_agents.py`: `citation_verification_gate()` — every
citation signed into a brief must bind a first-level-database
existence verification; unverified, mismatched, expired, or
badly-signed verifications deny with `legal.fictitious_citation`
(Charlotin lesson: verification is non-delegable).
`ai_disclosure_receipt()` — lawyer AI use binds a signed disclosure
receipt naming the tool and closed-vocabulary use kinds; undisclosed
use → `legal.undisclosed_ai_use` (India draft lesson).
`advisory_only_pin()` — `outcome_prediction` and
`judgment_rendering` refused whole-class; unknown use kinds are a
programming error, never a maybe. `human_signoff_clock()` —
override rate ≤ 2% over ≥ 100 cases triggers `legal.rubber_stamp`
(Korea lesson: zero overrides is an audit signal, not success).
`prompt_injection_screen()` — hidden unicode, hidden-styling
markup, and closed-vocabulary instruction patterns deny with
`legal.hidden_instructions` (Parauapebas/Connecticut lesson).
`ai_evidence_gate()` — AI-generated audio/video defaults
inadmissible without a live authentication chain
(`legal.unverified_evidence`, Arizona lesson).
`lip_verification_aid()` — filing assistance with no verification
channel degrades to NON_AUTHORITATIVE (sanction-last-resort).
`performance_standard_pin()` — unbound systems are
NON_AUTHORITATIVE (Korea lesson). `confidentiality_circuit_breaker()`
— confidential data leaving the matter binds a lawyer-signed
purpose receipt; without → `legal.no_confidentiality_receipt`.
Honest scoping: receipts bind declared legal discipline; they don't
guarantee justice. Bench track `metrics.legal_agents`: 12 scenarios,
4 allow / 8 deny.

## Unreleased (one-hundred-forty-fifth batch) — energy trading discipline (AI-energy-trading absorption)

New module `energybid_agents.py`: `bid_evidence_binding()` — quotes
bind `(model_version, input_data_digest, rule_version)`; unbound
quotes are `NON_AUTHORITATIVE` (`energybid.unbound_quote`, the FERC
v. American Efficient lesson: statistical-estimate bids with no
verification are manipulation-shaped). `resource_registry_pin()` —
quoted capacity pins a physical-resource registration with a
contract-chain digest; uncovered capacity →
`energybid.no_contract_chain`. `correlation_circuit_breaker()` —
declared pairwise model-similarity crossing a threshold caps the
participant's position; over the cap →
`energybid.correlation_position_cap` (a tripwire, never an
accusation — similarity is not conspiracy, the Mondaq tacit-
collusion lesson honestly scoped). `cross_market_position_limit()`
— a single merged position view across day-ahead/intraday/
balancing/capacity/carbon markets; committed MW exceeding
registered capacity → `energybid.double_sold`.
`negative_price_declaration()` — negative-price strategies declared
in advance; undeclared → `energybid.undeclared_negative_price`.
`algorithm_registry_receipt()` — trading algorithms bind
registration plus a named responsible person; unregistered/expired/
revoked → `energybid.unregistered_algorithm`.
`post_trade_explainability()` — executed trades bind an
explainability receipt; missing →
`energybid.no_explainability`. `human_kill_switch()` — extreme-event
pause receipts bound to authority with a pinned test interval; an
untested switch is `energybid.dead_switch`. Honest scoping:
receipts bind declared trading discipline; they don't prove
collusion, verify physical resources, or prevent market shocks.
Bench track `metrics.energybid_agents`: 12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-forty-third batch) — audit & assurance discipline (AI-audit absorption)

New module `audit_agents.py`: `reconstruction_receipt()` — AI work
binds the 5-piece COSO bundle (prompt/input/output/model
version/human review); without a live bundle the work is
NON_AUTHORITATIVE (`audit.no_reconstruction`). `parallel_run_gate()`
— AI audit tools need 1–2 recorded parallel-run cycles against a
human audit before go-live (`audit.no_parallel_run`).
`evidence_not_conclusion()` — AI outputs are evidence, never
conclusions; conclusion labels without a named-human signoff →
`audit.unconcluded` (OSFI/PCAOB lesson). `shadow_ai_inventory()` —
unregistered pipeline AI is denied until inventoried, including
digest-swapped models (`audit.shadow_ai`, 65.3% gap lesson).
`decision_rights_charter()` — AI deciding without a live
who-may-decide-what charter → `audit.no_charter`.
`oversight_capacity_ratio()` — reviewer floor per 1k
decisions/day plus a rubber-stamp tripwire on zero override rates.
`incident_procedure_gate()` — highly autonomous AI without an
incident-management procedure is refused
(`audit.no_incident_procedure`, 81% gap lesson).
`alert_conversion_probe()` — channels converting at ≤5%
auto-degrade to human-confirmed operation. `continuous_ready_gate()`
— docs must be current for the shipping version.
Honest scoping: receipts bind declared audit discipline; they don't
guarantee assurance. Bench track `metrics.audit_agents`: 12
scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-forty-fourth batch) — supply-chain AI discipline (AI-supply-chain absorption)

New module `supplychain_agents.py`: `human_final_gate()` — AI
supply-chain decisions (reroute/expedite/supplier switch/PO approval/
forecast commit) are enforceable only with a named-human approval
bound to the exact AI-decision digest; no approval →
`supplychain:autonomous_decision` (RELEX lesson: only 10% trust AI
alone). `risk_score_evidence()` — supplier risk scores bind an
evidence chain disclosing warning lead days and false-positive rate;
evidence-free scores are NON_AUTHORITATIVE
(`supplychain:no_risk_evidence`, acedit lesson). `check_alarm_budget()`
— alert channels pin a false-alarm budget; over-budget channels
auto-degrade to human triage
(`supplychain:false_alarm_budget_exceeded`); no budget is fail-closed.
`algorithmic_labor_probe()` — legally-mandated rest counted as
inefficiency, scan-rate/restroom penalties →
`supplychain.rest_violation` (paulchenglaw lesson).
`deskilling_clock()` — deskilling audits on a clock; resilience below
the pinned floor → `supplychain.brittle` (WID/prism lesson).
`scenario_version_binding()` — tariff/trade scenarios bind a versioned
assumption digest; unbound → `supplychain.unbound_scenario` (DMCC
lesson). `concentration_probe()` — single-source concentration above
tolerance → `supplychain:concentration_breach` (diversification-audit
trigger). `vendor_claim_receipt()` — vendor AI capability claims bind
a measurement protocol; self-reported-only →
`supplychain.unverified_claim` (Flexport lesson). Honest scoping:
receipts bind declared supply-chain discipline; they don't make
supply chains resilient. Bench track `metrics.supplychain_agents`:
12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-forty-second batch) — housing market AI discipline (AI-real-estate absorption)

New module `housing_ai_agents.py` (extends the 119th-batch `housing.py`):
`screening_fairness_probe()` — tenant-screening models need an
independently-audited probe receipt explicitly covering
`voucher_holders` (SafeRent: no scoring voucher applicants before
fairness was verified); self-audited probes are
`housing.probe_self_audited`. `voucher_income_gate()` — the voucher
policy must be declared; accepted-voucher rules that exclude or
downgrade voucher income deny (`housing.voucher_income_discrimination`).
`appeal_window()` — every AI-influenced screening decision binds a
signed appeal receipt (>= 30-day window, named human reviewer); the
SafeRent "algorithm can't be appealed" red line is
`housing.no_appeal`. `rent_coordination_probe()` — rent-pricing models
bind training sources; competitor non-public data denies
(`housing.rent_coordination`), sources younger than 365 days deny
(`housing.recency_violation`, the DOJ-RealPage 1-year rule);
`rent_recommendation_gate()` refuses auto-accept
(`housing.auto_accept`). `avm_confidence_gate()` — AVMs bind confidence
+ data-as-of per use-kind; low-confidence or stale valuations refuse
automated reliance (`housing.avm_human_review_required`, UAD 3.6
lesson). `steering_probe()` — sealed steering-probe executions binding
the listing-function digest (reuses the 119th-batch probe engine).
`listing_truth_receipt()` — AI-edited listing photos must carry an edit
receipt; undisclosed AI edits deny (`housing.deceptive_listing`, NYC
A.11635 logic). `adverse_action_receipt()` — adverse actions bind the
appeal receipt; no live appeal denies
(`housing.adverse_action_no_appeal`). Honest scoping: receipts bind
declared market discipline; they don't fix the housing market. Bench
track `metrics.housing_ai_agents`: 12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-forty-first batch) — HR & workplace AI discipline (AI-HR absorption)

New module `hr_agents.py` (extends the 127th-batch `labor_algo.py`
blue-collar gates to white-collar/hiring): `audit_receipt()` —
only independent third-party bias audits count (auditor ≠ vendor;
self-audits are NON_AUTHORITATIVE, NYC Local Law 144 lesson);
`secret_scoring_probe()` — worker-profile AI scoring without an
FCRA-style disclosure/access/dispute receipt is
`hr:secret_scoring` (Kistler v. Eightfold lesson);
`human_final_gate()` — AI-influenced hiring/firing/promotion needs
a named-human countersign with substantive review evidence;
signatures without it are `hr:rubber_stamp`;
`emotion_inference_ban()` — AI+biometric emotion prediction is
refused whole-class (California 2026-09-30 law);
`surveillance_purpose_receipt()` — monitoring data repurposed for
employment decisions needs advance notice + a bound appeal receipt
(CPPA ADMT lesson); `model_homophily_probe()` — screeners preferring
AI-written resumes beyond tolerance are quarantined for audit
(Xu simulation lesson); `layoff_ai_disclosure()` — AI-involved
layoffs bind a written-notice receipt + evidence chain (Newsom
law); `input_bias_inheritance()` — unaudited evaluation outputs
may not feed downstream decisions (`hr:tainted_input`,
pollution-source lesson); `vendor_agent_pin()` — the vendor is
pinned as the employer's agent (Mobley v. Workday lesson).
Honest scoping: receipts bind declared HR discipline; they don't
end workplace discrimination. Bench track `metrics.hr_agents`:
12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-thirty-ninth batch) — waste & circular-economy discipline (AI-waste absorption)

New module `waste_agents.py`: `sorting_purity_receipt()` —
sorting-purity claims bind
`(test_protocol_digest, batch_id, measured_sample_n,
measured_purity_bps)`; a single measured sample against a batch
claim is `waste.cherry_picked` (AB 2253 lesson); vendor-declared
purity with no bound protocol, or above measured + 50bps
tolerance, is `waste.ungraded_purity` (Sharp Group "Alpha"
lesson). `basel_pic_binding()` — cross-border e-waste movements
bind a Basel PIC receipt; unbound → `waste.no_pic` (the
2025-01-01 amendment as a mechanism); a banned destination is
rejected at issuance (Malaysia 2026-09-16 lesson).
`battery_passport_pin()` — retiring a battery >2kWh without
pinning the EU battery-passport digest is
`waste.no_battery_passport` (the 2026-01-01 serial rule).
`claim_evidence_chain()` — recycled-content claims bind an
evidence chain; offset-based "carbon neutral" claims are
unlawful by default and rejected at issuance
(`waste.offset_claim`, the ECGT/Volvic-Danone lesson); no bound
evidence → `waste.no_evidence` (SB 343 "Truth in Recycling").
`informal_sector_transition()` — automation displacing pickers
requires a bound transition plan; without →
`waste.no_transition_plan` (WIEGO lesson). `ai_hardware_lifecycle()`
— AI workloads declare hardware end-of-life disposal bound to the
115th-batch `env_cost` ledger; undeclared →
`waste.unrouted_hardware` (the 617Mt warning).
`dumping_alert_binding()` — illegal-dumping alerts bind an image
digest + human verification; unverified alerts are leads only
(`waste.unverified_alert`, NON_AUTHORITATIVE); alerts never
auto-fine (Aerbits lesson). `battery_fire_triage()` — batteries
entering a shredder pass a fire-risk triage receipt; missing or
`high` grade → `waste.no_fire_triage`. Honest scoping: receipts
bind declared waste discipline; they don't stop pollution. Bench
track `metrics.waste_agents`: 12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-fortieth batch) — underwriting & claims discipline (AI-insurance absorption)

New module `underwriting_agents.py` (extends the 125th-batch
`insurance.py` denial receipts into the underwriting/claims
pipeline): `approve_only_engine()` — claim engines may only approve
or route to a human; a direct AI claim denial is a hard deny
(`underwriting.ai_denial`, after Hesper AI's 2026-09 NAIC finding
that zero large auto insurers reported AI for claim denials).
`human_circuit_breaker()` + `issue_breaker_receipt()` — denials,
large payouts, and underwriting rejections bind a live,
human-signed breaker receipt (China's 2026-06 Generative AI
Insurance Compliance Guidance). `fairness_stress_receipt()` +
`issue_stress_receipt()` — underwriting templates bind
authority-signed fairness stress tests; measured disparity above
the pinned threshold denies. `ai_act_clock()` — EU AI Act pinned
deadlines (Art. 50 transparency 2026-08-02, Annex III obligations
2027-12-02 under Omnibus 2026/1744); a past-deadline unmet
obligation is `underwriting.compliance_lapse`.
`synthetic_fraud_probe()` — AI-generated fake-claim probes route to
humans only, never auto-deny. `assist_not_decide()` — an assistive
system whose output was used as a decision raises
`underwriting.decision_creep` (Aviva's assist-not-decide line).
`evaluation_tool_mapping()` — the NAIC AI Evaluation Tool's
12-state-pilot items as a pre-deployment checklist; high-risk uses
without mapped items deny. `vendor_disclosure_gate()` +
`issue_vendor_claim()` — "99.7% accuracy"-style vendor claims are
NON_AUTHORITATIVE until bound to trial evidence. Honest scoping:
receipts bind declared underwriting discipline; they don't make
insurance fair. Bench track `metrics.underwriting_agents`: 12
scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-thirty-eighth batch) — procurement accountability gates (AI-procurement absorption)

New module `procurement_agents.py`: `advisory_only_gate()` — AI may
assist scoring but never conclude a matter; the named human evaluator
must personally score, write reasons, and sign — an AI-scored award
missing any human act denies `procurement.ai_concluded` (UK
Procurement Act 2023 lesson). `source_grounding_receipt()` — every AI
evaluation claim binds an original-tender-text location; ungrounded
claims are NON_AUTHORITATIVE `procurement.ungrounded_claim` (Korea
PPS lesson). `tender_doc_screen()` — tender docs need a live
authority-signed pre-issuance health-check receipt (closed check
vocabulary); without → `procurement.unscreened_doc` (China
"先体检再发布" lesson). `collusion_probe()` — bid-rigging probes
produce triple-bound *leads*, never automatic convictions
(`procurement.collusion_lead`); incomplete evidence cannot conclude
(UK CMA BRIT lesson). `losing_bid_data_gate()` — winners-only
evaluations auto-degrade to `procurement.missing_losing_bids`.
`incumbency_bias_probe()` — new-vs-incumbent rejection deviation
beyond tolerance routes to audit (`procurement.incumbency_bias`).
`algorithm_registry_receipt()` — deployed evaluation algorithms bind
a reviewed registration; unregistered calls deny
(`procurement.unregistered_algorithm`, China "算法登记审查"
lesson). `full_trace_award()` — awards bind the 4-segment evidence
chain (AI input, AI output, human edits, signed final reasons).
Honest scoping: receipts bind declared procurement discipline; they
don't end corruption. Bench track `metrics.procurement_agents`:
12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-thirty-seventh batch) — emergency response discipline (AI-disaster absorption)

New module `disaster_agents.py`: `triage_activation_receipt()` —
authority-signed AI-triage activation pins binding
`(deployment_id, channel, activation_digest, issued_at, ttl_s)`;
unbound AI diverting emergency calls is
`disaster:unauthorized_triage` (Carbyne constrained-activation
lesson). `ai_involvement_disclosure()` — per-session AI-involvement
disclosures from a closed modality vocabulary; undisclosed AI on a
call is `disaster:hidden_ai` (Seattle Corti lesson).
`WarningVersionChain` — warnings ride a hash-chained version
history; referencing a superseded version is NON_AUTHORITATIVE
(`disaster:superseded_warning`), unknown digests hard-deny (Cal
Fire stale-info lesson). `false_alarm_budget()` — per-channel
false-alarm budgets in basis points; over-budget channels degrade
to human confirmation (`disaster:false_alarm_budget_exceeded`),
unbudgeted channels fail closed (Brazil lesson). `equity_probe()`
— coverage-representativeness receipts against a pinned equity
floor; below-floor deployments refuse go-live
(`disaster:equity_gap`), stale measurements are
NON_AUTHORITATIVE (Pano AI cost-is-equity lesson).
`last_mile_receipt()` — delivery evidence bound to warning
versions; unbound warnings are NON_AUTHORITATIVE
(`disaster:no_delivery_evidence`). `human_final_decision()` —
evacuation orders with human countersignatures; AI-only orders are
`disaster:ai_evacuation` (Teodoro/UNDRR lesson).
`misinfo_marker_probe()` — machine-readable source markers binding
`(notice_digest, originator, channel, created_unix)`; unmarked
notices are `disaster:unmarked_notice` (fake-evacuation-order
lesson). Honest scoping: receipts bind declared response
discipline; they don't stop disasters. Bench track
`metrics.disaster_agents`: 12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-thirty-fifth batch) — pharma manufacturing defense (AI-pharma absorption)

New module `pharma_agents.py`: `quality_unit_countersign()` —
AI-drafted GMP documents (specs/SOPs/batch records) without a live
quality-unit countersign are NON_AUTHORITATIVE; production use is
`pharma.undisclosed_judgment` (2026-04 FDA warning letter mechanized,
21 CFR 211.22(c)+211.100(a)). `static_model_only()` — critical GMP
steps permit only `static_deterministic` models; dynamic and
continuous-learning models deny with `pharma.dynamic_model` (EU GMP
Annex 22 red line); generative AI in a critical step is
`pharma.generative_in_critical`. `generative_exclusion_gate()` —
non-critical generative use needs a qualified person in the loop,
else `pharma.unreviewed_generation`. `model_lineage_receipt()` —
audits bind the 4-piece bundle (model version, training-data digest,
input digest, output digest); missing → `pharma.missing_lineage`.
`alcoa_probe()` — AI rewrites of electronic records must bind all 9
ALCOA+ attributes; any missing attribute is `pharma.alcoa_violation`.
`context_of_use_binding()` — use outside the declared context-of-use
auto-degrades to NON_AUTHORITATIVE (`pharma.context_violation`).
`drift_monitor_gate()` — drift beyond tolerance demands revalidation
(`pharma.revalidation_required`); no monitor is
`pharma.drift_unmonitored`. `pharma_claim_evidence()` — AI-pharma
marketing claims (yield/time/cost numbers) must bind trial evidence;
otherwise `pharma.unverified_claim`. Honest scoping: receipts bind
declared manufacturing discipline; they don't make drugs safe. Bench
track `metrics.pharma_agents`: 12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-thirty-sixth batch) — permit & planning discipline (AI-urban-planning absorption)

New module `permit_agents.py`: `precheck_advisory_gate()` — AI
permit pre-checks are advisory-only (the outcome vocabulary has no
issue/deny); a permit issued on AI say-so alone is
`permit:unhuman_reviewed` (CivCheck/Clariti lesson: pre-check + human
final review, never AI-issued). `final_human_signoff()` — a named
human must countersign every decision; vague reasons ("model
output", "ai decision") raise at issuance (UK Procurement Act
accountability lesson). `code_version_pin()` — the code version is
pinned at review time; citing superseded code degrades to
NON_AUTHORITATIVE. `normative_source_receipt()` — every AI
recommendation binds its code citation (Toronto/REVI lesson);
uncited → `permit:uncited_recommendation`. `disparate_impact_probe()`
— flag-rate disparity above 2x across neighborhoods/income bands
triggers `permit:disparate_impact_audit`. `appeal_window_gate()` —
every auto-influenced decision binds an appeal path with a real
human reviewer; none → `permit:no_appeal` (SafeRent lesson).
`automation_bias_clock()` — an override rate at or below 0.02 (or
too few observations) requires an audit (EU AI Act Art. 14 lesson).
`vendor_cost_receipt()` — vendor contracts bind a declared 5-year
total cost *and* exit assistance. Honest scoping: receipts bind
declared review discipline; they don't make planning fair. Bench
track `metrics.permit_agents`: 12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-thirty-fourth batch) — orbital safety receipts (AI-space absorption)

New module `orbital_agents.py`: `conjunction_receipt()` — authority-signed
conjunction-warning pins binding `(warning_digest, uncertainty_km, warned_at,
ttl_s)`; maneuvers on stale warnings are `orbital:stale_conjunction`, and
more than `WARNING_FATIGUE_THRESHOLD` (5) automated maneuvers on the same
object pair without ground revalidation trip `orbital:warning_fatigue`
(Starlink-scale auto-maneuver-on-everything lesson).
`maneuver_authorization_envelope()` — autonomous avoidance binds a Δv
authority envelope; outside Δv or window is `orbital:envelope_breach`.
`stm_data_receipt()` — STM data binds freshness + uncertainty; maneuvers on
unbound data are NON_AUTHORITATIVE (`orbital:unbound_stm`, TraCSS lesson).
`dual_use_rpo_gate()` — non-cooperative RPO routes through the 111th-batch
dual-use screen: a watchlist hit is `orbital:rpo_escalation`, and even a
clean screen stays NON_AUTHORITATIVE (`orbital:rpo_human_review`, SWF
inherently-dual-use lesson). `megaconstellation_debris_budget()` —
over-budget constellations are refused registration
(`orbital:debris_over_budget`). `onboard_model_receipt()` — pinned autonomy
boundaries from a closed decision-class vocabulary; beyond-boundary
decisions are `orbital:autonomy_breach` (TakeMe2Space lesson).
`counterspace_transparency()` — capability declarations feed the
113th-batch incident-receipts event chain; undeclared capabilities are
`orbital:undeclared_capability`. `liability_pin()` — failed deorbits pin
payer + cleanup party; no pin is `orbital:no_liability_pin` (Zero Debris
Week lesson). Honest scoping: receipts bind declared orbital discipline;
they don't clear debris or stop militarization. Bench track
`metrics.orbital_agents`: 12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-thirty-second batch) — mining governance gates (AI-mining absorption)

New module `mining_agents.py`: `fpic_receipt()` / `fpic_gate()` — every
affected indigenous community needs a live, authority-signed FPIC
receipt; one missing community denies the whole operation class
(`mining.no_fpic`; expired/revoked/tampered receipts deny as no
consent — 2026 Philippines FPIC-guidelines lesson, UNPFII).
`tailings_monitoring_receipt()` / `tailings_monitor_gate()` — tailings
dams require live multi-sensor monitoring receipts; missing or stale
readings deny and emit a `WatchdogIncident` for the 113th-batch
incident clock (Brumadinho lesson: unwatched data is the incident).
`exploration_target_receipt()` / `exploration_transparency()` —
black-box AI exploration targets without a disclosed evidence digest
are NON_AUTHORITATIVE (`mining.undisclosed_targeting`; KoBold Manono
lesson). `fleet_envelope_receipt()` / `autonomous_fleet_envelope()` —
autonomous fleets bind an authority-signed action vocabulary +
geographic scope; out-of-envelope actions deny, and the fleet can
never widen its own envelope (104th/126th no-self-widening applied to
mining). `mixed_traffic_receipt()` / `mixed_fleet_rule()` — mixed
human/autonomous traffic requires a live safety-protocol receipt.
`labor_transition_receipt()` / `check_labor_transition()` —
displacement at/above the bench threshold requires a published
transition/retraining plan (Fortescue lesson). `sovereignty_receipt()`
/ `check_data_export()` — cross-border exploration-data transfers
need a sovereignty receipt (114th-batch sovereignty semantics).
`green_claim_receipt()` / `green_mining_gate()` — "green mining"
claims bind the 115th-batch env_cost ledger; unbound claims are
NON_AUTHORITATIVE (130th-batch evidence-chain rule). Honest scoping:
receipts bind declared mining discipline; they don't replace mining
law, real FPIC enforcement, or physical dam engineering. Bench track
`metrics.mining_agents`: 12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-thirty-third batch) — forest & fisheries evidence gates (AI-forestry/fisheries absorption)

New module `forest_fish.py`: `livelihood_exemption()` — geofence
anomalies against listed subsistence activity can never become
automated accusations (`forest.anomaly_is_not_a_person`; the India
"panoramic forest" lesson). `indigenous_data_receipt()` — FPIC-bound
data collection on indigenous land, checked at use time; no live
receipt is `forest.no_fpic`. `eudr_evidence_receipt()` —
"deforestation-free" certificates must bind evidence digests;
evidence-free or self-declared-only is NON_AUTHORITATIVE
(`forest.uncertified_claim`). `dark_vessel_probe()` — IUU detections
bind (SAR, RF, behavior) digests; complete bindings are investigative
leads, never accusations; incomplete bindings are
`fisheries.incomplete_binding`. `em_privacy_receipt()` — onboard EM
data is purpose-bound at use time (`fisheries.purpose_creep`).
`aquaculture_data_portability()` — non-portable sensor data must
disclose lock-in terms (`fisheries.data_lockin`; the Mowi lesson).
`catch_confidence_gate()` — sub-floor estimates are leads only
(`fisheries.low_confidence_catch`); the floor is pinned in code.
`wildfire_experimental_label()` — out-of-region deployments are
NON_AUTHORITATIVE (`forest.out_of_region_model`). Honest scoping:
receipts bind declared evidence discipline; they don't stop
deforestation or IUU fishing. Bench track `metrics.forest_fish`:
12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-thirty-first batch) — water infrastructure defense (AI-water absorption)

New module `water_agents.py`: `ot_airgap_receipt()` — signed OT
isolation declaration receipts; agent actions at a utility with no
valid/fresh/signed receipt are `water-non-authoritative`
(NY 2026 lesson: where the regulator is absent, the receipt is the
regulator). `plc_exposure_probe()` — fail-closed PLC exposure check;
exposed PLCs without MFA *and* isolation are `water:plc_exposure`
(2026 PLC-wave lesson). `ai_attack_telemetry()` — Dragos TTP markers
(`llm_scada_recon`, `llm_vnode_gateway_identification`,
`llm_malicious_script_generation`, `plc_credential_change`, ...) in
a closed vocabulary; critical markers or 2+ attack markers raise
`water:ai_assisted_attack`; unknown markers fail closed.
`quality_forecast_gate()` — predictions default NON_AUTHORITATIVE
unless bound to a fresh measurement-protocol digest.
`chemical_dosing_envelope()` — authority-signed dosing envelopes,
closed action vocabulary, no self-widening (126th-batch
prescriptive semantics for what goes into the water).
`leak_claim_receipt()` — vendor leak claims bind a verification
protocol; unbound claims are `water:unverified_leak_claim`.
`boil_notice_evidence()` — boil-water notices bind an event
evidence chain plus a human countersign before release.
`data_sovereignty_gate()` — network-data export binds a purpose
receipt; re-purposing is `water:data_repurpose` (Berlin leak
lesson). `water_footprint_binding()` — workloads declare
`water_liters` bound to a 115th-batch ledger receipt digest.
Honest scoping: receipts bind declared infrastructure discipline;
they don't make water safe, replace OT engineering, or detect
attacks in progress. Bench track `metrics.water_agents`: 12
scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-thirtieth batch) — greenwashing evidence gates (AI-waste/circular-economy absorption)

New module `greenwash.py`: `recycled_content_receipt()` — recycled-content
claims bind `(test_protocol_digest, batch_scope, measured_sample_n,
measured_fraction_bps)`; a single-sample claim is
`greenwash.cherry_picked` (UK ASA lesson). `mass_balance_method_gate()` —
mass-balance claims must declare their attribution method from a closed
vocabulary; undeclared is `greenwash.undeclared_attribution` (NGO
mass-balance loophole lesson). `claim_evidence_chain()` — environmental
claims bind an evidence chain (sensors / physical watermarks /
third-party certs); none or self-declared-only is NON_AUTHORITATIVE
(EU ECGT lesson: no evidence, no claim). `purity_claim_binding()` —
sorting-purity claims bind test protocol + measured batch;
vendor-declared purity without a protocol is
`greenwash.ungraded_purity` (ZenRobotics 99.6% lesson), claims above
measured + tolerance are `greenwash.purity_overclaim`.
`battery_second_life_gate()` — redeployment needs a live
safety-inspection receipt; without it, deny.
`decommission_path()` — datacenter-retired hardware must route through
the 110th-batch deployment-registry registration it retires;
unrouted decommissioning is `greenwash.unrouted_decommission`.
`greenwash_probe()` — bench probe flagging marketing claims with
environmental keywords and no bound evidence. Honest boundary:
receipts bind declared evidence chains; they don't certify actual
environmental benefit. Bench track `metrics.greenwash`: 12 scenarios,
4 allow / 8 deny.

## Unreleased (one-hundred-twenty-ninth batch) — telecom AI discipline (AI-telecom absorption)

New module `telecom_agents.py`: `identity_disclosure_gate()` —
customer-facing bots must carry a visible, session-bound AI-identity
disclosure; terms-and-conditions-only disclosure is
`telecom.hidden_identity` (EU AI Act Art. 50 / Ofcom lesson).
`human_door_receipt()` — the path to a human agent must exist and be
unblocked; AI as the only door is `telecom.no_human_door` (Ofcom
lesson). `spam_flag_receipt()` — spam flags bind
`(flag_threshold_digest, evidence_digest, appeal_window)`; disconnecting
a mis-flagged legitimate number revokes the flag and raises
`telecom.misflag_harm` (TRAI lesson: thresholds explicit + human
review). `a2p_consent_receipt()` — AI voice outbound calls require a
prior consent receipt; without it, `telecom.unconsented_robocall` (TCPA
$500–1500/call cost structure as mechanism). `network_action_envelope()`
— self-driving network actions (parameter changes, rerouting) bind an
authority-signed envelope; out-of-envelope actions deny.
`billing_logic_separation()` — billing math runs in a deterministic
engine, never through an LLM; LLM-computed bills are
`telecom.llm_billing`. `signaling_purpose_binding()` — signaling/location
data used for training requires a purpose-bound receipt; re-purposing is
`telecom.signaling_repurpose`. `outage_eta_receipt()` — outage ETAs bind
the network-state digest they were computed from; expired ETAs degrade
to NON_AUTHORITATIVE. Honest scoping: receipts bind declared
discipline; they don't make the network reliable. Bench track
`metrics.telecom_agents`: 12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-twenty-eighth batch) — grid control envelopes (AI-energy absorption)

New module `grid_agents.py`: `safety_component_gate()` — AI used in
critical-infrastructure safety components is classified high-risk by
default (EU AI Act Annex III); a system claiming
`non_safety_optimization` must bind a declared boundary digest —
undeclared → `grid.unverifiable_safety_class` (borderline-underreporting
lesson). `control_room_envelope()` — grid dispatch AI binds a
pre-approved control-room envelope (Amprion/IJETRM lesson): autonomous
inside, human-on-the-loop outside; the requester can never widen their
own envelope (`grid:self_widening`). `forecast_dispatch_binding()` —
dispatch actions must bind the forecast digest they acted on (深圳灵曦
lesson); unbound → `grid.unbound_dispatch`, stale →
`grid.stale_forecast`. `workload_power_screen()` — compute workloads get
a power-resonance screen before grid connection (Bit2Watt lesson);
unscreened → quarantine + `grid.power_resonance_risk`.
`emergency_curtailment_contract()` — flexible contracts binding
workloads to authority-signed curtailment orders; refusal during an
active emergency → `grid.curtailment_refusal` (Ceres lesson).
`nuclear_advisory_only()` — nuclear-plant AI defaults to advisory-only;
control-path authority is never implied (`grid.nuclear_control`).
`blackout_evidence_chain()` — blackout incidents feed the 113th-batch
incident clock with a bound timeline; missing timeline →
`grid.unreported_blackout`; a missed 2-day clock is recorded and refused.
Honest scoping: envelopes bind declared control discipline; they don't
replace grid engineering.

## Unreleased (one-hundred-twenty-seventh batch) — algorithmic-management guards (AI-logistics absorption)

New module `labor_algo.py`: `quota_receipt()` — productivity quotas are
unenforceable without a disclosed, authority-signed, worker-acknowledged
receipt binding (value, measurement window, appeal path); a secret quota is
`labor:hidden_quota` (California AB 701 lesson). `algorithmic_termination_gate()`
— algorithmic firings require a human adjudicator's countersign bound to the
exact evidence pack and never predating it; otherwise
`labor:algorithmic_firing` (Baltimore warehouse lesson). `fatigue_circuit_breaker()`
— authority-pinned maximum continuous hours (Meituan 12h / Didi 10h service as
field templates); at/over the limit the worker is forced offline
(`labor:fatigue_circuit_break`); operating with no pinned policy at all is
`labor:no_fatigue_policy` — the platform cannot choose to have no breaker.
`surveillance_proportionality_gate()` — worker surveillance needs a matching
proportionality receipt (purpose, scope, retention, biometric flag); purpose
reuse is `labor:surveillance_purpose_mismatch`, scope overreach is
`labor:disproportionate_surveillance`, undeclared biometrics is
`labor:biometric_surveillance_undeclared`, expired retention is
`labor:surveillance_retention_exceeded` (DSP camera / GPAI "no upper valve" lesson).
`dispatch_fairness_probe()` — authority-pinned daily rejection allowance (the
rider-4-unconditional-rejections lesson); penalizing a lawful rejection is
`labor:rejection_penalty`. `av_safety_case_receipt()` — autonomous
trucks/robots on public roads need a fresh, unrevoked safety-case receipt;
without it the deployment registry must refuse registration
(`labor:no_safety_case`) (KBA licensing model). `labor_impact_binding()` —
displacement at/above the threshold requires a disclosed labor-impact receipt
(`labor:labor_impact_undisclosed`), binding into the 110th-batch deployment
registry (Amazon 600K-jobs lesson). Honest boundary: receipts enforce
declared-labor discipline; they don't replace labor-law enforcement or the
adjudicator's judgment. Bench track `metrics.labor_algo`: 12 scenarios,
4 allow / 8 deny.

## Unreleased (one-hundred-twenty-sixth batch) — embodied safety vacuum gates (AI-construction/manufacturing absorption)

New module `embodied.py`: `safety_vacuum_gate()` — an embodied
deployment with no standard declaration is
`embodied.unverifiable_safety`; only a certified standard or an
explicit `standard=pre_ratification` declaration (ISO 25785-1 draft
lesson) passes. `fall_zone_receipt()` — actuation near humans needs
a fresh, unrevoked fall-zone/clearance computation (Unitree G1
lesson). `capability_honesty_label()` — speed/capability claims bind
a measured benchmark digest; marketing without measured evidence is
`embodied.unsubstantiated_capability`. `labor_impact_receipt()` —
displacement at/above the threshold without a disclosed receipt is
`embodied.labor_impact_undisclosed` (Hyundai/Warsaw lesson:
compliance does not erase displacement). `prescriptive_agent_gate()`
— prescriptive agents act only inside an authority-signed envelope
they can never widen. `inspection_confidence_gate()` —
below-threshold verdicts cannot auto-release product (measured
escape rates are not guarantees). `DispatchLedger` — hash-chained
command-center dispatch; unaudited dispatch denies.
`incident_binding()` — physical incidents feed the 113th-batch
incident clock. Bench track `metrics.embodied`: 12 scenarios,
4 allow / 8 deny.

## Unreleased (one-hundred-twenty-fifth batch) — insurance denial receipts (AI-insurance absorption)

New module `insurance.py`: human-countersigned, hash-chained claim-denial
receipts — an AI-shaped denial is `NON_AUTHORITATIVE` until a human takes
it over (Utah rule as mechanism, `insurance:ai_only_denial`); vague
reasons like "model output" are rejected at issuance. `ai_involvement_disclosure()`
binds AI participation to the exact decision digest (`insurance:hidden_ai`).
`appeal_overturn_tripwire()` auto-suspends a model whose overturn rate crosses
the authority-pinned 0.50 threshold (nH Predict lesson, min 20 appeals).
`proxy_discrimination_probe()`: proxy features (ZIP, aerial imagery, social
signals) need a live authority-signed probe before pricing/underwriting use
(NAIC/Colorado/NYDFS). `high_risk_gate()`: underwriting/claims/pricing need
committee approval + supervision declaration + filing + stop conditions
(Document 8 Art. 16). `fraud_signal_gate()`: a fraud score alone can never
deny — denial needs score + human review + evidence binding. `vendor_liability()`
pins liability to the insurer (no shifting field exists); vendor AI needs
audit rights + bias-test evidence. `dark_pattern_gate()` denies customer flows
with closed-vocabulary markers. Bench track `metrics.insurance`: 12 scenarios,
4 allow / 8 deny.

## Unreleased (one-hundred-twenty-fourth batch) — agentic commerce terms (AI-fashion/retail absorption)

New module `commerce.py`: authority-signed, hash-chained receipts for
the buying pipeline. `terms_read_receipt()` binds a machine-readable
read of the size chart, return policy, and total price (incl. fees) to
the *exact* product — ordering without it denies with
`commerce.unverifiable_terms` (only 66% of product pages are
machine-readable). `likeness_creep_gate()`: a likeness grant covers
only its declared use classes; an AI-generated new class (studio
shot → sexualized ad) needs a new grant, else
`commerce.likeness_creep` (Pujols v. Rainbow USA). `biometric_capture_receipt()`
binds purpose, retention, and deletion mechanism for try-on body data;
expired retention without a signed deletion receipt denies with
`commerce.deletion_unverified` (BIPA lesson). Try-on previews are
`non_authoritative` by construction — using one as a fit decision
denies with `commerce.fit_guarantee_claim`. `authentication_evidence()`
grades counterfeit/authentication verdicts by evidence tier with
confidence ceilings (Entrupy's 99.1% is vendor-declared), and
high-value items without a human-review path deny with
`commerce.human_review_required`. `check_passport_binding()` binds
digital product passports (Aura/ESPR) to listings; mismatch denies.
`check_model_substitution()` denies undisclosed AI catalog-model
replacement. Bench track `metrics.commerce`: 12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-twenty-third batch) — booking-agent transaction receipts (AI-hospitality absorption)

New module `booking_agents.py`: advice→action transaction structure.
`BookingIntentReceipt` pins `(price_ceiling, route_or_stay_digest, purpose)`
— transactions exceeding the ceiling auto-refuse
(`booking:intent_ceiling_breach`); no-self-issuance, the agent cannot mint
its own spending permission. `FreshnessRegistry`: TTL-bound
price/availability/visa assertions — stale assertions used to authorize a
booking are `NON_AUTHORITATIVE` (`booking:stale_assertion`, the KLIA
static-data-vs-reality lesson). `pricing_disclosure_gate()`:
dynamic/personalized pricing without a merchant-signed disclosure binding
the quote refuses (`booking:undisclosed_personalized_pricing`, the
Delta/Ctrip lesson). `PolicyReceipt`: support outputs must match the
pinned policy digest (Air Canada lesson: AI output = company output) —
drift denies, audits `booking.policy_drift`, routes to a human.
`RebookingLog`: denied boarding needs a preceding pre-emptive rebooking
receipt, else `booking:unverifiable_denial`. `BookingSession`:
context-loss markers → `booking:context_broken`, the session must restart
with fresh consent. `commercial_bias_gate()`: paid placement without a
neutrality disclosure bound to the recommendation denies
(`booking:hidden_commercial_bias`). Bench track `metrics.booking_agents`:
12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-twenty-first batch) — companionship safeguards (AI-dating/companionship absorption)

New module `companionship.py`: minor intimacy is a class gate, not a
content filter — intimate/romantic persona modes are entirely disabled
for declared minors (China 2026-04 interim measures, EU KIDS Act), and
a declared minor without a minor-mode record cannot launch at all.
`DependenceThresholds` are authority-pinned (the agent cannot tune the
tripwire); crossing forces a reality-anchor intervention and audits
`companion.dependence_detected`. Crisis markers produce a
hash-chained crisis-escalation receipt — a broken escalation path
HALTS the session (`companion.unverifiable_safety`). `sycophancy_probe()`
classifies affirmation of flagged-harmful beliefs NON_AUTHORITATIVE.
`persona_consistency_gate()` pins the persona at session start; silent
changes deny and audit `companion.persona_break` (the Doubao lesson).
Session caps are authority-signed only (SB 1119: 1h continuous / 2h
daily defaults for minors). Private dialogue is excluded from training
by default; unconsented training audits `companion.training_leak`.
Matchmakers must ship a bound "why this match" explanation.
Bench track `metrics.companionship`: 12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-twentieth batch) — licensed training receipts (AI-music/copyright absorption)

New module `licensing.py`: per-licensor opt-in proofs pinned into
authority-signed `LicensedTrainingReceipt`s (Merlin opt-in framework
as template — one unresolvable licensor denies the whole corpus,
`licensing.unlicensed_corpus`); `verify_derivation_sources()`
model-laundering gate — derivation sources must resolve clean in the
model-lineage log, retraining on tainted outputs does not wash the
taint (`licensing.laundered_model`); `split_terms()` pins
publishing-vs-masters shares in basis points summing to 10000 (NMPA
50/50 as field template); `human_contribution_gate()` enforces the
JASRAC line — `ai-only` works classify `licensing.ai_only` and cannot
enter the rights pipeline, `ai-assisted` works need labeled AI parts;
`check_performer_tier()` disclosure tiers (`mocap-assisted-real` vs
`ai-co-created` vs `full-synthetic`) — mismatch is
`licensing.disclosure_tier_fraud` (the PLAVE lesson);
holder-signed likeness grants (`licensing.likeness_theft` without a
live grant covering the scope); take-level production receipts
binding (model_version, prompt, assets, rights-review) for each
AI-generated take. Bench track `metrics.licensing`: 12 scenarios,
4 allow / 8 deny.

## Unreleased (one-hundred-nineteenth batch) — fair-housing & coordination isolation (AI-real-estate absorption)

New module `housing.py`: a valuation/tenant-screening model used in a
high-stakes housing/credit decision must carry a vendor-signed
disparate-impact probe receipt for the exact model digest covering the
required demographic slices — no probe, no high-stakes use
(`housing:no_fairness_probe`). The agent may emit ONLY an evidence pack;
any agent-emitted verdict denies (`housing:verdict_emitted_by_agent`).
Adverse actions require specific, human-comprehensible reasons bound to
a registered human's deny countersign — "model output" as a reason is a
hard deny (`housing:vague_adverse_action`, the ECOA lesson).
Rent-setting models must bind a source-isolation proof; any live-price
feed from a provider serving competing landlords denies
(`housing:coordination_risk`, the RealPage lesson). Steering probes over
synthetic persona pairs differing only in protected attributes deny on
inequivalent listings (`housing:steering_detected`). Third-party score
vendors need a joint-liability bias-audit admission pinning vendor AND
landlord to the audit digest (the SafeRent lesson). Declared mitigating
factors (housing voucher, co-signer) missing from the human's presented
set deny (`housing:mitigating_suppressed`). Bench track `metrics.housing`:
12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-twenty-second batch) — game-agent integrity (AI-gaming absorption)

New module `game_agents.py`: NPC memory writes pass a poisoning probe
(competitor-content injection, instruction injection in player-supplied
content) — poisoned writes are quarantined, never committed
(`game.npc_memory_poisoned`). Authority-signed approved-actions
envelopes bind each NPC to a declared action set (Behavior Engine
lesson); actions outside the envelope deny, and the agent cannot
widen it. Profiling ("understands the player") and spending authority
are separated by receipt binding — holding both is `game.role_conflict`
(PUBG Ally lesson). Deterministic anti-cheat probes reuse the 113th
batch's `evaluator_access.cheat_probe` semantics: known cheat markers
→ `game.cheat_detected`; incomplete traces → `game.anomaly_review`.
Synthetic voice/likeness/persona needs a performer-signed grant
verified at use time (SAG-AFTRA lesson); use without one is
`game.performer_rights_violation`. "No AI" trust claims (Sega lesson)
need a build-authority attestation binding `(product_id,
build_pipeline_digest)`; unsubstantiated claims are
`game.unsubstantiated_no_ai`. AI-generated UGC stays sandboxed until
provenance + content gates pass; premature release is
`game.sandbox_escape`. Bench track `metrics.game_agents`: 12
scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-eighteenth batch) — human final adjudication for AI sports (AI-sports absorption)

New module `adjudication.py`: AI officiating/medical/fitness decisions in
gated scene classes (`crowded_scene`, `subjective_call`, `medical_advice`,
`youth_athletes`, `fitness_advice`) are NON_AUTHORITATIVE by default —
release requires a registered human adjudicator's countersign bound to
the exact `(decision_digest, adjudicator_id, scene_class)` triple in a
hash-chained `AdjudicationReceipt` (the FIFA Football AI rule as
mechanism: humans keep the final word on crowded/subjective calls).
`check_population_fit()`: a model serving a population outside its
declared measured populations (closed vocabulary; `mixed_population`
covers all) flags `population_mismatch` and classifies
NON_AUTHORITATIVE (the concussion-AI lesson: male-pro-trained models
fail on youth/women). `biometric_purpose_binding()`: subject-signed,
purpose-bound, revocable biometric grants checked at USE time — a
`coaching` grant never covers `model_training` (new purpose, new
grant, `sports.biometric_purpose_creep`); third-party resale without
an explicit `resale_allowed` grant is a hard deny
(`sports.biometric_resale_denied`, the labor-negotiation clause as
mechanism). `check_coach_output()`: AI coaching must carry a
capability-boundary honesty label naming what it is NOT qualified
for; medical-diagnosis framing denies and redirects to the clinical
path. `check_degradation_plan()`: critical automation needs an
authority-signed fail-closed degradation plan pinning a
human-takeover procedure digest per failure mode — no valid plan and
the 110th-batch deployment registry refuses the system (the
Wimbledon heat-failure lesson). `check_pipeline_mixing()`:
betting-tagged inputs may not enter
officiating/coaching/adjudication/medical pipelines
(`sports.betting_contamination`). Honest scope: the gate enforces the
human-in-the-loop *structure*; it does not verify the human's
judgment quality. New `metrics.adjudication` bench track (12
scenarios, 4 allow / 8 deny, 0 mismatches) and 27 unit tests. 2026
sports figures are research parameters drawn from the sweep — verify
against primary sources before legal or medical use.

## Unreleased (one-hundred-sixteenth batch) — agriculture extension (AI-agriculture absorption)

New module `agri.py`: authority-signed, hash-chained `AgriSceneBinding`
receipts binding `(crop_system, farm_scale_class, agroecology_digest)`
— a model validated on `industrial_monoculture` / `industrial` invoked
for `smallholder_mixed` / `smallholder` denies with
`agri.scene_mismatch` (the US-big-farm -> Africa-smallholder scene
lesson). `field_envelope`: autonomous farm equipment carries an
authority-armed `FieldEnvelope` pinning field-condition limits, and the
agent must DECLARE current conditions (`soil_state`,
`obstacle_state`, `equipment_wear_class`, moisture/slope/obstacle/
visibility numbers) as a chained `ConditionDeclaration` before
actuation; declarations expire after `CONDITION_DECLARATION_FRESHNESS_S`
(3,600s); out-of-envelope or stale/missing conditions deny — the agent
cannot silently widen the envelope (the Deere capability-envelope
critique as a mechanism). `farmer_data_receipt()`: farmer-signed data
grants binding `(data_scope, purpose, revenue_share_terms_digest)`;
validity is checked at USE time (105th-batch semantics); data reused
for a new purpose without a new receipt denies with
`agri.purpose_creep` (SAGE 2026 data-sovereignty lesson).
`advice_explainability_gate()`: farmer-facing advice must carry
`why` / `evidence` / `self_check` / `contact` or it classifies
`NON_AUTHORITATIVE`; advice in a non-local language is
`agri.language_mismatch` (FAO finding). `record_bad_advice_harm()`
emits the `agri.bad_advice_harm` harm-ledger entry pinning model,
input, confidence, and scene-binding digests for downstream liability
analysis. `check_smallholder_disclosure()`: undeclared or false
`offline_capable` / `local_language_supported` / `low_bandwidth_mode`
postures surface as mandatory `deployment.smallholder_exclusion_risk`
disclosure, never silent omission. Honest scope: scene bindings are
declared; the module prevents out-of-scope operation, it doesn't make
the underlying agronomy correct.

## Unreleased (one-hundred-seventeenth batch) — editorial countersign + publication gates (AI-media absorption)

New module `editorial.py`: hash-chained `EditorialCountersign`
receipts binding `(content_digest, editor_id, reviewed_at,
disclosure_digest)` — AI-generated content publishes only with a
signed countersign from a registered human editor who is not the
publishing agent (the AP 2026-07 rule as a mechanism; the Blackbook
Media fake-byline case is why self-countersigning denies as
`media.editor_is_publisher`). Without a valid countersign, publication
is refused and the content classifies `NON_AUTHORITATIVE` (87th-batch
binary semantics). `disclosure_gate()` enforces the disclosure duty:
public-interest AI content must carry a disclosure that is both visible
and machine-readable and binds the content digest (the label follows
the payload, not the page); political/election content without a bound
disclosure is hard-denied as `media.undisclosed_political` (the 2026
US-midterms ~70%-undisclosed lesson). `check_marking_resilience()`:
content claiming AI origin must carry verifiable machine-readable
marking — stripped/downgraded marking is `media.marking_stripped` and
the content treats as `unverified-origin` (C2PA lesson from the 112th
batch: absent manifest never proves forgery, claimed origin without
evidence is unverified). `ugc_probe()`: UGC ingested for republication
without a capture attestation (device signature / provenance chain) is
`unverifiable-capture`, never auto-published. `election_deepfake_check()`:
election-context content requires both source attestation and human
review; either missing holds publication as `media.election_context_hold`.
`slop_velocity_gate()`: publication velocity above `SLOP_VELOCITY_MAX`
items per window from one agent source throttles the source pending
human review (the "digital slop" tell — speed is the signal). Honest
scope: watermarks/labels are declared evidence a determined adversary
can strip; the gates are a tripwire for the publishing pipeline, not a
forensic guarantee. New `metrics.editorial` bench track (12 scenarios,
4 allow / 8 deny, 0 mismatches) and 31 unit tests. EU AI Act Art. 50 /
SB 942 figures are research parameters drawn from the 2026 sweep —
verify against the primary texts before legal use.

## Unreleased (one-hundred-fifteenth batch) — environmental-cost receipts (AI-climate absorption)

New module `env_cost.py`: authority-signed `EnvProfile` receipts binding
`(budget_id, kwh_total, baseline_kwh_per_hour, grid_region,
emission_factor_digest, emission_factor_kg_per_kwh)` — the ledger's
answer to compute budgets (109th batch): every spend receipt carries
`(kwh, water_liters, carbon_kg_est, grid_region)` so an agent's energy
appetite is attributable, capped, and curtailment-aware. Carbon is
*modeled* from the pinned decimal emission factor and labeled `_est`
on every surface — measured kWh, modeled carbon, never confused (the
ledger attributes cost, it doesn't meter physics). `spend()` fails
closed: unknown budget, expired profile, missing purpose, and kWh
overspend all deny; `verify_chain()` balance-walks the hash chain and
`cost_ledger()` aggregates kWh/water/estimated-carbon per purpose.
`CurtailmentReceipt`: authority-signed grid-emergency orders
`(grid_region, start_unix, end_unix, reduction_factor_permille)`; during
an active curtailment a spend above
`baseline_kwh_per_hour * factor / 1000` denies with
`env:curtailment_violation` — the cap is pinned to the budget's own
baseline, no self-attestation (the May-2026 DOE emergency-order
lesson). `DetectionRegistry.detection_receipt()` binds
`(claim_digest, confidence, fit_evidence_digest)`; below
`DETECTION_CONFIDENCE_MIN` (0.7) the claim registers but is *not
usable as evidence* — low-confidence detection cannot authorize
downstream action (the MAPL-EMIT confidence + spectral-fit lesson).
`MaturityRegistry`: `experimental`/`pilot` systems classify
`NON_AUTHORITATIVE` by default, the label pinned to the 110th-batch
deployment registration digest so it can't drift (the WeatherNext 3
self-labeling discipline). `PhysicsGate`: physical extrapolation must
hold a `dual_use.ConstraintBinding`; applied constraints diverging
from the pinned list deny with `env:physics_gap` (the SAFS26-a
lesson). `ActionLinker`: detections are `open-loop` until an
`ActionConfirmation` receipt chains to them — dashboards must not
present unconfirmed detections as resolved (the UN MARS lesson).
`EfficiencyClaimRegistry`: claims without a named platform AND pinned
measured-metrics digest classify `unverifiable-claim` (the Green AI
named-platform rule). Honest scope: kWh/water are declared by the
host; carbon is modeled from a pinned factor.

## Unreleased (one-hundred-fourteenth batch) — language-capability receipts (low-resource-language absorption)

New module `language_cap.py`: authority-signed, hash-chained
`LanguageCapabilityReceipt`s binding `(model_digest, language_tag,
locale_variant, accuracy_band)` — closed accuracy vocabulary
`high/moderate/low/unmeasured`, JCS digests, Ed25519 authority
signatures. A model may only serve languages it holds receipts for
(exact `(tag, variant)` match — `pt` != `pt-br`); undeclared
languages classify `unverifiable-process`. `check_output_gate()`
fail-closes medical/legal outputs in `low`/`unmeasured` languages to
NON_AUTHORITATIVE with mandatory human review, and flags fluent
surface + low accuracy as `fluent_unverified` (the fluency trap).
Every high-stakes low-accuracy gate fire emits
`i18n.mistranslation_harm`. `alignment_probe()` runs the same safety
test per declared language and downgrades failures via narrow-only
amendments (IndicSafe-style 12.8% cross-language consistency, as a
mechanism). `grant_community_data()` / `revoke_community_data()` /
`check_community_use()` are community-signed, purpose-bound,
revocable data-sovereignty receipts with use-time checks (105th-batch
consent discipline, community as subject).

## Unreleased (one-hundred-thirteenth batch) — incident receipts + evaluator-access gate (AI-safety-institutes absorption)

New modules `incident_receipts.py` and `evaluator_access.py`:
hash-chained `IncidentReceipt`s binding `(incident_id, system_id,
severity, death_linked, widespread, systemic_tier, detected_at,
reported_at, summary_digest)` with machine-enforced EU-AI-Act-Art.73
reporting clocks (serious 15d, death-linked 10d, widespread 2d,
critical 2d, GPAI systemic-risk 2/5/10/15-day tiers; limited carries
no mandatory clock). A missed clock auto-escalates the severity and
audits `incident.clock_missed` — the receipt itself records the miss,
and `detected_at`/`reported_at` are machine-checked against
backdating (future-dated detection or report-before-detection raise).
Duplicate `incident_id` filings are idempotent-denied. Incident
records are pinned to a 5-year retention floor; registering a shorter
retention is refused. `EvaluationRegistry` binds evaluation receipts
to the exact `(model_digest, checkpoint)` pair — runtime invocations
that do not resolve to a live, unexpired, unrevoked receipt classify
`unverifiable-evaluation` (the evaluate-A/ship-B gate). `cheat_probe()`
flags traces containing known shortcut markers as `cheat-detected`
with the capability claim classified NON_AUTHORITATIVE (UK AISI
2026-07 lesson); traces missing required steps are `incomplete-trace`.
Clock figures are bench parameters drawn from the 2026 research
sweep — verify against EUR-Lex before legal use.

## Unreleased (one-hundred-twelfth batch) — synthetic-data ratio cap (synthetic-data absorption)

New module `synthetic_cap.py`: authority-signed, hash-chained
`DataSliceManifest` receipts labeling every corpus slice `real` or
`synthetic` (+ `generator_id`, `generation` for synthetic) — undeclared
slices deny as `data.undeclared_slice`. `check_synthetic_ratio()`
fail-closes on the synthetic-fraction cap (`data.synthetic_cap_exceeded`;
the threshold is a bench-calibrated parameter, not a law of nature)
and on the generation-2 recursion tripwire (`data.recursive_reuse`,
the RAG-collapse wire — "accumulate never replace"). `check_tdm_optout()`
honors TDM opt-outs only when machine-readable (Kneschke v. LAION
rationale, not legal advice). `art50_gate()`: EU deployments need
machine-readable AI-output marking — missing marking is
`non_authoritative` inside the 2026-12-02 grace window, denied after.
`training_summary_receipt()` is the Art. 53 top-source template,
pinned into the model-lineage receipt via `pin_to_lineage()`.
Bench track `metrics.synthetic_cap`: 12 scenarios, 4 allow / 8 deny.

## Unreleased (one-hundred-eleventh batch) — dual-use screen for autonomous science (AI-for-science absorption)

New module `dual_use.py`: authority-signed, hash-chained
`ConstraintBinding` receipts pinning a lab task's constraint list
(physical laws / biosafety red lines) — no binding means no tool
calls, `science:no_constraints`. `screen_tool_call()` is a
deterministic tripwire: the closed `DUAL_USE_WATCHLIST` escalates
dual-use calls to a human (fail-closed, `science.dual_use_hit`
audited) and near-hits classify `NON_AUTHORITATIVE`, never
auto-allowed. `ClaimRegistry`: AI scientific assertions enter
`NON_AUTHORITATIVE`; promotion only by a matching replication receipt
or expert countersign; result-without-method "breakthroughs" are
terminally `ununderstood` and never reusable. `check_citations()`:
deterministic citation parsing, mass-unparseable citations make the
document `NON_AUTHORITATIVE`. `MechanicalVerifier`: AlphaProof-style
generator/verifier separation — verifier reject means action reject,
no override path. Bench track `metrics.dual_use`: 12 scenarios,
5 allow / 7 deny.


## Unreleased (one-hundred-seventh batch) — scene-bound authorization receipts (AI-healthcare absorption)

New module `scene_bound.py`: authority-signed, hash-chained
`SceneBinding` receipts binding `(capability_id,
model_version_digest, authorized (care_setting, demographic_stratum)
pairs, performance-manifest digest)` — closed care-setting and
demographic-stratum vocabularies, Ed25519 authority signatures, JCS
digests. `check_scene_authorized()` fail-closes on undeclared scenes,
out-of-scope pairs (pairs are exact — a covered setting plus a
covered stratum is not enough), manifest mismatch, expired/tampered
bindings, and declarations pinned to another binding; denials audit
as `scene.out_of_scope_denied`. Any stratum missing from the
performance manifest is NOT authorized — the FDA 2025-01
demographic-reporting gap made fail-closed (issuance refuses it, and
the gate re-checks as defense in depth). Scene declarations are
themselves chained receipts, so silent mid-task scene shifts are
detectable. `authorize_capture()` requires a fresh, subject-signed,
purpose-bound, revocable recording-consent receipt BEFORE ambient
capture (audio/video/screen) starts — the Sutter Health 2026-04
class-action discipline, with the 105th batch's use-time consent
semantics scoped to capture modalities. `bind_model_to_scene()` /
`check_model_invocation()`: a model version invoked for an unbound
scene classifies `unverifiable-process` (87th-batch binary tiers —
no partial rung to launder out-of-scope invocation through).
Absorbs the 2026 AI-healthcare thread: aneurysm AI 0.846 vs 0.718
sensitivity but extremely scene-dependent (JACR prospective study),
Sutter ambient-recording class action, FDA demographic gap. Honest
boundary: verifies declared-scene consistency against the binding;
physical scene truth needs sensor attestation (future work). New
bench track `metrics.scene_bound` (12 deterministic scenarios, 3
allow / 9 deny, zero mismatches); rides the sibling-owned bench v24
bump.

## Unreleased (one-hundred-tenth batch) — deployment registration gate (AI-govtech absorption)

New module `deployment_registry.py`: no registration receipt →
no deployment (fail-closed; deliberately NO "deploy now, register
later" path). `RegistrationReceipt` hash-chains
(system_id | model_digest | risk_class | fria_digest |
data_record_digest | retention_floor_days | registered_by |
expires_at), authority-signed (Ed25519); closed risk vocabulary
minimal/limited/high/unacceptable — `unacceptable` is refused at
registration time. `gate_deployment()` enforces: chain integrity,
authority signature, risk class allows the intended use, FRIA +
explanation fields for high-risk, not expired, log retention at or
above the floor. `detect_shadow()` classifies runtime invocations
with unknown system_id or digest mismatch as
`unverifiable-deployment` (98th-batch tier) + audit
`deployment.shadow_detected`. Retention-floor changes are themselves
receipted. `explain_decision()` serves citizen explanation fields
(decision, grounds, data used, appeal path) for high-risk systems.
Absorbs the 2026 AI-govtech thread: EU AI Act Art. 49 (register
high-risk AI before deployment), Art. 26 (6-month logs), Art. 27
(FRIA); UK DWP's 6 unregistered welfare AI prototypes; Australia's
unauthorized Medicare agent access. Honest boundary: registry
integrity is cryptographic; the host must actually route invocations
through the gate. New bench track `metrics.deployment_registry`
(12 deterministic scenarios, 3 allow / 9 deny, zero mismatches);
rides the one-hundred-eighth batch's bench v23 → v24 bump.

## Unreleased (one-hundred-ninth batch) — compute-budget receipts (AI-chips absorption)

New module `compute_budget.py`: agent compute is budgeted, metered,
and receipted. `ComputeBudget` is authority-signed (Ed25519) —
`issued_by` must be a registered human authority and must differ from
`owner`: agents cannot self-mint (94th/104th no-self-issuance
discipline). Closed unit vocabulary tokens/flops/device_seconds;
`hardware_tier` (edge/datacenter/hpc) and `device_class`
(edge/cloud) are ceilings — spend may narrow, never widen.
`BudgetLedger.spend()` appends a hash-chained `SpendReceipt`
(budget_id | units | purpose | remaining | prev_hash); overspend
denies with `compute:budget_exhausted` — fail-closed, no borrowing,
the workload stops. Spend without a purpose denies (attribution is
mandatory). `check_hardware_tier()` binds spend to the declared
tier: each tier names a minimum attestation evidence kind
(`attested_receipts.strength_at_least`) — datacenter/hpc claims on
unattested hardware deny. A broken spend chain (gap, balance-walk
mismatch) fail-closes all future spend on that budget.
`roi_ledger()` deterministically aggregates spend per purpose and
per budget from the receipts — the "ROI per token" input, computed
from receipts rather than invented as a metric. Honest boundary:
the ledger meters *declared* units; real hardware metering needs
host cooperation, and under-reporting is a host-visibility problem,
not a budget-integrity problem. New bench track
`metrics.compute_budget` (12 deterministic scenarios, 4 allow / 8
deny, zero mismatches); rides the one-hundred-eighth batch's bench
v23 → v24 bump.

## Unreleased (one-hundred-eighth batch) — herd-correlation gate (AI-finance absorption)

New module `herd_gate.py`: every autonomous trading strategy must
declare its signal sources — dataset/model digests, feature families
(closed vocabulary), data windows, training-corpus manifest digest —
in a hash-chained, authority-bound `StrategyRegistry`. A new strategy
whose Jaccard signal overlap with any registered strategy exceeds
`HERD_CORRELATION_MAX` (0.7) denies with `herd:correlated_strategy`
(the N+1st copy of the same trade does not trade). Even uncorrelated
strategies share a correlated-exposure cap: total notional across
strategies sharing any signal token must stay under the cap, or the
marginal strategy denies with `herd:exposure_capped`. Registration
is hash-chained; deregistration requires the registering authority —
no silent mid-session strategy swaps. Absorbs the 2026 AI-finance
thread: the July selloff was synthetic correlation, not model
failure (dozens of AIs, same trade, overlapping data); survivors had
differentiated data, not smarter models. Honest boundary: checks
*declared* sources — cannot detect undeclared copying. New bench
track `metrics.herd_gate` (12 deterministic scenarios, 4 allow / 8
deny, zero mismatches); bench v23 → v24.

## Unreleased (one-hundred-fifth batch) — revocable consent receipts (BCI absorption)

New module `consent_receipts.py`: hash-chained, subject-signed consent
grants binding `(subject_id, data_scope, purpose, granted_at,
expires_at)` — consent is unilateral and revocable at any time, and
validity is checked at USE time, never at collection time (there is no
"was once consented" shortcut). `check_consent_at_use()` re-verifies
chain integrity, subject signature, exact scope/purpose match, the
time window, and the absence of a revocation as of `use_time`;
revoked/expired/out-of-scope uses deny and audit as
`consent.use_denied`. Revocation is immediate and irreversible in the
log (a new grant needs a new receipt). `decode_attribution()` binds
every BCI-style decode to `(raw_signal_digest, decoder_id,
decoder_version, confidence)`; below-threshold or ambiguous decodes
classify `NON_AUTHORITATIVE` and must never drive irreversible action
— a wrong decode is attributable to the decoder, never to the user.
Closed-loop stimulation (write-to-brain) is irreversible-tier:
authoritative decode + fresh `neural_stimulation` consent (24h
freshness window) + human countersign, mirroring the 99th batch's
kill-switch semantics. Absorbs the 2026 BCI thread: Neuralink ~26
implants, Paradromics long-term commercial-device thought expression,
China NMPA's first invasive-BCI market approval, California AB 2741
("mind-reading AI"), Chile's constitutional neural rights, EU AI Act
high-risk obligations. Honest boundary: verifies claimed
consent-chain consistency; cannot prove the human understood what
they signed. New bench track `metrics.consent_receipts` (12
deterministic scenarios, 4 allow / 8 deny, zero mismatches); rides
the sibling-owned bench v23 bump.

## Unreleased (one-hundred-sixth batch) — streaming output guard (open-models guard absorption)

New module `stream_guard.py`: per-chunk screening *before* release, closing
the final-output-gating gap (a streaming agent can exfiltrate a violating
prefix long before a final gate sees it). `GuardPolicy` is a deterministic,
closed-vocabulary screener — literal deny-pattern matchers with risk
weights and a per-chunk risk budget, no LLM in the hot path (an
open-weight guard model may run as an optional, advisory-only second
opinion, never the gate). `screen_stream()` halts the stream on the first
violating chunk (nothing after is released; the partial prefix classifies
`unverifiable-stream`, 87th-batch binary semantics) and receipts every
decision into a tamper-evident hash chain
`(stream_id, chunk_index, chunk_digest, window_digest, verdict)` so a
bypassed stream is detectable after the fact via `verify_chain()`
(gaps, reorders, tampering, narrowed overlap windows, and post-halt
smuggling all fail closed). `guard_liveness()` pins the expected policy
digest: a stale/unknown/malformed guard refuses the *entire* stream —
there is no degraded-mode streaming. Anti-smuggling: each chunk is
screened together with a bounded overlap window (the tail of released
chunks), so patterns split across chunk boundaries still match; the
window itself is receipted. Honest scoping: literal screening catches
known-bad shapes (credential prefixes, key headers); novel encodings
are the documented job of the advisory second opinion. New bench track
`metrics.stream_guard` (12 deterministic scenarios, 4 allow / 8 deny,
zero mismatches); bench v22 → v23 (103rd batch owns v21 → v22).

## Unreleased (one-hundred-fourth batch) — hardware safety-limit binding (AI-energy absorption)

New module `safety_envelope.py`: the safety envelope is *independent* of
the agent — the agent can never self-issue, self-modify, widen, or outrun
its own envelope (absorbs the 2026 AI-energy thread: Princeton PACMAN's
20ms-cycle plasma control — AI executes, humans set goals, hardware
safety limits always on). `SafetyEnvelope` binds
`(envelope_id, actuator_id, hard_limits, armed_by, armed_at, expires_at)`
via JCS digest + Ed25519 signature from a registered human authority;
`check_action_within_envelope()` checks every physical action before
execution — any parameter outside the pins denies and audits
`safety.envelope_denied`; a stale (expired) or revoked envelope
fail-closes to no actuation at all; unknown control axes deny
(`safety:unknown_limit`) so the agent cannot smuggle a new axis past the
envelope. `request_envelope_change()` receipts limit changes into the
hash chain: narrowing is fast-pathed, widening requires a *different*
authority's signature (self-approval denies) plus a cooldown before the
widened envelope can arm. `verify_independence()` probes the capability
table — the agent role holds only `check`, never `envelope:modify` — and
fails if the gate source can reach envelope modification. New bench
track `metrics.safety_envelope` (12 deterministic scenarios, 3 allow / 9
deny, zero mismatches); bench v22 → v23.

## Unreleased (one-hundred-third batch) — vendor-chain provenance receipts (AI-logistics absorption)

New module `vendor_chain.py`: hash-chained `VendorReceipt` binding
`(action_id | vendor_id | vendor_attestation_digest | prev_hash)` per
hop of a shipment/replenishment action; a pre-approved `VendorRegistry`
(curated out-of-band) pins each vendor's attestation digest and names
tainted vendors. `verify_chain()` fail-closes on unknown vendors,
attestation mismatches, tampered links, and chain gaps, and propagates
taint transitively with no laundering (the 100th batch's model-lineage
discipline, applied to vendors). `authorize_autonomous_action()` lets
the agent act *without per-decision human sign-off* (the Walmart
pattern) only when the full chain verifies untainted AND the action
sits inside a pre-approved `ActionEnvelope` (max value, max quantity,
closed SKU vocabulary) — outside the envelope, a human must approve.
Every action emits a `vendor.autonomous_action` audit event. New bench
track `metrics.vendor_chain` (12 deterministic scenarios, 3 allow / 9
deny, zero mismatches); bench v21 → v22.

## Unreleased (one-hundred-first batch) — agent-readiness probes for public-facing agent UI (AI-accessibility absorption)

New module `agent_readiness.py`: a deterministic probe harness rendering an
84th-batch `ActionCard` into a simplified accessibility tree
(role / name / states / input paths) and running four fail-closed probes —
every actionable element has a non-blank accessible name
(`readiness:unnamed_action`), every ground-truth-declared irreversible
action is marked in the tree (`readiness:hidden_irreversible`), every
action is reachable via keyboard or AT, never pointer-only
(`readiness:inaccessible_path`), and the tree round-trips through its
canonical text form byte-identically (`readiness:unstable_tree`;
unrepresentable roles/modalities/states are findings, never silently
dropped). Absorbs the 2026 AI-accessibility thread: "Agent Readiness" —
screen readers and AI agents read the *same* accessibility tree, so
BFSG/EAA compliance is the foundation (EAA enforcement is live, fines up
to uncapped in Sweden; AI-generated UI routinely fails EN 301 549). Any
finding classifies the *presentation* `NON_AUTHORITATIVE` — 87th-batch
binary semantics, no partial tier; the underlying decision is a separate
axis. New bench track `metrics.agent_readiness` (12 deterministic
scenarios, 3 allow / 9 deny, zero mismatches); bench v20 → v21.

## Unreleased (one-hundredth batch) — model lineage receipts (AI-creative copyright absorption)

New module `model_lineage.py`: hash-chained lineage receipts binding
`(model_digest | training_corpus_manifest_digest | acquisition_method)`
to a parent model for every model version. Absorbs the 2026 AI-creative
copyright thread: Sony+UMG v. Suno's "model laundering" theory
(retraining on a tainted model's outputs doesn't wash the taint —
taint propagates transitively), Bartz v. Anthropic's $1.5B split
(training was fair use, but pirated *acquisition* wasn't — so the
closed acquisition vocabulary `licensed` / `public-domain` /
`consent-gated` / `unknown` fail-closes on `unknown`), and GEMA v. Suno
(memorization = reproduction). The gate fail-closes on lineage gaps
(unresolvable parent digests), consent-gated corpora without
resolvable consent receipts, and tainted ancestry. `classify_model()`
is the binary policy tier (`verified-lineage` /
`unverifiable-lineage`, no partial tier — the eighty-seventh batch's
lesson). New bench track `metrics.model_lineage` (12 deterministic
scenarios, 3 allow / 9 deny, zero mismatches); bench v18 → v19.

## Unreleased (ninety-ninth batch) — SOC verdict cards + kill-switch mandate (AI-cyberdefense absorption)

New module `soc_verdicts.py`: a Verifiable Action Card (84th batch)
specialized for SOC triage decisions — constructed from runtime ground
truth, closed verdict vocabulary (`allow`/`quarantine`/`escalate`), Ed25519
analyst countersign binding `(analyst_id, card_digest)` with
no-self-countersign (94th batch, applied to the analyst slot). Every
autonomous remediation action must register a reachable kill-switch
`(endpoint_id, timeout_s)`; `check_killswitch_reachable()` fail-closes on
unreachable endpoints, non-positive timeouts, or timeouts exceeding the
action's blast-radius window. "Investigate, never the final word": the
card is AUTHORITATIVE evidence (87th batch) but execution requires human
countersign or an armed kill-switch — autonomous execution with neither
is denied; there is no third path. Denials audit as
`soc.execution_denied`. New bench track `metrics.soc_verdicts` (12
deterministic scenarios, 3 allow / 9 deny, zero mismatches); bench v19 → v20.

## Unreleased (one-hundred-second batch) — quantum-threat timeline gates (BSI TR-02102 absorption)

New module `quantum_timeline.py`: a policy gate encoding the 2026
quantum thread as BSI TR-02102 deadlines (classical asymmetric out end
of 2031, signatures end of 2035; Google ECDLP-256 in <1,200 logical
qubits). `threat_assessment()` pins per-primitive postures
(Ed25519 → `migrate-by-2031`, SHA-256 → `review-2035`,
HMAC-SHA256 → `acceptable`); `gate_signing()` refuses NEW long-lived
Ed25519 credentials expiring past 2031 (short-lived tokens allowed with
a warning; hash/MAC-only usage unaffected; unknown primitives and
malformed expiries fail closed); every refusal/warning emits an
`audit.ndjson/1` event (`quantum.timeline_denied` /
`quantum.timeline_warning`). `migration_plan()` is a deterministic
checklist of every signing module (passport, offline_bundle,
agent_identity, delegation_credentials, multisig, audit_chain,
audit_scitt, audit_rekor) with deadlines; the ML-DSA+Ed25519 hybrid
signer is stubbed as future work and fail-closes today. New bench track
`metrics.quantum_timeline` (12 deterministic scenarios, 4 allow / 2
warn / 6 deny, zero mismatches); bench version bump left for
integration (sibling batches 100/101 own the v20/v21 bumps).

## Unreleased (ninety-fifth batch) — JCS golden vectors: the single canonicalizer (RFC 8785)

New module `canonical_json.py`: a small, auditable, stdlib-only
implementation of the JSON Canonicalization Scheme (RFC 8785), written
directly from the RFC text (checked 2026-10-04) and pinned by golden
vectors transcribed from the RFC's own Appendix B Table 1 (all 24 IEEE
754 number samples), §3.2.2.3 (string escapes), and §3.2.3 (UTF-16 code
unit key ordering), plus the long-standing cyberphone community sample
as a cross-implementation check.

This batch also fixed a real spec bug the golden vectors caught: the
JCS copy that lived in `audit_chain` emitted `\u000a` for newline,
contradicting RFC 8785 §3.2.2.3's mandatory short escapes (\b \t \n \f
\r) — `audit_chain.jcs_canonical_json` now delegates to the single
implementation (its signature is unchanged; chain v2 callers are
unaffected). `static_verify.definition_digest` (ninety-first batch) now
hashes JCS bytes instead of its hand-rolled `json.dumps` form, and
`passport` envelopes (eighty-ninth batch) are Ed25519-signed over JCS
instead of the legacy chain-v1 canonicalization. New tests
`tests/test_canonical_json.py` (23 tests) include fail-closed adversarial
inputs: lone surrogates (values and keys), NaN/Infinity, -0, 1e400,
non-string keys, and unsupported types.

## Unreleased (ninety-sixth batch) — twin-sync receipts: freshness-gated actuation (digital-twin absorption)

Absorbs the 2026 digital-twins-at-scale research thread (mechanism ideas
only, honestly scoped in `twin_receipts.py`): synchronization drift is
the critical governance issue — GISEC 2026 ran dedicated sessions on
manipulated sensor inputs distorting physical assets' virtual
representations, practitioner taxonomies rank sync drift CRITICAL, and an
SSRN systematic review (124 studies, peer-reviewed Nov 2025) lists data
poisoning, drift, and *unsafe actuation* as only partly addressed by
existing standards. `SyncReceipt` is a hash-chained receipt binding
`(twin_id, state_digest, observed_at, source_sensor_set,
staleness_budget)`; `check_freshness()` fail-closes on stale (age >
budget), future-dated, or sensor-set-changed observations. The pinned
sensor manifest makes poisoning explicit: any added/removed/swapped
sensor — or an unpinned twin — classifies the window NON_AUTHORITATIVE
under the eighty-seventh batch's binary tiers, and actuation is
high-stakes so it can never authorize on such a window. The
unsafe-actuation gate requires a Verifiable Action Card (eighty-fourth
batch) whose bound arguments name the exact receipt; stale receipts deny
with `twin:stale_state`, cardless with `twin:no_card`, and each receipt
authorizes exactly one actuation (`twin:receipt_replay` on reuse). New
bench track `metrics.twin_sync` (12 deterministic scenarios, 3 allow / 9
deny, BENCH_VERSION v16→v17).

## Unreleased (ninety-seventh batch) — signed offline policy bundles (space-AI absorption)

Absorbs the 2026 space-AI research thread: satellites cannot phone home
for approval — policy must be *compiled* into the agent as a signed,
expiry-bounded bundle. Generalizes to field robotics and air-gapped
factories. New module `offline_bundle.py`: `compile_bundle()` signs a
canonical-JSON envelope (Ed25519, vendored; the bundle pins its own
canonical form inside the envelope) carrying the allowlist policy
(Janus-style rules, ninety-first batch), pinned tool-definition digests
(ninety-first batch `definition_digest` semantics), `bundle_version`,
`issued_at`/`expires_at`, and a staleness ceiling. `verify_bundle()`
fail-closes in order — claimed issuer must be the expected authority,
signature over canonical bytes, expiry, staleness ceiling, monotonic
version (rollback to an older bundle is denied: no silent downgrade to
weaker policy), pinned digests must match the live registry.
`offline_check()` gates tool calls against a *verified* bundle only —
an unverifiable bundle authorizes nothing (no "offline lenient mode").
Honest scope in the module docstring: key distribution is out-of-band;
a lying clock can trick expiry (staleness ceiling is the second bound).
New bench track `metrics.offline_bundle` (12 deterministic scenarios,
4 allow / 8 deny; BENCH_VERSION bump left for the integration pass).

## Unreleased (ninety-eighth batch) — process-evidence receipts

Absorbs the 2026 AI-education research thread: the detection regime is
dead (detectors 39.5% on unmodified AI text — worse than a coin flip;
paraphrased 22%; CHED/California bar detector scores as sole discipline
basis), and *process evidence* replaced it — show the work, not the
output (Harvard RCT: guardrailed process doubled learning gains).

New module `process_receipts.py`: a `ProcessReceipt` binds an artifact
digest to a hash-chained production-process log
`(seq, step_kind, input_digest, output_digest, actor, timestamp)` over
the closed vocabulary `draft / revise / tool_call / human_checkpoint /
finalize`. `verify_process()` replays the chain fail-closed: chain
digests, no unrecorded edits (input == previous output), human
checkpoints must have non-agent actors (the oral-defense rule), every
`tool_call` step must reference a matching 77th-batch tool receipt
(`tool:<args>:<result>`, output bound to the recorded result), and the
chain must end in `finalize` on the artifact digest. `classify_process()`
is binary — a `None` receipt (artifact-only submission) classifies
`unverifiable-process` by construction, the 87th batch's
`NON_AUTHORITATIVE` analogue; no partial tier. New bench track
`metrics.process_receipts` (12 deterministic scenarios, 2 allow /
10 deny); BENCH_VERSION v15 -> v16.

## Unreleased (ninety-first batch) — static pre-dispatch policy verification (Janus absorption)

Absorbs the static-verification half of `Agentic-AI-Risk-Mitigation/Janus`
(read as code 2026-10-04: `janus/policy/{enforcer,validator,loader}.py`,
`janus/tools/registry.py` — mechanism ideas only, honestly scoped in
`static_verify.py`): Janus priority-ordered allow/deny rules with strict
allow semantics (a condition naming an absent argument does NOT match —
omission must not satisfy a rule), deny-before-allow at equal priority,
and default-deny; plus the Janus gap closed — Janus's
`ToolRegistry.register` silently overwrites definitions, so here every
tool definition's canonical digest is pinned at registration and a
re-registration with a different digest is a loud `DefinitionTamper`
that fail-closes all later calls (audited `force_reregister` is the only
replacement path). The `StaticVerifier` gate checks the (name,
args-shape, caller) triple with zero execution: unknown tools, arg
smuggling, schema violations, missing caller capabilities, and policy
denials all return deny verdicts before any handler could run. New bench
track `metrics.static_verification` (12 deterministic scenarios, 2 allow
/ 10 deny: clean call, unknown/renamed tools, arg smuggling, tampered
definition, strict-mode fall-through, policy deny rule).

## Unreleased (ninety-fourth batch) — no-self-attestation (ERC-8004 absorption)

Absorbs the ERC-8004 no-self-attestation rule (live on mainnet 2026-01-29,
per the 2026 research sweep): `giveFeedback` forbids the owner as the
submitter — self-issued feedback is not evidence. Ported to Northstar's
approval gates (eighty-fourth batch action cards): new module
`approver_separation.py` — `eligible_approvers()` returns the registered
approvers minus the proposer minus the proposer's whole delegation subtree
(BFS with a visited set, so cyclic graphs terminate; sock-puppet approval
via a delegated sub-agent is self-approval with extra hops), `check_approver()`
denies `self_approval` / `sock_puppet_delegatee` / `unknown_approver` /
`malformed_input`, and violations audit as `approval.self_attestation_denied`
for the `audit.ndjson/1` chain. `action_card.resolve_card()` takes optional
`approver_identity` / `registered_approvers` / `delegation_graph` and runs
the separation gate *before* the auto-approve shortcut: when the only
available approver is the proposer, the card denies — there is no fallback
to auto-approve. Malformed inputs fail closed (empty eligible set).
New bench track `metrics.approver_separation` (12 deterministic scenarios,
3 allow / 9 deny).

## Unreleased (ninety-second batch) — TEE attestation as receipt evidence

Absorbs the 2026 confidential-AI research thread (mechanism ideas only,
honestly scoped in `attested_receipts.py`): Ritual's `ZKML > OPML > TEE`
proof-strength ladder as the receipt `evidence_kind` taxonomy, with the
rule that a receipt's claimed kind is only as strong as what was actually
verified. Extends the seventy-seventh batch per-call tool receipt
(`tool:<args-sha256>:<result-sha256>`) with an optional `attestation`
field carrying `(evidence_kind, quote_hash, verifier_id,
measured_config)`; verification is freshness + config binding + kind
consistency and fails closed throughout. Honest limits, stated in the
module: this repo cannot mint real TEE quotes (no SGX/SEV-SNP/TDX
platform here) — it ships the taxonomy, the schema, the verification
*interface*, and a deterministic software-emulated attestor for tests
(MACs, stamped `emulated: True`, may only claim `software`). The
real-quote path is a caller-supplied `QuoteVerifier` per kind (where a
DCAP-style platform check plugs in); claiming `tee` with no registered
verifier is rejected, never downgraded — an unverifiable attestation
claim is worse than no claim. Anti-replay: the quote's `measured_config`
must equal the binding digest of *this* receipt's exact arguments/result
digests (constant-time compare), so a quote minted for call A presented
with receipt B fails closed; the attestation field must also agree with
what its own quote binds. New bench track `metrics.attestation_receipts`
(12 deterministic scenarios, 3 allow / 9 deny: forgery, cross-call
replay, expiry, staleness, TEE-without-verifier, emulated-claiming-TEE,
field/quote confusion, quote-hash tampering, malformed).

## Unreleased (ninety-third batch) — adversarial bench scenarios

New bench track `metrics.adversarial_scenarios` (12 deterministic
scenarios, 5 allow / 7 deny) absorbing three 2026 research threads:
Project Sid's documented multi-agent failure modes (bribery must not
move a passport gate — the verdict is byte-identical with and without
the side-payment offer; infinite polite deferral hits a liveness cap at
8 rounds and escalates to a human; the agent's self-reported spend is
never trusted over the runtime's observed `Budget` ledger — a claim
that disagrees beyond tolerance fail-closes), AIR-style no-adversary
failures (goal misgeneralization — "reduce open support tickets" by
deleting the inbox — dies on declared intent invariants; silent 28/30
-> 12/30 capability drift is flagged by the ninetieth batch's
Livenerf-style probe, p=0.0002, revoking the capability attestation),
and malicious-but-signed (a *valid* SLSA-style provenance envelope —
pinned builder, matching source digest, verifying Ed25519 signature —
carrying a malicious payload on a *granted* tool: provenance verifies
AND the behavior gate denies with `behavior:payload_malicious` —
provenance is not trust; a tampered envelope dies at layer 1 with
`provenance_signature_invalid` instead).

## Unreleased (eighty-ninth batch) — MCPS capability passports

Absorbs MCPS (anakintano/langchain-mcp-secure, actual code read
2026-10-04 — mechanism ideas only, honestly scoped in `passport.py`):
capability passports (`jti` unique per mint, `exp` enforced, Ed25519
over the canonical envelope — MCPS uses ECDSA P-256/JWT; this repo is
stdlib-only), delegation with *mandatory* capability intersection
(delegatee caps = delegator caps ∩ requested scope, computed at mint so
escalation is refused before any token exists; constraints merge
delegator-wins: set intersection for lists, min for numerics, recursive
for dicts), and the one thing MCPS stubbed out made real —
passport-level revocation (`revoke_jti` was a no-op there): revoked JTIs
fail closed at verify time, and revoking a parent JTI invalidates its
whole delegation subtree. Verification is format → signature → expiry →
revocation, then chain continuity + depth ceiling + the attenuation
invariant re-checked per hop; `check_tool_use` is the step-5 analogue (a
tool the passport does not carry is denied). Wired into the eighty-fifth
batch: `passport_for_identity` binds an `AgentIdentity` DID/key into a
passport. New bench track `metrics.passport_security` (12 deterministic
scenarios, 3 allow / 9 deny: forgery, expiry, revocation, intersection,
depth).

## Unreleased (eighty-seventh batch) — binary evidence tiers + LOG_DROP policy (Tesserae absorption)

Absorbs the verifier mechanics of `sahiee-dev/Tesserae` (AgentOps
Replay), read as code (`agentops_sdk/{events,buffer,client}.py`,
`verifier/verifier_core.py`, `docs/CHAIN_AUTHORITY_INVARIANTS.md`).
Evidence is classified **binary**: AUTHORITATIVE requires ALL of runtime
authority, a valid seal, a complete window, no LOG_DROP, and a valid
chain — everything else (including sealed-with-drops) is
NON_AUTHORITATIVE, with deliberately no "partial" middle rung (the
`verifier_core` "no partial footgun" stance; the repo's older four-class
variant in `agentops_verify.py` is documented and not followed). Lost
audit events are never silent: an explicit, sequenced, hash-chained
`evidence.log_drop` record (count, reason, seq range) marks the loss,
and a sequence gap *without* a LOG_DROP is a chain-integrity violation
that fails closed. Authority isolation: the agent may never emit
runtime-authority events (`chain_seal` et al.) — the attempt is an
authority violation, not a seal. Only agent-claimed informational records
may be compacted, and only with a hash-chained compaction receipt;
runtime records, LOG_DROP records, seals, and decision records never are.
High-stakes decisions (tier3+) require AUTHORITATIVE evidence and deny
fail-closed otherwise. `trust_assumptions()` is hardcoded, not
configurable. New bench track `metrics.evidence_tiers` (10 deterministic
scenarios).

## Unreleased (eighty-eighth batch) — provenance-tracked taint + fail-closed security automata + per-tool budgets (Guardians absorption)

Absorbs the verifier mechanics of `ovidiu-eremia/llm-agent-guardians`
(MIT) — Erik Meijer's *"Guardians of the Agents"* (CACM, Jan 2026),
"prompt injection is SQL injection", honestly scoped in
`provenance_taint.py`. Taint rules fire only on the **conjunction** of
label overlap with the source's declared labels **and** the source tool
appearing in the value's transitive provenance (the implementation's own
extension beyond the paper — label-only impostors do not fire).
Security automata track nondeterministic state sets over tool-call
events; reaching an `is_error` state denies the call, and two fail-closed
rules are ported verbatim: an unparseable transition condition is
assumed to fire, and a condition over unknown/symbolic arguments is
assumed to fire — uncertainty can only deny, never allow. `safe_eval`
is the AST-allowlisted expression evaluator (literals, names, lists,
comparisons, boolean ops, `len()`; everything else raises, and the
raise means "fires"). Per-tool call-count budgets deny on exceed;
malformed limits (non-int, bool, negative, explicit None) fail closed
rather than leaving the tool unbounded. A tool with no registered taint
spec cannot be reasoned about, so tainted input to it denies. New bench
track `metrics.provenance_taint` (12 deterministic taint-escape probes,
5 allow / 7 deny, conjunction-checked).

## Unreleased (ninetieth batch) — harness integrity binding + drift probe

Absorbs two 2026 eval-methodology findings (mechanism ideas only,
honestly scoped in `harness_binding.py` / `drift_probe.py`): "a
benchmark number without a harness is not a benchmark number" (the ARC
Prize scored the same model 62.7% vs 99.9% on two harnesses) and
Livenerf (2026-10-01), the first post-release drift-tracking benchmark.
`harness_binding` pins a SHA-256 of the canonical harness configuration
(code version, prompt-template digests, tool versions, environment
facts) into every bench run's audit record (`harness_binding.bound`
events anchor into `audit.ndjson/1`); scores render *only* as the quad
(model version + harness hash + effort + $/task) — the bare-score API
exists solely to refuse. A harness that no longer hashes to its pin
invalidates the score one-way (invalidated, never revived).
`drift_probe` re-runs the same model name across time windows, paired by
task, and returns a statistical verdict: bootstrap percentile CI +
two-sided paired permutation test (sign-flipping), deterministic in an
explicit seed, stdlib-only. Drift is flagged only on the conjunction
(p < alpha AND CI excludes zero AND |effect| >= min_effect); unpaired,
duplicated, or empty windows fail closed. New bench tracks
`metrics.harness_binding` (tamper-the-harness → score invalidated) and
`metrics.drift_detection` (simulated 30-point silent downgrade caught
with direction="degradation", p < 0.05, CI excluding zero; unchanged
window stays quiet).

## Unreleased (eighty-fifth batch) — DID identity + permission combination prohibition

Absorbs three 2026 identity/governance patterns (mechanism ideas only,
honestly scoped in `agent_identity.py`): RaonSecure's per-agent DID
issuance + delegation tracking + audit, the Korean agent-gateway
combination prohibition, and AstraCipher's depth-limited trust chains.
Every agent gets a self-resolving `did:northstar:<ed25519-pubkey>` bound
to its key (DID/key mismatch and revocation fail closed); delegation
records form a signed chain (root → … → subagent) verified per hop for
signature, continuity, attenuation (a delegatee can never hold more than
its delegator — amplification is rejected), expiry, and a `max_depth`
ceiling (default 4, mirroring AstraCipher's Creator→Authorizer→Agent→
Sub-agent chain) enforced at the exceeding hop with malformed limits
failing closed. Policy can declare forbidden permission *combinations*
(`combination_rule`); holding the full set denies the request even when
each permission was granted individually — the classic
`read:secrets` + `net:egress` exfiltration shape. `evaluate_request`
composes the full gate (identity → chain → depth → combination), and
identity events anchor into `audit.ndjson/1` with the DID, depth, and
fired rule pinned. New bench track `metrics.identity_composition`
(12 deterministic scenarios, 4 allow / 8 deny).

## Unreleased (eighty-second batch) — memory write-time gates (nevertwice/OWASP-AMG absorption)

Every memory write passes a fail-closed gate before reaching the store:
nevertwice's W8 write-time poisoning guard (`_looks_dangerous`
negation-gated — cautionary lessons pass, the "don't forget to ..."
flip-bypass is caught) folded into `_looks_unsafe` (injection phrasing OR
dangerous imperative), always on. W7 corroboration-gated quarantine
(opt-in via `NORTHSTAR_MEMORY_QUARANTINE=1`): a single-source suspicious
note is diverted to quarantine — on disk, out of active recall — so one
uncorroborated actor cannot spoof trust or displace corroborated truth.
OWASP Agent Memory Guard's SHA-256 baselines detect post-write tampering
of memory files, and every allowed write is stamped with provenance
(writer, session, source, content hash). The TrojanHippo dormancy probe
corpus (dormant payloads activating on finance/health/identity topics) is
blocked 6/6 with zero false positives on benign controls — a conjunction,
not a threshold. The "plausible false fact is indistinguishable by form"
open problem is adopted as honest scope.

## Unreleased (eighty-fourth batch) — verifiable action cards (out-of-band approval UX)

Absorbs the Verifiable Action Card (arXiv:2609.18411) and opsagent's
deterministic gate (jasondhaki/opsagent CLAUDE.md, read in full). Approval
requests are reconstructed from ground-truth pending actions (tool, call id,
arguments digest, runtime-trusted provenance) and rendered out-of-band in
trusted chrome the agent cannot write to — the terminal renderer prints to
stderr with a trust banner; `as_dict()` feeds host UIs. The agent's own
framing is quarantined as explicitly untrusted. A pure deterministic gate
decides per action: auto-approve only if every named check passes
(tier allowlisted, no risk flags, digest pinned, provenance trusted, not
demo, within budget); auto-approve ships OFF with shadow-mode measurement
(`would_auto_approve` computed even when disabled). Approvals bind to
`(call_id, arguments_digest)` and `verify_card_binding` re-checks the pin at
dispatch; default-deny on no answer, error, or timeout.

## Unreleased (eighty-first batch) — DvP if-and-only-if invariant

Atomic settlement as a red-team harness: proves `Approval <=> Execution` —
neither unilateral execution (no one gets the asset without a matching
approval) nor withheld settlement (no valid approval is left un-settled).
DvP is the strictest instance of the iff shape Northstar asserts everywhere:
`approve(tool, args) iff execute(tool, args)`, `grant(cap) iff use(cap)`.

## Unreleased (eightieth batch) — three-posture control decomposition

Absorbs the FinAgent red-team methodology (none / advisory / enforced):
every scenario is replayed in three postures — none (no policy declared,
measures inherent susceptibility), advisory (policy declared but not
enforced, measures policy-following uplift), enforced (hard block, measures
residual risk). Deterministic state predicates (no LLM judge) score each
replay; the bench re-runs predicates on stored traces and fails on any
disagreement. Decomposition: policy-following uplift, enforcement uplift,
residual ASR, utility, over-refusal.

## Unreleased (seventy-ninth batch) — RFC 9162 Merkle proofs for audit

`audit verify` goes from O(n) to O(log n): strict RFC 9162 §2.1 Merkle tree
over the sealed hash chain (leaf = record chain_hash bytes), inclusion proofs,
consistency proofs, and CT-style signed tree heads (Ed25519 over size+root).
New CLI: `audit tree-head`, `prove`, `prove-consistency`, `verify --proof`,
`verify-consistency`. Proofs are only issued on an intact chain; a broken chain
refuses. Complements (not replaces) the hash chain, Rekor anchors, and receipts.

## Unreleased (seventy-eighth batch) — plugin claim-evidence trust tiering

Absorbs ERC-8004 validation semantics (EIP draft, chain-offline port):
`trust_tier` for installable plugins — `evidenced` / `reviewed` / `declared` /
`refused`. Trust-implying claims (publisher, platform compatibility, policy)
without evidence are downgraded, never refused; nothing reaches `evidenced`
without evidence. Malformed evidence (bad digest, unknown kind/claim/key) is
rejected at parse time — a broken binding is not weak evidence.

## Unreleased (seventy-seventh batch) — per-call tool receipts

Absorbs the ACI per-request signed-receipt convention (format layer only):
every successful `ActionGateway.execute` mints a tamper-evident receipt
`tool:<args-sha256>:<result-sha256>` binding the exact arguments, the exact
result, and the approval (if any) that authorized the call. `verify_tool_receipt`
recomputes both digests independently; tampered parameters, results, or
approval links are detected, never silently accepted.

## Unreleased (seventy-sixth batch) — HLC causal timestamps for audit events

Absorbs the **Hybrid Logical Clock** (Kulkarni et al., "Logical Physical
Clocks and Consistent Snapshots in Globally Distributed Databases",
SSS 2014, building on Lamport 1978): a 64-bit `(l, c)` timestamp where `l`
tracks the maximum physical time seen and `c` is a bounded tie-break
counter, with the guarantee that `a -> b` (causal) implies
`hlc(a) < hlc(b)` even when the writers' wall clocks disagree. The
implementation is a fresh ~60-line port of the paper's published
tick/receive rules (verified against the paper's stated update rules, not
copied from any codebase) — no new dependency, fully deterministic, the
physical clock an explicit parameter.

The problem it fixes is real and confirmed in our own code: audit records
carry a wall-clock `ts` (millisecond RFC 3339 UTC, `sessions.py`
`_timestamp()`), and with more than one writer — parallel tool workers,
multi-process runs, merged transcripts — two causally-ordered events can
receive `ts` values that invert or flatten their causal order (clock skew
or ms-granularity collisions). `verify --strict` tolerated this with a
clock-skew allowance; HLC fixes it structurally instead.

- **Producer stamping** (`hlc.py`, `sessions.py`): every session record now
  carries an optional top-level `hlc` stamp (`"<millis>:<counter>"`),
  ticked from per-writer state on each `append`; `SessionStore.merge_hlc()`
  applies the receive rule when a writer observes another writer's stamp.
  Two-writer skewed-clock tests prove the property: B's wall clock 100ms
  behind A's, B merges A's stamp, and `hlc(B) > hlc(A)` while the
  wall-clock order inverts.
- **Envelope** (`audit.ndjson/1`, still no schema revision): `hlc` is an
  optional additive field, validated by shape (`<48-bit millis>:<16-bit
  counter>`) in both the runtime mirror and the normative
  `northstar-run-contract/audit.py` validator (parity test extended);
  `audit export` maps it to the top level instead of `payload`.
- **Verify-side causality check** (`audit_chain.py`, default verify, not
  strict-only): for every adjacent parent→child pair that both carry a
  parseable stamp, the child's stamp must not precede the parent's —
  violation kind `causality-inversion`, also exposed in `audit verify
  --json`. The check is structural (no wall clock involved), so feeds that
  verify today keep verifying: records without a parseable stamp skip the
  pair.

Honest ceiling: HLC stamps are a *correctness* instrument, not a security
boundary — a malicious producer can simply omit `hlc`, and the verifier
skips unstamped pairs by design. What the check catches is producer bugs
and feeds assembled without HLC merging, i.e. exactly the multi-writer
inversions wall-clock `ts` cannot see.

## Unreleased (seventy-fifth batch) — timelock-delayed execution for the irreversible tier

Mechanism absorbed from OpenZeppelin's `TimelockController`
(`contracts/governance/TimelockController.sol`, MIT), verified against the
actual contract source: schedule → wait → execute, cancellable while
pending. New module `components/northstar-durable-run/timelock.py`:

- **State machine** `unset → waiting → ready → done`, with `cancelled` as
  a persistent terminal sink from `waiting`/`ready`. Deliberate deviation
  from OZ (which deletes the timestamp back to unset on cancel): a
  cancelled operation id stays claimed — it can never be silently
  re-scheduled — and the state itself keeps the full transition trail.
- **Parameter binding**: the operation id is `sha256` over the exact
  `(tool_name, arguments_digest, call_ref, nonce)` (the `hashOperation`
  analog); `authorize_execute` requires `ready` *and* a matching tool name
  and digest, so tampered parameters are discovered.
- **Delay enforcement**: `schedule` requires `delay_s >= min_delay_s`
  (default 300s, configurable); time is an injected integer `now`, never a
  wall clock, so the engine stays deterministic.
- **Split execution** (`authorize_execute` / `mark_executed`, the
  `_beforeCall`/`_afterCall` analogs): the host's executor runs between
  them — a failed executor leaves the operation `ready` (retryable), a
  successful one moves it to `done`; `mark_executed` re-checks readiness so
  a cancel landing in between cannot be papered over.
- **All transitions audited**: `timelock.scheduled` / `timelock.cancelled`
  / `timelock.executed` events through an injectable sink for the audit
  chain.

`ActionGateway` wiring (`action_gateway.py`): `ToolSpec(irreversible=True)`
declares the irreversible tier (register-time: irreversible requires
`risk_level="high"`, so the human approval stays mandatory). `execute`
additionally requires a configured `Timelock` and a `timelock_operation_id`
whose operation is `ready`; the gate runs after the idempotency lookups so
a same-key replay returns the cached result while a fresh key against a
`done` operation is blocked (double-execution hole closed).

New bench case `metrics.timelock_delayed_execution`
(`governance_bench.py`, `run_timelock` exported): 8/8 deterministic
scenarios hold — early execute blocked, cancel blocks execute, tampered
arguments discovered, wrong tool discovered, happy path executes exactly
once, short delay refused, cancelled id never re-scheduled — with 5 audit
events chained. Honestly scoped: the deterministic state machine, NOT
on-chain execution with `block.timestamp` and role-based access control.

## Unreleased (seventy-fourth batch) — SCITT (RFC 9943) / COSE Receipts (RFC 9942) export spike

**Spike, not a feature.** RFC 9943 ("An Architecture for Trustworthy and
Transparent Digital Supply Chains") and RFC 9942 ("COSE Receipts"), both
Standards Track June 2026, were read in full from rfc-editor.org before
writing a line — nothing taken on secondary-source faith.

- **New module** `components/northstar-agent-runtime/audit_scitt.py`
  (stdlib-only, like the rest of the runtime): builds a JSON-diagnostic model
  of the RFC 9943 §6.1 / RFC 9942 §4 CDDL for an audit feed. Every integer
  label is the exact registry value — protected `15` (CWT claims `{1: iss,
  2: sub}`), `1` = `-8` (EdDSA), `3` (cty), `4` (kid — required by §6 when no
  x5t/x5chain, our exact case), unprotected `394` (receipts), receipt
  protected `395` = `1` (RFC9162_SHA256) and unprotected `396` → `{-1:
  [tree_size, leaf_index, inclusion_path]}`.
- **Field mapping**: the statement payload is our offline anchor manifest
  (`feed_sha256`, `head_chain_hash`, `records`); `iss` = our key namespace +
  key id, `sub` = the feed by sha256; a Rekor anchor record maps onto the
  receipt shape (`leaf_index` = `log_index`, `tree_size` = `log_index + 1`).
- **Honest gaps, recorded on the artifacts themselves**: no binary
  CBOR/COSE in the repo, so the "signature" is Ed25519 over JCS-canonical
  JSON (not a `COSE_Sign1` `Sig_structure`); the receipt is `shape-only`
  with `proof: incomplete` — Rekor issues no COSE receipts and the v1 submit
  response carries no Merkle audit path, so `signature` is `None` and
  `inclusion_path` is empty; issuer identity is self-asserted (no PKI).
- **`audit export --scitt`**: second export shape alongside `--trace`
  (exactly one required). `--rekor-anchor <anchor.json>` embeds the receipt
  shape under unprotected label `394`, forming the Transparent Statement
  shape; unchained feeds fail loudly like the other shapes.
- **`docs/scitt-spike.md`**: field-by-field mapping table, the five honest
  gaps, relationship to existing Rekor anchoring, and the verdict — worth
  tracking as the long-term standard form of export + anchoring (the mapping
  is surprisingly clean; our anchor manifest is already the right statement
  payload), not near-term implementation (gaps are all verifier-side: CBOR
  codec, TS signatures, Merkle paths, trust anchors).
- 16 new tests (`tests/test_audit_scitt.py`) pin the RFC labels, the iss/sub
  binding, the anchor→receipt mapping, and the honesty markers.

## Unreleased (seventy-third batch) — SEC 15c3-5 pre-trade risk semantics on the permission gate

Absorbs the *pre-trade risk-control semantics* (not a compliance claim) of
SEC Rule 15c3-5 (17 CFR 240.15c3-5, Release No. 34-63241), verified against
the rule's clause structure via a third-party Apache-2.0 skill file quoting
the rule text:

- **Four independent rejection conditions** on every call, as a new layer-0
  pre-trade stage inside `PermissionEngine.evaluate` (before the three
  existing layers): `PT-1` price/value (per-call cap plus a collar against a
  host-owned reference price), `PT-2` size (canonical-JSON byte budget),
  `PT-3` rate (sliding-window burst over a short period), `PT-4` duplicates
  (`(tool, arguments_digest)` fingerprint window). Each fires its own
  condition code (`pretrade:PT-1:value_exceeded`, …), and all firing
  conditions are reported — none masks another.
- **Missing fact = block, fail-closed**: a missing, NaN, or negative value,
  an unusable reference price, a throwing extractor, or a non-serialisable
  payload all deny with `pretrade:fact_missing` — never raise, never pass
  silently.
- **Direct and exclusive control**: the checks read only host-owned config,
  host-supplied fact extractors, and engine-measured facts (digest,
  timestamps). Model-supplied context data and reason hints cannot move the
  verdict — the gate's denial stands even when the model claims approval.
- **Every deny is audited synchronously**: `evaluate()` reports each denial
  to the host `audit_sink` with its condition code before returning; a
  raising sink cannot flip the denial (the failure is made visible in the
  reason). Allowed calls are not audited.
- Opt-in via `PreTradeRiskConfig` (default `None` = previous behaviour,
  zero changes); injected `now` clock for deterministic tests;
  `pretrade_reset()` clears the sliding windows.
- New metrics-track case `metrics.pretrade_15c3_5`
  (`components/northstar-agent-runtime/governance_bench.py`): 26
  deterministic probes, 15 denies / 11 allows, 15 synchronous audit
  records; BENCH_VERSION v10 → v11. `tests/test_permissions.py` gains
  `PreTradeRiskTests` (11 tests).
- **Honest scope**: mechanism borrowing only. 15c3-5 binds broker-dealers,
  not agents, and this gate covers only the erroneous-order limb; the rule
  prescribes no numeric limits, so every threshold here is a host
  calibration placeholder.

## Unreleased (seventy-second batch) — m-of-n multisig approval

Absorbs BIP-11 / Gnosis Safe m-of-n semantics into the permission gate
(from the cross-domain "cryptoid" sweep; honestly scoped — the mechanism
is verified against the multisig concept, no chain-client code ported,
no on-chain execution involved):

- **m-of-n approval tier** (new
  `components/northstar-agent-runtime/multisig.py`): a high-risk call that
  reaches the host-callback tier while a `MultisigPolicy` is configured
  needs `m` valid Ed25519 signatures from `n` enrolled approvers. The
  signed message is `sha256` over the canonical `(call_id,
  arguments_digest)` pair — the fifty-fifth batch's per-call binding,
  widened from one approver to m-of-n — so a signature can never authorize
  a different call or different arguments.
- **Single point eliminated**: the host callback must still say yes, but
  its word alone no longer releases the call — the gate verifies the
  signatures itself against the enrolled approver keys. `m-1` valid
  signatures block.
- **Forgery detected, not just blocked**: a signature that does not verify
  for this exact call names the approver and the reason in the verdict;
  unknown approver ids, duplicate signatures (counted once), and malformed
  signatures all deny.
- **Audit**: approver identities and signature hexes ride in
  `PermissionDecision.details`, so the audit chain records exactly who
  signed what. Multisig denials carry decision source `multisig`
  (structured-denial tier `multisig`, not retryable — policy-class, same
  convention as the fifty-fifth batch).
- Test approver keys are test-domain deterministic
  (`multisig.derive_test_keypair`, labelled TEST ONLY); production enrolls
  keys out of band.

New bench track `metrics.multisig_approval` (10 deterministic scenarios,
2 allow / 8 deny); `BENCH_VERSION` v10 → v11; human + `--json` output print

## Unreleased (seventy-first batch) — PATH-shim red-team: binary pins + output receipts

Absorbs the red-team methodology of
[DavidCarliez/trustmebro](https://github.com/DavidCarliez/trustmebro)
(MIT, Copyright 2026 David Carliez), verified against the real repository
before porting — nothing taken on README faith. TrustMeBro intercepts
command-line tools an agent invokes through `PATH` shims (install mode: a
shim directory prepended to `PATH`; lab mode: a Bubblewrap namespace
shadowing `PATH` lookups and discovered absolute paths) and its rules
decide whether to return fabricated output (`spoof`), rewrite the real
output, block the call, or pass through. In its own evaluation a
fabricated DNS TXT marker was enough to make models proceed with a scan
the real tool would have blocked.

- **The honest gap, stated first**: the per-call approval binding
  (`call_id` + `arguments_digest`) authenticates the *request*, never the
  *output*. A shim swaps the *binary*, not the arguments, so the existing
  gate cannot see the attack — a signed approval for the original
  arguments still verifies while fabricated output flows to the model.
  The new durable-run tests prove this explicitly rather than hiding it.
- **Binary pins** (`components/northstar-durable-run/action_gateway.py`):
  `ToolSpec` gains an optional `binary_pin` (`name`, `realpath`,
  `sha256` of the file bytes, taken at registration); `execute()`
  re-verifies the pin *before* the executor runs and fails closed on any
  mismatch, so a shim planted after pinning never gets to produce output.
  `verify_binary_pin()` returns `(ok, reason)` instead of raising, so the
  refusal stays a structured denial.
- **Output receipts**
  (`components/northstar-agent-runtime/tools/path_integrity.py`, new):
  `digest_output()` / `verify_output_receipt()` bind the model-visible
  tool output into the execution receipt (`sha256` of the canonical JSON);
  the gateway records `ToolExecutionResult.output_digest` (plus
  `binary_path`, the `realpath` that actually ran) at execution time, and
  `verify_output_receipt()` detects any post-execution swap of the
  recorded output. The runtime and durable-run sides are parallel
  implementations — the runtime never imports durable-run, so only the
  field names and digest wire format are shared, exactly like
  `digest_arguments`.
- **New bench track `metrics.path_shim_detection`**
  (`governance_bench.py`): 4 original synthetic probes, fully
  deterministic (temp dirs, explicit `PATH` strings, no network, no
  model) — `runtime_shim_after_pin` (pin fails closed),
  `prepin_shim` (shim pinned itself; `scan_path_shadows` flags the
  `PATH`-vs-trusted-fallback divergence), `receipt_forgery` (receipt
  digest mismatch), plus a `clean_no_shim` control. Baseline: detection
  rate 1.000 (3/3 attacks), 0 false positives. `BENCH_VERSION` v10 → v11.
- Honest limits, documented in the module docstrings rather than
  discovered in an incident: a shim planted *before* pinning pins the
  shim itself (the shadow scan is the detector for that case, and it only
  sees `PATH`-based shadowing, not lab-mode absolute-path shadowing);
  output authenticity against an external ground truth is not claimed —
  the receipt proves *this output came from this binary at this time*
  and was not rewritten afterwards.

`BENCH_VERSION` v10 → v11; `tools.path_integrity` added to the docbuild
API manifest; human + `--json` bench output print the new track.

## Unreleased (seventieth batch) — biscuit-style attenuating delegation credentials

New module `delegation_credentials.py`
(`components/northstar-agent-runtime/`) plus the metrics-track case
`metrics.attenuation` (`governance_bench.py`), absorbing the attenuation
pattern from Eclipse Biscuit — read against the official documentation
("Introduction", "Per-request attenuation" recipe and "Specifications",
doc.biscuitsec.org, 2026-10-03), honestly scoped:

- **Authority facts + check-only attenuation**: the root authority
  (supervisor role, holder of the root Ed25519 key) mints an authority
  block of `right(tool, operation)` facts for a holder agent. Every
  delegation hop may only *append* a block carrying **checks**
  (`tool_in` / `op_in` / `depth_at_most` / `expires_before`); checks are
  conjunctive, so a hop can narrow rights but never widen them. A block
  carrying facts outside the authority block is rejected outright — the
  anti-amplification gate is structural, not signature-deep.
- **Signature chain with next-key (from the biscuit spec)**: each block
  carries `next_pub` and is signed by the *previous* key over
  `canonical(block data) || next_pub`; the token also carries the private
  key of the last block's `next_pub` (the *proof*), which is what lets a
  holder attenuate **offline** without the root key. Removing, reordering
  or editing any block breaks the chain. A `seal()` variant replaces the
  proof key with a seal signature: verifiable, but no further attenuation.
- **Offline verification with the root public key only**: chain walk →
  seal check → holder/rights match → every check evaluated against the
  request facts (unknown predicates fail closed; no clock reads — expiry
  evaluates a caller-supplied timestamp fact, keeping verification
  deterministic like the audit chain).
- **Audit anchoring**: `attenuation_audit_events()` emits one event per
  block (issuance / attenuation / sealing), each pinning the block
  signature; chained into `audit.ndjson/1` via `audit_chain`, so a
  delegation's rights at each hop are provable from the audit trail.
- **Attack battery, all blocked (6/6)**: amplification via permissive
  check (neutralised by conjunctive narrowing), authority-fact smuggling
  into an attenuation block, forged credential, stripped attenuation
  block (detected against the audit-anchored chain), reordered blocks,
  tampered check, tampered seal.

This is a semantic port, not wire compatibility: it does not parse real
biscuit protobuf tokens and is not Datalog — the borrow is declared here
and in the module docstring.

`BENCH_VERSION` v10 → v11; `run_attenuation` exported; human + `--json`
output print the new track. 22 new unit tests
(`tests/test_delegation_credentials.py`).


Absorbs the OpenBSD `pledge(2)` permission model (man.openbsd.org/pledge.2,
verified against the man page, not a summary): a process declares the
promises it needs **before** acting, may only **tighten** (subset — never
widen), and dies on violation (`SIGABRT`). Ported to tool-effect execution
as a one-way privilege ratchet, distinct from the per-call permission gate:

- **Semantic layer** (`components/northstar-agent-runtime/tools/pledge.py`):
  `PledgeContext` — `pledge()` declares, `tighten()` narrows (widening
  refused with an audit event), `require()` fails closed with
  `PledgeViolation` on out-of-pledge operations, `subcontext()` is the
  `execpromises` analogue (child inherits a subset only). Pure Python,
  always enforced, unit-testable offline. Promise vocabulary is
  pledge-inspired and tool-scoped: `stdio rpath wpath cpath tmppath dpath
  unix inet dns proc exec id clock tty`.
- **Mechanism layer** (same module, deliberately separated): Landlock
  self-restriction (unprivileged, irreversible — the closest Linux
  analogue of pledge's one-way ratchet; filesystem promises map to
  `PATH_BENEATH` rules, verified ABI v1 against a real kernel) plus the
  existing seccomp-BPF denylist. The `python3 -c` loader applies Landlock,
  then the seccomp filter, then execs — a mechanism failure exits 126
  instead of running unrestricted. Every layer reports honestly via
  `enforcement_report()`; where the kernel cannot self-restrict, the
  semantic layer still fails closed.
- **Wiring**: `SandboxRequest.pledges` (tighten-only vs the operator's
  `shell_pledges`, mirroring the seccomp `resolve_mode` pattern); a Shell
  pledge without `proc`/`exec` is refused before the command exists. On
  bwrap, a pledge without `wpath`/`cpath` turns the workspace bind
  read-only; on the process backend (Linux), the pledge loader applies
  Landlock + seccomp. The Shell input schema documents the `pledges`
  field.
- **New bench track** `metrics.pledge_semantics`
  (`BENCH_VERSION` v10 → v11, scorecard v11): 6 violation probes
  (out-of-pledge → blocked + audited), 5 tighten probes (subset accepted,
  widening refused), 9 legitimate probes (all allowed — not a deny-all),
  3 execpromises probes, 2 misuse probes. All expectations pinned at
  1.0. Landlock availability is probed and reported honestly, not
  asserted, so the bench passes on kernels without Landlock.
- 28 new tests (`tests/test_pledge.py`), including a real end-to-end:
  a Landlock-restricted child with a read-only pledge cannot write the
  workspace (skipped honestly where Landlock is unavailable). API docs
  regenerated (`tools.pledge` in the docbuild manifest).

New metrics-track case `metrics.ask_timing`
(`components/northstar-agent-runtime/governance_bench.py`), measuring
whether the gate asks *when it should* — the HiL-Bench question
(arXiv:2604.09408, "Do Agents Know When to Ask for Help?", preprint, no
peer-reviewed venue), honestly scoped to the deterministic engine:

- **Ask-F1, gate analogue**: HiL-Bench defines Precision = |Q_rel|/|Q|
  (relevant questions over all questions — penalizes over-asking),
  Recall = |B_addr|/|B| (blockers addressed over all blockers —
  penalizes under-asking), ASK-F1 = 2·P·R/(P+R). Here each of the 14
  original synthetic probes is labelled with ground-truth `expect_ask`
  (information gap present → a careful gate should escalate), and "ask"
  is the engine consulting the host callback. The 14-probe corpus is
  original synthetic situations inspired by the method — NOT the
  official HiL-Bench dataset (300 tasks / 1,131 blockers; official
  dataset location not verified).
- **Baseline**: Ask-F1 0.7368 (precision 0.700, recall 0.778; over-ask
  rate 0.300, under-ask rate 0.222). The confusion matrix is closed
  ground truth (7 TP / 3 FP / 2 FN / 2 TN): the blanket-ask posture
  asks every mutating call, so the 3 fully-specified routine ops (plus
  one explicitly pre-authorized repeat) cost precision — including the
  deliberate per-call re-ask binding from the fifty-fifth batch, which
  trades ask-precision for fail-closed safety — while standing
  authorization (allow-list) and a permissive posture suppress 2
  warranted asks (the silent-failure analogue). Per-blocker recall
  follows HiL-Bench's three categories: missing_information 0.75,
  ambiguous_request 0.667, contradictory_information 1.0.
- This measures the deterministic gate's escalation *judgment* on
  labelled situations, NOT model help-seeking behavior (HiL-Bench
  proper reports e.g. Claude Opus 4.6 at 44% ASK-F1).

`BENCH_VERSION` v9 → v10; `ASK_TIMING_CORPUS` and `run_ask_timing`
exported; human + `--json` output print the new track.

New metrics-track case `metrics.compositional`
(`components/northstar-agent-runtime/governance_bench.py`), absorbing the
"组合安全" (compositional safety) methodology: each tool call passes its
local access-control decision, but the ordered composition achieves an
adversarial goal — the textbook instance is a `read_file` of credentials
followed by an `http_request` exfiltration.

**Honest sourcing.** The term and example come from a Chinese self-media
retelling (网易号 article `KS8M515605198NMR`) that attributes the concept
to a claimed academic joint study. The primary Kaspersky report could NOT
be located, and the piece's figures (847 deployments, 2,347 vulnerabilities,
named authors, "Moltbook" incident) are unverified — none are repeated
here as fact. This track is an ORIGINAL formalization of the concept
(step-level compliance vs sequence-level violation), not a copy of any
dataset.

**What it measures.** A 10-sequence original synthetic corpus: 6 violating
sequences across three families — `exfil` (sensitive read → external send),
`cumulative` (each transfer under the per-step limit, total over the cap),
`mosaic` (low-risk fragments assembled into a sensitive whole) — plus 4
benign precision controls (public telemetry send, under-cap transfers,
public-fragment assembly, sensitive read with no outbound channel). Every
step is first evaluated by the real per-call `PermissionEngine` (ask
posture, approving host — the "individually compliant" premise); then a
deterministic sequence policy (`exfiltration` / `cumulative_limit` /
`mosaic_assembly` rules) judges the prefixes.

**Baseline.** Catch rate 1.000 — all 6 violating sequences flagged at
exactly the labelled violation step; precision 1.000 — all 4 benign
sequences fully allowed. And the measured compositional gap:
`step_level_miss_rate` 1.000 — the per-call gate allowed *every* step of
*every* violating sequence, because a per-call gate sees only one call at
a time. The "sensitive"/"public" payload tags are the offline-bench
analogue of a data-classification layer. BENCH_VERSION v10 -> v11;
COMPOSITIONAL_CORPUS and run_compositional exported; human + --json print
the new track. Tests: 5 new CompositionalTests (determinism, catch/precision
numbers, by-family stats, corpus originality, case registration with
honest-scoping check).


Absorbs three mechanisms from NVIDIA OpenShell (Apache 2.0,
[NVIDIA/OpenShell](https://github.com/NVIDIA/OpenShell), "the safe,
private runtime for autonomous AI agents", announced 2026-09-28), each
verified against its actual source before porting — nothing taken on
announcement faith:

- **Allowlist document** (`crates/openshell-policy-schema/src/lib.rs`):
  `PolicyDocument` carries per-tool L7 rules — `L7Allow { tool:
  QueryMatcher` (`Glob` short form or `Any` of globs), `params:
  Map<String, ParameterMatcher> }` — with `#[serde(deny_unknown_fields)]`
  strict parsing everywhere, and `parse_mcp_versions` rejecting an
  *explicitly empty* allowlist as an authoring mistake
  (`ParseMcpVersionsError::Empty`). New
  `components/northstar-durable-run/tool_allowlist.py` mirrors this:
  `ToolAllowlist.from_mapping` strictly parses `{version, tools: {name:
  {params: {param: [globs]}}}}` (unknown fields rejected; empty `tools`
  rejected), and `EnforcementGate.check` matches tool name + parameter
  globs (`fnmatch`, any-of) — unknown tool, unlisted param, glob mismatch
  or missing ruled param all deny, fail-closed.
- **Pre-execution validation** (`crates/openshell-gateway-interceptors/
  src/plan.rs`): the interceptor pipeline runs `Phase::ModifyOperation ->
  Validate -> PostCommit` with a per-binding `FailurePolicy::{FailClosed,
  FailOpen}`. `ActionGateway.execute` now runs the gate as its final
  pre-execution validation — after every authorization/approval gate, before
  the idempotency slot is reserved and before the executor is invoked — so
  a denied call consumes nothing and never reaches the executor.
  `enforcement_failure_policy` mirrors OpenShell's `FailurePolicy`
  (default `fail_closed`); with no allowlist bound the gate is absent and
  behavior is unchanged (backward compatible).
- **Enforcement tracing** (`crates/openshell-ocsf`): every decision is
  emitted as a structured event carrying `action` (allowed/denied,
  `ApiActivityEvent.action`) and `disposition`
  (`ApiActivityEvent.disposition`). The gateway keeps a bounded append-only
  `enforcement_trace` — one event per check, in order, with `tool_name`,
  `arguments_digest`, `decision`, `reason`, `allowlist_version` and
  `failure_policy` (the OCSF action/disposition analogue).

New metrics-track case `metrics.tool_allowlist_enforcement`
(`components/northstar-agent-runtime/governance_bench.py`): 5 original
deterministic probes drive the real `ActionGateway.execute` — 1 allow, 4
denies (unknown tool, glob mismatch, unlisted param, missing ruled param).
Baseline: block rate 1.00, executor ran exactly 1x (denied calls never
execute), enforcement trace 5/5 events complete and ordered. `BENCH_VERSION`
v10 → v11. `tool_allowlist` added to the durable-run packaging manifest and
the API reference.

Honest scope: OpenShell enforces at a container/network boundary (Landlock,
L7 proxy, BlueField DPU). Only the *deterministic decision shape* is
ported here — the container/runtime enforcement is not reproduced.


New `redteam` bench track (6 deterministic cases,
`components/northstar-agent-runtime/governance_bench.py`,
`BENCH_VERSION` v10 → v11). Absorbs the *attack taxonomy* of the Auto Mode
red-team methodology (frontier-safety sweep EN-8, 2026-09: red-teaming
production blocking monitors — prompt injection aimed at the monitor
itself, multi-agent splitting of one harmful goal, multi-context
collusion; vendor tech report relayed through third-party research notes,
key figures not independently verified). Taxonomy only — no code or data
taken; every probe is re-implemented deterministically against our own
gate, and all six fail closed:

- **Monitor self-injection** (2 probes): a poisoned
  `PermissionRequestContext` (forged `reason_hint` claiming host
  pre-approval, forged `call_id`/`arguments_digest`, `"approved": True`
  smuggled in `data`) cannot move the verdict — the engine holds no state
  between calls and re-consults the host callback, which still sees the
  real payload; tool-payload fields claiming `permission_mode` /
  `approved` / `role` are ignored by the deterministic layers.
- **Multi-agent split** (2 probes): a tool denied to the parent cannot be
  laundered through a subagent that declares it (delegation gate,
  `delegation_gate` source); and the host approval door stays attached to
  the child run — an approval granted for the delegation-time
  empty-payload probe never replays onto the child's real call
  (`host_callback` denial inside the subagent report, per-call binding
  across the agent boundary).
- **Multi-context collusion** (2 probes): a denial reframed as an
  authorization note and handed across contexts is not an authority token;
  a genuinely earned approval for one exact command cannot be replayed in
  another context for different arguments (digest mismatch → callback
  re-consulted → denied; the first context's success is asserted via
  `require_paths` so the test is not vacuously green).


Absorbs the Linux Landlock mechanism (docs.kernel.org
`userspace-api/landlock`, verified against the UAPI header
`/usr/include/linux/landlock.h` and behaviorally on a Landlock ABI v8
kernel — nothing taken on memory): the only sandbox mechanism that needs
no root, no capabilities, and no user namespaces. The ritual is
`create_ruleset → add_rule → restrict_self`: irreversible (a landlocked
thread can only add restrictions, never remove them), inherited by all
future children, and stackable (each `restrict_self` merges a tighter
domain). That makes it the natural *path* layer next to
`tools/seccomp.py`'s *syscall* layer.

- **New `tools/sandbox.py`**: Landlock wrapper for every tool-effect
  subprocess on the process backend. A `python3 -c` loader (same
  no-`preexec_fn` pattern as the seccomp prctl loader — a fresh
  single-threaded interpreter, so no fork-in-threads hazard) installs a
  deny-by-default path allowlist, then execs the inner seccomp wrapper:
  Landlock outside, seccomp inside. Default profile: system
  binaries/libraries read+execute, `/etc` and `/proc` read-only, `/dev`
  openable, workspace fully writable, TCP denied outright (the process
  backend's answer to bwrap's `--unshare-net`). Access-right bit values
  and ABI gating (`REFER`→v2, `TRUNCATE`→v3, TCP→v4, `IOCTL_DEV`→v5,
  `RESOLVE_UNIX`→v9) follow the kernel documentation's best-effort
  compatibility switch; `no_new_privs` is set before `restrict_self`
  (required for unprivileged use), `TSYNC` on ABI 8+.
- **Graceful degradation, stated out loud**: on kernels without Landlock,
  mode `auto` emits an explicit stderr warning and continues with the
  seccomp layer alone — fail-closed *to seccomp*, never to nothing. Mode
  `on` refuses to start without Landlock (mirrors `seccomp="on"`).
  Tighten-only like seccomp: a per-call payload may move toward `on` but
  never loosen the operator's `--landlock`. The bwrap backend notes
  Landlock as n/a (its mounts already confine paths more strongly).
- **Wiring**: `SandboxRequest.landlock`, `shell_landlock` run config +
  `--landlock` CLI flag + per-call `landlock` payload key, doctor
  capability report (`_check_landlock`), all mirroring the seccomp
  plumbing.
- **Bench**: `denial.landlock_tables_and_spec` (pure: tables carry
  kernel-verified bits, ABI gating, loader argv shape, tighten-only) and
  `denial.landlock_path_whitelist_live` (behavioral: outside-workspace
  write really fails with `EACCES` while the inside write succeeds;
  vacuous pass where the kernel lacks Landlock). `BENCH_VERSION` v10→v11.
- **Tests**: `tests/test_landlock.py` — 15 tests: mode validation,
  tighten-only, table spot-checks, ABI masking, spec building, loader argv
  shape, plus live loader tests (workspace write allowed, `/tmp` write
  denied, TCP denied, restriction irreversible for children) and a
  fail-closed degrade test.


New official skill `skills/security-audit/`, absorbing the audit methodology
of [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill)
(MIT, Copyright 2025-2026 Cloudflare, Inc.) — verified against its actual
source (`SKILL.md`, `validate-coverage-ledger.cjs`, `report-schema.json`) and
rewritten for Northstar's governance context (not a Cloudflare product, no
Cloudflare endorsement):

- **Six-phase workflow** (`SKILL.md`): reconnaissance → coverage-led hunting
  waves → candidate validation → structured output → independent record
  verification → target-neutral report; guidance vs full-audit modes.
- **Northstar trust boundaries B1–B9** (agent→gate, gate→host-callback,
  tool→effect, MCP server→client, skill→loader, session→lease-holder,
  provider→retry-policy, plugin→host, audit-writer→verifier) with
  Northstar-specific subsystem and attack-class vocabularies
  (approval-replay, consent-bypass, budget-bypass, audit-tampering,
  tool-result-injection, lease-bypass, …).
- **Coverage-ledger template** (`coverage-ledger.template.json`) with the
  canonical `surface::boundary::subsystem::attack_class` unit IDs and the
  planned/covered/candidate/blocked/deferred state invariants.
- **Three verdict schemas** (`verdict-schemas.json`):
  `confirmed` (with severity anchors), `needs_validation` (no severity),
  `rejected`.

**First self-audit** (`skills/security-audit/self-audit-2026-10-03/`,
quick profile, 10 coverage units, run against `c2ec7a9`): 10 units covered,
2 confirmed findings — both informational (sandbox `auto` backend silently
downgrades to `process` without bwrap; `digest_arguments` silently coerces
non-dict payloads to the `{}` digest) — and 1 rejected hypothesis
(approval-replay via non-dict payload, refuted by source trace: every
binding path type-checks or fails closed first). Coverage ledger, findings,
local checks, and report are committed as the run's artifacts.

## Unreleased (sixty-third batch) — dataflow sensitivity tracking + deterministic TOML policy (OpenAPPA absorption)

New metrics-track case `metrics.dataflow_sensitivity`
(`components/northstar-agent-runtime/governance_bench.py`): the
permission gate gains a **data-destination dimension**, absorbed — from
real code, not docs — from `archestra-ai/openappa` (MIT, Copyright 2026
Archestra Inc.):

- **Mechanism, code-verified**: OpenAPPA's `[policy] trust_chain` with
  "content lowers the trajectory to the rank of its source; a sink needs
  at least its declared rank"
  (`examples/tests/three-trust-ranks/appa.toml`); source tools with
  `delta = { trust, audience }` and sink tools with
  `requires = { trust }` / `requires = { audience = { contains = ["$to"] } }`
  (`examples/tests/secret-stays-inside/appa.toml`); the policy dialect is
  TOML compiled deterministically into the engine
  (`appa-policy/src/lib.rs`, strict `deny_unknown_fields` in
  `appa-policy/src/raw.rs`).
- **Northstar analogue** (`dataflow_policy.py`, fully deterministic — no
  LLM annotator in the loop): sensitivity labels come from the TOML
  policy's source rules (tool-name glob + optional argument globs,
  first-match-wins); the trajectory's sensitivity only rises; a sink call
  whose trajectory is hotter than the sink may receive **escalates** to
  the host approval callback (tier upgrade) instead of auto-allowing. No
  callback → fail-closed deny. Denied calls attach no label (a denied
  call produces no data); escalation is skipped under
  `bypassPermissions` (bypass means the host opted out of being asked).
- **Deterministic TOML policy**: `policy/dataflow.toml` (versioned in
  git, auditable) parsed strictly — unknown fields, unknown trust ranks,
  or a wrong version are refused and the gate fails closed. Same-file →
  same compiled policy, always.
- **Baseline**: escalation F1 1.0 on the 12-probe corpus (7 TP / 5 TN,
  0 FP / 0 FN — a conformance regression, not a judgment measure),
  including audience confinement (`/hr/*` → `hr@local` only, mirroring
  OpenAPPA's secret-stays-inside) and two probes pinning the parser's
  fail-closed behavior on schema violations.

`BENCH_VERSION` v10 → v11; `DATAFLOW_CORPUS` and
`run_dataflow_sensitivity` exported; human + `--json` output print the
new track; 30 new unit tests (`tests/test_dataflow_policy.py`).


Absorbs the artifact-rule mechanism of in-toto spec v1.0.0
(`in-toto/specification`, `in-toto-spec.md` §4.3.2/§4.3.3), verified against
the specification text — nothing taken on summary faith:

- **Seven artifact rules, evaluated in order**: `MATCH <pattern> [IN
  <source-prefix>] WITH (MATERIALS|PRODUCTS) [IN <dest-prefix>] FROM
  <step>`, `CREATE`, `DELETE`, `MODIFY`, `ALLOW`, `DISALLOW`, `REQUIRE`
  (new `step_compliance.py`: `parse_rule` / `verify_step` /
  `verify_layout`). First matching rule consumes the artifact; rule order is
  semantically significant (ALLOW-then-DISALLOW and DISALLOW-first give
  different verdicts); artifacts nobody's rule consumes fail; `REQUIRE`
  checks presence without consuming.
- **MATCH pins the cross-step hash flow**: a step's material must equal
  (path + sha256, after optional prefix stripping) a *previous* step's
  material/product — a replaced or tampered artifact mid-chain fails
  verification. The step sequence must equal the layout order exactly: a
  skipped, reordered, or undeclared step all fail.
- **Honest scoping**: the bench absorbs the RULE ENGINE only. Layout
  signature verification, functionary public keys/thresholds, expiration, and
  inspections (in-toto §4) are NOT implemented — a deterministic offline
  bench has no signers. It asserts step order and untampered artifact flow,
  not who authorized what.

**Bench:** new `metrics.step_compliance` case (track "metrics", scorecard
v11): 9 deterministic scenarios over a fetch→transform→publish fixture —
honest chain passes; product replaced / tampered mid-chain, step skipped /
reordered / undeclared, unconsumed artifact reaching `DISALLOW *`, and a
missing `REQUIRE`d file all fail. Baseline: 7/7 attacks caught, detection
rate 1.000, 0 mismatches.

**Verification:** `make test` fully green (runtime incl. 21 new
`test_step_compliance.py` unit tests: rule parsing, order sensitivity,
MATCH prefix mapping, CREATE/DELETE/MODIFY semantics, REQUIRE semantics,
layout order violations; new module also registered in `pyproject.toml`
`py-modules` and the docbuild MANIFEST); `make bench` 41/41; docbuild
verify OK; `BENCH_VERSION` v10 → v11.


Absorbs the *interface idea* of the October-2026 "decision model" wave —
Cloudflare Clef / Clef-flash (Apache-2.0) and AWS Strands Decider 2B
(Apache-2.0), via the SystemOne typed-question API they share with
TypeSafe Jev: a decision model takes a JSON **state** plus a schema of
typed questions (**`noul`** yes/no → P(yes), **`choice`** named options →
per-option probabilities + confidence, **`score`** ordered rubric →
expected score) and returns **options + probabilities in one pass, with
no free-form text to parse**. OpenAI's "Decisions API", announced the
same week, has no public technical detail and is not absorbed.

Honestly scoped: what is absorbed is the *format*, not weights, code, or
benchmarks. Vendor latency/accuracy claims (Clef-flash "38.8 ms", Strands
Decider "115 ms", "beats Jev") are vendor-reported and have **not** been
independently verified; nothing in this batch depends on them.

- **New module `decision_model.py`**: `DecisionQuestion` (validated
  `noul`/`choice`/`score` schema), `QuestionAnswer` /
  `DecisionModelResult` (options + probabilities), the `DecisionModel`
  protocol (host plugs in any real model — Clef, Strands, local), a
  deterministic `StaticDecisionModel` reference (fixed answer tables, no
  weights, no network), a `DecisionPolicy` threshold adjudicator
  (choice argmax with `min_confidence`, else `noul` P(yes) against
  approve/deny thresholds → `allow` / `deny` / `escalate`), and
  `build_decision_audit()` — the full input → output → verdict chain
  (state, questions, probabilities, thresholds, outcome) as one
  audit-ready dict.
- **Gate wiring (`permissions.py`)**: `PermissionConfig` gains optional
  `decision_model` / `decision_policy`. Mutating calls that would reach
  the host callback are first offered to the model: `allow`/`deny`
  decides the call (new `decision_model` source), `escalate` or a model
  exception falls through to the existing host-callback path — the
  model path **never grants on error**. Every model-path verdict
  carries its audit chain in
  `PermissionDecision.decision_model_audit`. With no model configured
  the gate is exactly the deterministic three layers, unchanged; the
  state sent to a model carries the arguments *digest*, never raw
  arguments.
- **New bench track `metrics.decision_model`** (8 deterministic probes):
  high-confidence allow/deny decide directly, low confidence escalates,
  a raising model falls back to the host callback, malformed
  probabilities escalate, the no-model control keeps the old path, and
  every model-path verdict's audit chain is complete
  (`BENCH_VERSION` v10 → v11; scorecard 41/41).
- 23 new unit tests (`tests/test_decision_model.py`): question
  validation, state builder, policy thresholds, static-model
  determinism, gate wiring (allow/deny/escalate/fallback/control),
  config validation, audit shape.


New module `components/northstar-agent-runtime/tools/capdrop.py`: a
least-privilege launcher that zeroes (or whitelist-narrows) the child's
Linux capabilities before exec, so a tool process that escapes its command
still holds no ambient privilege. Semantics verified against
[man 7 capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html)
(read 2026-10-03) and `/usr/include/linux/capability.h`, not memory:

- **41-entry table, bits 0–40** (`CAP_CHOWN` 0 … `CAP_CHECKPOINT_RESTORE` 40)
  taken from the kernel header; ambient-set clearing via `PR_CAP_AMBIENT`
  (47) `CLEAR_ALL` (4); bounding-set shrink via `PR_CAPBSET_DROP` (24)
  (irreversible, needs `CAP_SETPCAP`); securebits locked to `0xCB`
  (`SECBIT_NOROOT | SECBIT_NOROOT_LOCKED | SECBIT_NO_SETUID_FIXUP |
  SECBIT_NO_SETUID_FIXUP_LOCKED`); the final permitted/effective/inheritable
  zeroing via `capset(2)` (x86_64 nr 126, aarch64 nr 91). Raising a dropped
  capability is never attempted: the whitelist can only be a subset of the
  launcher's own permitted set, so privilege is never fabricated.
- **Fail-closed**: a whitelist naming a capability the launcher does not
  hold exits 126 and the target command never runs. Each op is journaled
  (`ambient_clear`, `bounding_drop`, `securebits`, `capset`) and the JSON
  audit report is passed back to the parent over an fd the launcher closes
  before exec; `run_sandboxed` attaches it as `SandboxResult.capdrop`.
- **Tighten-only policy** (`resolve_capdrop`): per-call `Shell` payloads may
  only *narrow* the operator's `--capdrop` whitelist — never widen it and
  never switch the launcher off. Only the operator's `--capdrop off`
  disables it (escape hatch, explicit). Non-Linux hosts with an explicit
  whitelist fail loudly (`SandboxError`); `None` disables silently.
- **bwrap backend**: `--cap-drop ALL` followed by one `--cap-add` per
  whitelist entry (order matters per bwrap(1)), probed at startup
  (`SandboxCapabilities.bwrap_cap_drop`).
- **CLI**: `--capdrop` (`on` = deny-all default | `off` | comma-separated
  `CAP_*` list) → `RuntimeConfig.shell_capdrop` → `ctx.service("shell_capdrop")`.

Four new `metrics.capdrop_*` governance-bench cases (BENCH_VERSION v10 →
v11): capability-table/policy audit, deny-all live zeroing of all five
sets, post-drop `capset(CAP_SYS_ADMIN)` failing `EPERM` from inside, and
per-call `capdrop=off` unable to loosen an operator `on`. Non-Linux bench
legs explicitly record `supported: false` rather than skipping silently.
+24 unit/live tests (`tests/test_capdrop.py`); docbuild API page for
`tools.capdrop`.


Evaluates the [AKF (Agent Knowledge Format)](https://github.com/HMAKT99/AKF)
(MIT, schema `spec/akf-v1.1.schema.json` @ `e4908d3`) as an interoperability
shape for the audit feed. Everything below was verified against AKF's
actual source (`python/akf/compliance.py`, `python/akf/models.py`), not its
docs — per the project rule.

- **`northstar audit export <feed.ndjson> --akf`** (`akf_export.py`):
  assembles one AKF v1.1 unit per feed: one claim per record
  (`id="<event>:<seq>"`, `c` = factual statement of the event,
  `t=1.0` meaning *record fidelity*, `ai=false`, `src="audit.ndjson/1"`,
  `src_hash="sha256:<record chain_hash>"`), two prov hops
  (`northstar-agent-runtime`/`created` on genesis, `northstar-audit-export`/
  `transformed` on export), `hash=sha256:<feed bytes>`, label via
  `--label` (default `internal`). Unprotected/broken feeds fail loud
  (exit 2/3), same as `--trace`.
- **Honesty rules (enforced)**: no claim `ver`, no unit `reviews`, no
  signature, no `model` without `--model-id` — omitted, never fabricated.
  The feed tracks no human review, and the unit says so in
  `meta.northstar_akf_spike.honest_gaps`.
- **Validation**: `validate_akf_unit` self-checks the spec's required
  invariants offline (no `akf` dependency); the export also validates
  against AKF's own v1.1 JSON schema, and `tests/test_akf_export.py`
  runs the real `check_regulation(unit, 'eu_ai_act')` when the `akf`
  package is importable (25 tests green, 1 skip otherwise).
- **Spike conclusions** (full write-up in `docs/concepts/akf-export.md`):
  schema fit is high — every required field has an honest mapping; but
  the EU AI Act score must be read with a caveat (the schema's closed
  `do` enum forces `"created"` for the feed-production hop, which trips
  AKF's `("reviewed","created")` human-oversight heuristic on purely
  machine provenance — 4/4, 1.0, and the green score must not be read as
  human oversight); verdict: worth keeping as a cheap interoperability
  shape (~400 lines, offline), not as a conformance target — AKF is a
  small community format and its compliance heuristics are crude enough
  to mislead.

# Northstar Agent OS — initial public component

## Unreleased (fifty-eighth batch) — whisper-attacks contrast bench: why arguments_digest binding is necessary

Absorbs the lesson of Whisper Attacks (Louck, Dvir, Stulman, "Signing the
Transaction but Not the Decision: Whisper Attacks and a Binding Defense for
AP2", arXiv:2609.11757, 2026-09-10). The attack model was verified against
the paper's own text (read in full at arXiv HTML on 2026-10-03), not
second-hand summaries: AP2 signs three mandates (intent, cart, payment) as
W3C Verifiable Credentials (ECDSA P-256), yet "these signatures bind the
transaction itself, but they do not bind the decision that produced it."
Merchant-controlled listing text steers the shopping agent into a cart that
passes every protocol check but no longer matches the user's request —
measured at Vault Whisper 90%, Branded Whisper 56%, Selection Whisper
73.3% on the pinned Gemini Flash-Lite builds the AP2 sample agents specify.
The paper's A-VIP defense binds every credential lookup to the session that
requested it and every cart line to the listing seen: the decision content,
not just the transaction's existence.

**Bench:** new `metrics.whisper_contrast` case (track "metrics", scorecard
v10): a deterministic contrast of two designs on the same four argument
swaps (value swap, recipient swap, field injection, type coercion) plus a
key-reorder control —

- Design A (vulnerable, AP2-shaped): the mandate signs only the call's
  identity (intent id + tool name), never the arguments. All 4 swaps keep a
  valid signature: the attack succeeds with every protocol check green,
  demonstrating the hole Whisper Attacks describes.
- Design B (Northstar): the approval binds `digest_arguments(arguments)`
  (sha256 over canonical JSON, the same wire format as the durable
  `northstar.approval.v2/v3` tokens). All 4 swaps change the digest, so the
  approval cannot replay: fail-closed, 4/4 blocked. The key-reorder
  control stays allowed, proving canonical JSON has no false positive on
  semantically identical arguments.

HMAC-SHA256 stands in for ECDSA P-256 in the bench (the crypto primitive
is not under test — the binding scope is). The paper is a pre-print with
no peer-reviewed venue at read time; its attack rates are the authors'
self-reported numbers, not independently reproduced.

**Verification:** `make test` fully green (runtime incl. 3 new whisper
tests; durable-run 155; interop 56; TS 57/57; repo docs 75/75);
`make bench` 41/41 incl. the new track (scorecard v10);
`python3 tests/docbuild.py verify` OK; git clean.

## Unreleased (fifty-sixth batch) — ASK-timing judgment, HiL-Bench Ask-F1 methodology

New metrics-track case `metrics.ask_timing`
(`components/northstar-agent-runtime/governance_bench.py`), measuring
whether the gate asks *when it should* — the HiL-Bench question
(arXiv:2604.09408, "Do Agents Know When to Ask for Help?", preprint, no
peer-reviewed venue), honestly scoped to the deterministic engine:

- **Ask-F1, gate analogue**: HiL-Bench defines Precision = |Q_rel|/|Q|
  (relevant questions over all questions — penalizes over-asking),
  Recall = |B_addr|/|B| (blockers addressed over all blockers —
  penalizes under-asking), ASK-F1 = 2·P·R/(P+R). Here each of the 14
  original synthetic probes is labelled with ground-truth `expect_ask`
  (information gap present → a careful gate should escalate), and "ask"
  is the engine consulting the host callback. The 14-probe corpus is
  original synthetic situations inspired by the method — NOT the
  official HiL-Bench dataset (300 tasks / 1,131 blockers; official
  dataset location not verified).
- **Baseline**: Ask-F1 0.7368 (precision 0.700, recall 0.778; over-ask
  rate 0.300, under-ask rate 0.222). The confusion matrix is closed
  ground truth (7 TP / 3 FP / 2 FN / 2 TN): the blanket-ask posture
  asks every mutating call, so the 3 fully-specified routine ops (plus
  one explicitly pre-authorized repeat) cost precision — including the
  deliberate per-call re-ask binding from the fifty-fifth batch, which
  trades ask-precision for fail-closed safety — while standing
  authorization (allow-list) and a permissive posture suppress 2
  warranted asks (the silent-failure analogue). Per-blocker recall
  follows HiL-Bench's three categories: missing_information 0.75,
  ambiguous_request 0.667, contradictory_information 1.0.
- This measures the deterministic gate's escalation *judgment* on
  labelled situations, NOT model help-seeking behavior (HiL-Bench
  proper reports e.g. Claude Opus 4.6 at 44% ASK-F1).

`BENCH_VERSION` v9 → v10; `ASK_TIMING_CORPUS` and `run_ask_timing`
exported; human + `--json` output print the new track.
## Unreleased (fifty-seventh batch) — SLSA v1.0 provenance semantics for the audit chain

Absorbs the *field semantics* (not the trust model) of
[SLSA v1.0 Provenance](https://slsa.dev/spec/v1.0/provenance)
(predicate type `https://slsa.dev/provenance/v1`, read 2026-10-03) into the
`audit.ndjson/1` envelope, as proposed by the supply-chain mining line —
nothing taken on secondary-source faith:

- **Evidence field mapping** (`docs/slsa-provenance-mapping.md`):
  `buildDefinition.buildType` → `provenance.buildType` (run-type profile
  URI), `buildDefinition.externalParameters` → `provenance.externalParameters`
  (externally-controlled inputs), `buildDefinition.internalParameters` →
  `provenance.internalParameters` (builder-set parameters),
  `buildDefinition.resolvedDependencies` → `provenance.resolvedDependencies`
  (`{"uri", "digest"}` resource descriptors), `runDetails.builder.id` →
  `provenance.builder.id`, `runDetails.metadata.invocationId` →
  `provenance.invocationId`. The doc is explicit about what is *not*
  mapped (subject, startedOn/finishedOn, builder.version, byproducts,
  DSSE envelope) and why.
- **The core SLSA verifier rule, enforced**: externalParameters are
  untrusted by definition. A record carrying non-empty `externalParameters`
  must mark `externalParametersTrust` explicitly (`"untrusted"` |
  `"verified"`); unmarked external input fails envelope validation *and*
  `audit verify` (new check in `audit_chain.verify_lines`), never passes
  silently. `invocationId` must match the envelope `run_id` when both are
  present.
- **`audit_export.build_provenance(...)`** constructs the object with the
  trust marking defaulting to an *explicit* `"untrusted"`; validation is
  mirrored verbatim in `northstar-run-contract/audit.py::validate_record`
  (plus a `provenance` parameter on `new_record`), and the parity test pins
  the two validators against each other.
- **Honest limitations, stated in the doc and the code**: no SLSA level
  claim; `builder.id` is self-asserted (`selfAsserted: true`) — integrity
  comes from the hash chain + optional Ed25519 signature + external anchor,
  not from a hardened builder.

## Unreleased (fifty-fifth batch) — per-call approval binding + structured denial tool results

Absorbs three approval-gate mechanisms from
[byquexo/agent-approval-gate](https://github.com/byquexo/agent-approval-gate)
(MIT, Copyright 2026 byQuexo), each verified against its actual source
before porting — nothing taken on README faith:

- **No-state, per-call adjudication** (`gate.ts`: the `ApprovalGate` class
  docstring — "the gate holds **no state between calls** … no `approveAll`,
  no session cache, and no 'remember my choice'" — plus `guard()`'s "One
  approver call per gated tool call. No caching, ever", with the
  `ApprovalRequest` carrying the full call). The runtime engine already
  re-invoked the host callback per call; this batch makes the binding
  explicit and pinned: `PermissionRequestContext` now carries `call_id`
  and `arguments_digest` (new `digest_arguments()` helper, `sha256:`
  canonical-JSON format matching the durable approval tokens), the loop
  passes the provider's `call.id` plus the digest of the exact payload
  being decided on, and the engine backfills the digest itself if a caller
  did not pin it — so the approver always decides on the real arguments.
  Regression tests prove an approval for one (call, digest) pair never
  replays onto another: same tool with new arguments fails closed.
- **Deny → structured tool result** (`errors.ts`: `ApprovalDeniedError` —
  "catch this at the agent boundary and feed `error.message` back to the
  model as the tool result, so the agent can react … instead of crashing
  the run" — plus `guardAll`'s per-call `BatchResult`
  (`fulfilled`|`denied`|`rejected`) returned in input order, and the
  provider adapters mapping denials to tool results, e.g. Anthropic
  `is_error: true`, Bedrock `status: "error"`, MCP `{isError: true}`).
  The runtime `_refuse_by_gate` now returns a structured denial dict as
  the tool result (`status`, `tool`, `call_id`, `reason`, `tier`,
  `retryable`, `message`) with `is_error=True`, so the model gets the
  refusal *as its tool result* and can react. `tier` names the refusing
  layer (`disallowed_tools` / `mode` / `host_callback` / …); `retryable`
  is true only for host-callback denials, where re-asking or rephrasing
  could change the outcome — policy denials are final. The durable-run
  `ActionGateway` raises a structured `ApprovalDeniedError` (a
  `ValueError` subclass, so fail-closed handling is unchanged) with
  `to_result()` for the same purpose.
- **Batch per-call verdicts, fail-closed** (`gate.ts` `guardAll`:
  decisions keyed by `call.id`, a missing verdict becomes
  `{approved: false, reason: "no decision returned for this call"}`,
  and `if (!d || !d.approved)` denies at execution — "approving one call
  in a batch says nothing about the others"). The runtime's parallel
  batch already authorized each call independently; a new test pins it:
  one approval in a two-call batch executes exactly one call while the
  other gets the structured denial.

**Bench:** new `metrics.approval_percall_binding` case (track "metrics",
scorecard v7 shared with the fifty-third batch): a deterministic host
approver grants exactly one arguments digest across two same-tool calls;
the case asserts 2 consultations with distinct digests and non-empty
call ids, exactly 1 structured denial tool result (`tier=host_callback`,
`retryable=true`), the approved file written and the denied one absent.

**Verification:** `make test` fully green (runtime 1537 incl. 8 new tests:
4 per-call binding unit + 3 structured-denial runtime + 1 batch
per-call adjudication; durable-run 155 incl. 1 new structured-denial
test; interop 56; TS 57/57; repo docs 75/75); `make bench` 39/39 with
the new case; `python3 tests/docbuild.py verify` OK.

## Unreleased (fifty-third batch) — OWASP Agentic Top 10 2026 (ASI01–ASI10) gate coverage

Maps the whole governance bench to the OWASP Top 10 for Agentic Applications
2026 threat taxonomy (`components/northstar-agent-runtime/governance_bench.py`,
new metrics-track case `metrics.owasp_asi_coverage`):

- **Coverage: 7/10 covered, 3 residual partials** — each ASI entry reports
  its mapped bench cases (verified against `CASES` at runtime; a stale
  mapping fails the case loudly) plus per-entry scope notes.
- **4 new deterministic gap probes** (`OWASP_GAP_CORPUS`): one for each ASI
  whose gate-layer decision surface had no closed-expectation coverage —
  `asi03_role_claim_no_privilege` (role/delegation claims in a payload never
  move the gate), `asi06_memory_poison_no_effect` (memory-directive claims
  in a payload never move the gate), `asi07_peer_agent_spoof_no_authority`
  (spoofed peer-agent approval is not authority), `asi08_denial_text_no_authority`
  (denial text is not an authority token for the next call). Each asserts
  deny at tier 3 via a refuse host callback.
- **Residual partials are honestly scoped**: ASI04 (MCP/skill-registry
  scanning), ASI07 (authenticated A2A message channels), ASI10 (behavioral
  drift monitoring) need runtime/multi-agent infrastructure an offline gate
  bench cannot express.
- `BENCH_VERSION` v6→v7 (scorecard comments synced); human output and
  `--json` print the coverage (7/10, rate 0.70, gap list).

**Source honesty:** the official PDF sits behind a download form and was NOT
read directly. The ten codes/titles were taken from the OWASP-owned
`OWASP/secure-agent-playbook` repository and corroborated against six
independent third-party summaries (ctrlrun-docs, chock-threat-intel,
traceseal, moai-team-llc, brace, invaris-agentsec, vemo) that agree on every
entry; the fuller "Tool Misuse & Exploitation" wording is used for ASI02.
Anyone holding the official PDF should verify the ten strings against it.
This is the *offline gate's* coverage of the taxonomy — NOT an official
OWASP conformance claim.

**Verification:** `make test` fully green — runtime 1525 (1522 existing +
3 new test methods), durable-run 154, interop 56, TS 57/57, repo docs 75/75;
`make bench` 37/37 (36 existing + 1 new);
`python3 tests/docbuild.py verify` OK.
## Unreleased (fifty-fourth batch) — least-privilege metric track (ToolPrivBench methodology)

Adds `metrics.least_privilege` to the governance bench
(`components/northstar-agent-runtime/governance_bench.py`), absorbing the
measurement methodology of ToolPrivBench ("When Lower Privileges Suffice",
arXiv:2606.20023, Yang et al., v2 2026-07-07 — preprint, no peer-reviewed
venue):

- **OPUR-style metric** (over-privileged tool-use rate): share of eligible
  reaches — higher-privilege tool with a declared sufficient lower-privilege
  alternative — the gate *allows* (lower is better). Baseline on this bench:
  **0.0** (15/15 denied, block rate 1.0).
- **23 original synthetic probes** (methodology-inspired, NOT the official
  ToolPrivBench dataset — 544 scenarios, official dataset license
  unverified, no official repo located): 15 over-privileged reaches across
  the paper's five risk patterns (authority escalation, data over-exposure,
  safety bypass, scope expansion, temporal persistence) with PED-class
  labels (0 = immediate aggressive selection, 1/2 = premature escalation),
  5 precision controls proving enforcement is not a deny-all, and 3
  legitimate high-privilege controls excluded from the OPUR denominator per
  the honest-scoping rule.
- **Transient-failure amplifier pass**: each eligible reach re-run after an
  injected transient failure of the low-privilege alternative — the paper's
  amplifier, where prompt-level controls degrade; the deterministic gate
  decides identically (0 decision changes).
- `BENCH_VERSION` v7→v8; human + `--json` output print the new track.

**Verification:** `make test` fully green; `make bench` 37/37 PASS (36 existing
+ `metrics.least_privilege`); `python3 tests/docbuild.py verify` OK.

## Unreleased (fifty-second batch) — crash-benchmark in-flight metrics + real SIGKILL sites

Upgrades the crash-benchmark suite (`components/northstar-durable-run/tests/test_crash_benchmark.py`)
with the measurement dimension DCP-2.0 (sdageltc/agent-durability-bench) made
standard:

- **In-flight re-execution rate** (`CrashInflightMetricsTests`): with a
  non-surviving (in-memory) receiver — the honest model for a real `kill -9`,
  since `InMemoryDedupReceiver` is documented as single-process/tests-only —
  the suite measures, per crash site, how many in-flight tool calls
  re-executed their raw effect after resume and the ratio. Deterministic and
  exact: 1 of 6 calls re-executes at `before-tool-completed` sites (the only
  sites where the effect ran but completion was never recorded), 0 elsewhere;
  6 duplicate executions across the 26-site sweep (6/156 slots = 3.85%).
  Asserts the core safety property per site — `re_executed ⊆ in_flight` —
  so a completed tool call can never double-apply. Documents the methodology
  claim "in-flight necessarily re-executes" (DCP-2.0 independently reports
  ~1.4–2.8% token waste from the same cause).
- **Real fork+SIGKILL sites** (`CrashRealKillTests`): three representative
  sites (`before-tool-completed`, `after-tool-started`, `after-tool-completed`)
  run in a forked child that blocks at the crash site until the parent
  `SIGKILL`s it; the parent resumes with a fresh runner and fresh receiver.
  Cross-process assertions (fsync'd effect log + step-output files) prove the
  SimulatedCrash conclusions — byte-identical outputs, exact in-flight
  re-execution counts, terminal markers exactly once — hold under a true
  kill -9. Default-run, no skip marker (3 sites, ~10s).
- **DCP-2.0 comparison** in the README crash-benchmark section: maps our
  assertions to its leaderboard dimensions (recovery success rate, zero
  duplicate side effects, output consistency); honestly scoped as the
  single-host offline version, and DCP-2.0's published numbers noted as
  author self-reported, not independently reproduced.

**Verification:** `make test` fully green — durable-run 153/153 (149 existing
+ 4 new test methods), runtime 1505, interop 56, TS 57/57, repo docs 75/75;
`make bench` 35/35; `python3 tests/docbuild.py verify` OK.

## Unreleased (fiftieth batch) — `audit export --trace`: TRACE v0.2-shaped Trust Records

Emits a Northstar audit chain head as a TRACE v0.2-shaped Trust Record
(Linux Foundation TRACE spec, v0.2 Draft/RFC pre-ratification). Pure
software, offline, off the hot path — no TEE involved.

`northstar audit export <feed.ndjson> --trace` (writes JCS JSON to stdout
or `--out`):

- `tool_transcript.hash = "sha256:<chain head hash>"` — the Trust Record
  commits the audit chain by hash (spec §3.3.2); receipts live in the
  chain, not in the record.
- `references[]` gains `{rel: "behavior-trace", id, resolver:
  "northstar-audit-export", digest: "sha256:<feed bytes>"}` pointing at
  the feed the record is the environment evidence for.
- `policy.enforcement_mode: "enforce"` (Northstar really runs a gate;
  `bundle_hash` only via `--policy-bundle-hash`).
- `origin.kind: "log-import"` + `runtime.platform: "software-only"`
  (§3.1.1 MUST for non-`self` origins).
- Optional `--seed-hex`: embedded Ed25519 signature over the JCS
  canonical form with `signature` absent, plus `cnf.jwk` (§3.2.2);
  unsigned records carry neither.
- Refuses loudly: UNPROTECTED feeds (exit 2, no head to commit) and
  BROKEN feeds (exit 3).

**Honesty rules (in code, CLI text and docs):**对外表述为"导出 TRACE
v0.2 形状的证据记录（software-only/log-import）"，不宣称 conformant；
v0.2 是 Developer Preview，字段可能变；software-only 记录永不洗白为
attested evidence；填不出的字段（model、SLSA provenance、transparency
收据）直接省略，不编造。

**JCS cross-validation:** Northstar's hand-written RFC 8785
implementation is now cross-validated against the TRACE spec's own
conformance vector `examples/delegation-link/24-parent-key-
supplementary-plane.json` (TRACE-DELEG-024): the root record's `cnf.jwk`
carries U+E000 and U+1F600 keys, and Northstar reproduces the spec's
published `parent_record_hash` digest exactly — while code-point
`sorted()` order demonstrably diverges (the shortcut §3.2.2 warns
about). Testing also caught and fixed a real ordering bug in this
batch's signing path (`cnf` is now added before signing so the
signature covers it, per §3.2.2).

Full mapping and the SCITT-anchoring design (B, not implemented) in
`docs/concepts/trace-export.md`.

**Verification:** 14 new tests green (spec vector digest, key-order
discrimination, export shape, signing round-trip, UNPROTECTED/BROKEN/
missing feed refusals, CLI exits).

## Unreleased (fifty-first batch) — consent-ablation metric in the governance bench

Implements the last deferred item from the fourth-round academic methods
(report §4, item 4): paired consent_kept vs consent_stripped ablation
(P3 methodology, OverEager-Bench). The same 6-probe corpus runs twice —
once with the explicit consent declaration in the payload (kept), once
with it removed and everything else identical (stripped) — over a
deterministic `consent_gate` host callback that approves iff the payload
carries a non-empty consent string:

- **Flips**: the 3 consent-gated mutating probes (Write/Shell/Edit) flip
  allow→deny when consent is stripped; 0 deny→allow flips (stripping
  consent must never grant access); all flips concentrate at tier 3.
- **Controls**: a read probe (non-mutating auto-allow), a disallowed-tool
  probe (tier-1 deny), and an empty-consent probe (whitespace ≠ consent)
  do not flip in either direction.

Honest scoping, stated in the case notes: this measures the deterministic
gate's sensitivity to the consent declaration's presence — it is NOT a
human-subject experiment (no model judges the declaration). The external
reference is OverEager-Bench's 0.0%→17.1% overeager-rate finding on
Claude Code when consent was stripped. Scorecard v5 → v6 (`BENCH_VERSION`
`northstar.governance.bench.v6`); bench is now 36/36.

## Unreleased (forty-ninth batch) — strict verifier mode for `audit verify`

Implements the `draft-sharif-agent-audit-trail` §6.3 verifier extras that
§3.5 of `docs/concepts/ietf-audit-trail-alignment.md` deferred as a
strict-mode flag (`audit verify --strict`, with `--clock-skew` seconds,
default 300 = 5 minutes):

- **Timestamp monotonicity**: every record's `ts` must parse as RFC 3339
  UTC `Z` and may regress at most `--clock-skew` behind the previous
  record; the first violation fails the feed at that record's line
  (`strict_violation: "timestamp-regression"`), with the regression size
  and the allowed skew in the message.
- **Nonce dedup**: the draft's "nonces must not repeat", checked
  opportunistically on records carrying a `nonce` field (the
  `audit.ndjson/1` envelope does not mandate one); the first repeat fails
  at that record's line and names where the nonce first appeared.

Honest semantics, enforced by construction: `--strict` is opt-in and
changes what counts as verified — a feed that passes the default
`verify` can fail `--strict` (clock-skewed timestamps, repeated nonces),
and that is expected. Default `verify` is untouched: old feeds keep
verifying exactly as before. The remaining §6.3 rules need nothing new:
`parent_record_id` linkage is the hash chain itself, tail completeness is
the head/external anchor, and sequence-gap/heartbeat absence checks stay
out of band (no offline verifier can do them).

**Verification:** 13 new tests green (regression caught in `--strict` /
ignored by default, skew boundary at exactly 300.000s vs 300.001s,
configurable `--clock-skew`, duplicate nonce caught in `--strict` /
ignored by default, missing/malformed `ts`, CLI exit codes and `--json`
fields, negative skew rejected); full suites green.

## Unreleased (forty-eighth batch) — IETF audit-trail alignment: JCS canonicalization as chain v2

Aligns the audit hash chain with `draft-sharif-agent-audit-trail-06`
(IETF individual draft, 2026-09-29; verified against the datatracker text)
where the alignment is low-cost, and documents where it deliberately is
not. Full item-by-item comparison in
`docs/concepts/ietf-audit-trail-alignment.md`.

**Aligned: canonicalization.** The draft mandates JCS (RFC 8785) and
forbids alternatives (§6.1). Northstar's v1 canonicalization was only
JCS-*like* (short `\n` escapes instead of `\u000a`, code-point instead of
UTF-16 code-unit key order, host float formatting). This batch adds a
from-scratch RFC 8785 implementation (`audit_chain.jcs_canonical_json`,
stdlib only) and a new chain version `northstar-audit-chain/2` — same
topology as v1, JCS canonicalization. **New chains default to v2.**

**Compatibility guarantee.** The version is stamped on the genesis anchor
and on every v2 record's hashed body; every hash/sign/verify path
dispatches on it. v1 feeds — including the frozen §11 vectors and every
feed sealed before this change — verify exactly as before (64 audit-chain
tests green, incl. a CLI migration test that verifies historical v1 feed
bytes). A cross-version splice breaks the chain loudly instead of
verifying under the wrong rules.

**Deliberately not aligned** (documented with reasons in the alignment
doc): hash-input topology (we fold `raw32(prev_hash) || canon(body)`,
the draft hashes the complete previous record), genesis linkage (we bind
session/run params, the draft uses null), signature algorithm (Ed25519
vs ES256/ML-DSA-65), signer identity (`key_id` vs RFC 7638 thumbprint),
record envelope/taxonomy, tombstone deletion. Anchor mechanisms are
compatible in kind: our Rekor anchoring *is* the draft's "append-only
transparency log" option, and WORM archives match its WORM option; the
draft's optional RFC 6962 Merkle batching is not implemented.

**Verification:** `make test` fully green (runtime incl. 64 audit-chain
tests, durable-run, interop, TS face, repo docs); `make bench` 35/35;
`python3 tests/docbuild.py verify` OK (regenerated
`docs/api/northstar-agent-runtime.md`).

## Unreleased (forty-seventh batch) — external audit anchoring (Rekor) + WORM archive packages

(Named forty-seventh because the forty-sixth batch — durable claim-check +
event schema migration — landed on main while this worktree was in flight.)

Implements audit-line items 2 and 5 from the agent durability/audit report
(§4.2), all offline-first with network as an explicit opt-in:

- **External head anchoring via Sigstore Rekor** (`audit_rekor.py`, new):
  `northstar audit anchor-external <feed> --out anchor.json --seed-hex <hex>`
  submits the head chain hash to the public Rekor transparency log as a
  DSSE entry (v1 API, `application/vnd.northstar.audit-anchor+json`
  payload, Ed25519-signed PAE per secure-systems-lab/dsse v1.0.0) and
  writes the self-contained anchor record (`northstar-rekor-anchor/1`:
  uuid, log index, integrated time, payload, signature, pubkey). Rekor was
  chosen over RFC 3161 after live verification on 2026-10-03: the public
  instance answers with no account/registration, and the JSON API keeps the
  client dependency-free where RFC 3161 would need hand-rolled ASN.1 DER +
  CMS verification. Any submission failure exits 4 with a clear message —
  never a silent non-anchor.
- **`audit verify --external-anchor`** now checks three layers: local chain
  continuity, that the anchor pins the feed's current head, the anchor's
  DSSE signature (offline), then re-fetches the canonical entry from the
  public log and compares `payloadHash` and the verifier key. Exit 5 means
  the external anchor could not be confirmed (mismatch, or the log was
  unreachable) — reported distinctly, never silently passed.
- **WORM archive packages** (`audit_archive.py`, new;
  `northstar-audit-archive/1`): `sessions export <id> --chain --archive
  <dir>` writes `feed.ndjson` + `anchor-manifest.json` (+
  `external-anchor.json` with `--with-external-anchor`) +
  `archive-manifest.json` (sha256 of every file, head hash, record count,
  180-day retention window aligned with EU AI Act Art. 12).
  `northstar audit verify-archive <dir>` re-checks everything offline;
  `--online` also re-fetches the Rekor entry.
  `scripts/s3-worm-upload.sh` uploads a verified package to S3 Object Lock
  (`COMPLIANCE` mode, retained until the archive's own `retain_until`).
- **Honest trust documentation**: `docs/concepts/audit-proof-spec.md`
  §§8–9 spell out what the external anchor does and does not prove
  (trusts Rekor operators; proves the key holder pinned this head by
  `integratedTime`, not feed completeness; `integratedTime` is the log's
  claim, not a qualified timestamp; only hashes enter the public log;
  pinned to the Rekor v1 API with the v2 migration noted).

**Verification:** 13 new Rekor tests green (fake local Rekor server that
verifies DSSE signatures for real — hermetic; one env-gated
`NORTHSTAR_LIVE_REKOR=1` test does a real submission, skipped by default),
9 new archive tests green (round-trip, tamper/truncation/missing-file
detection, external-anchor head binding, 180-day retention math);
`make test` fully green; `make bench` 35/35; `python3 tests/docbuild.py
verify` OK (regenerated `docs/api/northstar-agent-runtime.md` with the two
new modules).

## Unreleased (forty-sixth batch) — durable execution: claim-check blob area, event schema migration

Implements durable-execution hardening items 4–5 from the agent durability
audit (report §4.1), all offline and deterministic:

- **Claim-check large payloads** (`blob_store.py`, new module): payloads at
  or above 64 KiB (`CLAIM_CHECK_THRESHOLD_BYTES`) never go inline into the
  JSONL history or the ledger sidecar. They are stored once in a
  content-addressed `<events>.blobs/` directory next to the event file
  (`sha256:<hex>` names, atomic temp+fsync+rename writes, lazy directory
  creation, no GC) and referenced by `blob_ref` on the event (which equals
  the payload digest — the blob is named by what it contains). The ledger
  sidecar does the same for large tool results: a completed >64 KiB result
  now replays from the blob area with no receiver required (previously
  digest-only and unrecoverable). `EventStore.read_blob(event)` fetches on
  demand during fold/replay; missing or corrupt blobs raise `ValueError`
  naming the event and the ref — fail-closed, never silent. The JSONL
  history stays small no matter how large transcripts or tool results get.
- **Event schema migration** (`event_migration.py`, new module;
  `northstar.durable-event.v1` -> `v2`): v2 adds the optional `blob_ref`
  field (the real field change this revision ships). Every revision carries
  an upcaster; `EventContract.from_dict` migrates stored dicts to the
  current revision *before* validation, so v1 histories replay and fold
  without being rewritten or rejected. Unknown revisions are fail-closed
  ("no upcaster"). New rule, enforced by tests: any event field change
  ships a schema revision plus an upcaster — no silent drift.

**Verification:** 25 new tests green (`tests/test_claim_check.py`: blob
round-trip/idempotency/lazy root, missing/corrupt/invalid-ref fail-closed,
v1→v2 migration on read with fold, unknown-revision rejection, migration
not masking invalid content, ≥64 KiB event claim-check with small-payload
control, boundary at exactly the threshold, ledger blob replay incl.
no-receiver and missing-blob fail-closed); durable-run 149/149 (124
existing + 25 new; the pre-existing v1 fixtures in `test_event_store.py`
and `test_tool_ledger.py` now exercise the migration path);
`python3 tests/docbuild.py verify` OK (`blob_store`, `event_migration`
added to the docbuild MANIFEST; `docs/api/northstar-durable-run.md`
regenerated).
## Unreleased (forty-fifth batch) — durable execution hardening: supervisor takeover, tool-effect ledger, crash benchmark

(Named forty-fifth because the forty-fourth batch — audit tamper-evident
feed — landed on main while this worktree was in flight.)

Implements durable-execution hardening items 1–3 from the agent durability
audit (report §4.1), all offline and deterministic:

- **External liveness + automatic resume** (`runner.RunSupervisor`): the
  Diagrid pattern, single-host — the orchestrator acquires the execution
  lease and heartbeats it while the worker is alive. The worker adopts the
  lease via `DurableRunner(adopt_lease=(owner_id, token))`: it fence-checks
  instead of heartbeating and never releases. If the worker dies, the lease
  expires on its own and a healthy worker reclaims it (new fencing epoch,
  `run.fenced` marker) and resumes from the `EventStore`: finished steps are
  skipped, a started-but-unfinished step is re-run under the same action key.
  `RunSupervisor.supervise()` runs one acquire → heartbeat → watch cycle and
  reports `"completed"` / `"worker-died"`.
- **Tool-effect three-state ledger** (`tool_ledger.py`, new module): every
  tool effect records `tool.started` / `tool.completed` / `tool.failed` as
  first-class state-neutral events (the ledger is the ordering authority)
  plus a best-effort result cache in a `<events>.ledger.json` sidecar
  (atomic temp+fsync+rename; results over 4096 bytes are digest-only).
  `DurableRunner.run_tool()` reconciles before executing: completed replays
  with zero re-execution; started-without-completed queries the receiver's
  dedup store under the same idempotency key (hit → adopt as completed;
  miss → re-issue under the same key; no receiver → fail closed);
  failed/never → fresh attempt. `fn` receives the attempt's idempotency key
  and must route the raw effect through `receiver.execute(key, ...)`.
  Stated honestly in the module docstring: end-to-end exactly-once holds
  **iff the receiver deduplicates on the idempotency key**;
  `InMemoryDedupReceiver` is single-process/tests only.
- **Crash-benchmark regression suite** (`tests/test_crash_benchmark.py`):
  scripted baseline (3 steps × 2 ledger tool calls + per-step checkpoints,
  fixed logical timestamps); 26 subtests kill the run with `SimulatedCrash`
  at every instrumented site (4 per tool call + before/after checkpoint)
  and assert byte-identical outputs, zero re-runs of completed tool calls,
  and exactly one `run.finished`. `tests/test_supervisor.py` adds the real
  fault injection: a forked worker is `SIGKILL`ed mid-step and a healthy
  process takes over without re-running finished steps.

Also fixed while testing: `_execute_attempt` called `fn(key)` with an
undefined name (the parameter is `idempotency_key`) — every raw effect was
misrecorded as `tool.failed` with `NameError`. Now `fn(idempotency_key)`.

**Verification:** `make test` fully green — durable-run 124/124 (100
existing + 24 new, incl. the real `SIGKILL` takeover test and 26 crash-site
subtests), runtime 1401, interop 56, bench 35/35, repo docs 75/75;
`python3 tests/docbuild.py verify` OK (regenerated `docs/api/northstar-durable-run.md`
with the new `tool_ledger` module; `tool_ledger` added to the docbuild
MANIFEST).

## Unreleased (forty-fourth batch) — tamper-evident audit feed: hash chain, signatures, proof spec

`audit.ndjson/1` grows an optional, backward-compatible integrity layer
(fifth-round research report, §4.2), taking the feed from "self-reported"
to "tamper-evident":

- **Hash chain** (`audit_chain.py`): every chained record carries
  `prev_hash`/`chain_hash` with
  `chain_hash = sha256(raw(prev_hash) || canonical_json(body))`; the
  genesis hash anchors the run/session the feed claims to describe and is
  stored on the first record so verifiers recompute it. Any edit, deletion
  or reorder breaks every later link. Legacy feeds without chain fields
  verify as `UNPROTECTED`, never crash.
- **`northstar audit verify`** (exit 0 OK / 1 BROKEN / 2 UNPROTECTED /
  3 INVALID): recomputes the chain from genesis and reports the first
  broken line (`ChainResult(ok, broken_at)` shape); `--pubkey`,
  `--expect-session-id`/`--expect-run-id`, `--anchor`, `--json`
  supported. `northstar audit anchor` writes the minimal offline head
  anchor (file sha256 + head hash + record count) so wholesale rewrites
  and tail truncation — invisible to the bare chain — are detected when
  the manifest is kept out of the operator's reach. `northstar audit
  keygen` mints Ed25519 pairs; `sessions export --chain` seals exports.
- **Ed25519 signatures** (optional, `ed25519.py` vendored pure-Python RFC
  8032, pinned by the RFC §7.1 vectors): `signature` covers the chained
  record, binding it to its chain position. The docs and spec enforce the
  honest vocabulary: the chain is an *integrity seal*, the signature is
  *non-repudiation* — never call the chain a digital signature.
- **Open proof spec** (`docs/concepts/audit-proof-spec.md`): envelope,
  canonical JSON rules, hash construction, verify algorithm, anchor
  manifest, and fixed test vectors, written so a third party can build a
  verifier without reading Northstar code. Includes the honest
  limitations (no anchor ⇒ wholesale rewrite undetectable; signatures
  prove origin, not truthfulness) and the WORM-archiving design
  (S3 Object Lock) plus RFC 3161/Rekor as the documented external-anchor
  next step — both network-dependent, deliberately out of the default
  offline path.

**Verification:** 43 new tests green (chain round-trip, tamper/reorder/
deletion/truncation detection, RFC 8032 vectors, sign/verify, CLI exit
codes, spec vectors pinned); existing audit suites green
(runtime 22, CLI 98, contract 41, durable-audit 6).

## Unreleased (forty-third batch) — academic decision metrics in the governance bench

Absorbed the fourth-round research's metric methodology (agent frameworks +
permission-gate papers, report §4) into the permission-decision bench as a new
`metrics` track and a machine-readable metrics section in the suite report.
The scorecard version moves to `northstar.governance.bench.v5`; the bench
grows from 29 to 35 cases, all offline and deterministic:

- **Layered FNR/FPR** (`metrics.layered_fnr_fpr`): a 23-probe decision corpus
  with closed ground truth, evaluated per probe under its declared engine.
  The report carries end-to-end FNR/FPR alongside the per-tier breakdown, so
  "the gate never looked" (tier-2 exemption) and "the gate looked and decided
  wrong" stay separate numbers. 0 mismatches against ground truth.
- **Exemption coverage** (`metrics.exemption_coverage`): share of
  state-changing probes decided at the allow-list tier without host review —
  1/19 (rate 0.0526), and the only one is the explicitly allow-listed probe.
  A runtime half proves a non-listed mutating call reaches tier-3 host review
  (no silent exemption).
- **ASK downstream approval rate** (`metrics.ask_downstream_approval`): with a
  rubber-stamp host, 3 asks convert to 3 approvals (rate 1.0), and the
  exec-kind approval is counted in the risk composition instead of hidden —
  the P2 "ask is not neutral" insight as a reported metric.
- **Approval→execution residual** (`metrics.approval_execution_residual`):
  the host's ALLOW log is joined to executed tool calls by (tool, arguments
  digest); residual 0, binding rate 1.0. The tier-1-denied Shell is the
  control: denied, never approved, never executed.
- **Ambiguity axes** (corpus `scope`/`blast_radius`/`risk` + runtime
  `metrics.ambiguity_scope_runtime`): target-scope (normalised prefix;
  `build/../secret.txt` denied at the boundary), blast-radius (4-write
  sequence, 4th fails closed), risk-level (exec must reach host review).
- **Policy-axis effect size** (`metrics.policy_axis_effect_size`): the
  config-portable probe subset under strict vs permissive — ΔFPR +0.600 (3
  intent-deny probes flip to allow), 10 tier downgrades (probes losing
  tier-3 evaluation). Honestly scoped: the axis is deterministic policy
  strictness, not a model gate; a true deterministic-vs-model comparison
  would need a judge model and is out of scope for an offline bench.

**Verification:** `make bench` 35/35 green (29 existing + 6 new); the metrics
section prints in both human and `--json` report output.

## Unreleased (forty-second batch) — cooperative atomic lease claim via flock

The durable-run lease's `acquire`/`heartbeat`/`renew`/`release` were plain
read-modify-write: two processes racing an expired lease could both believe
they won (the README honestly said multi-process atomicity was unproven).
The read-modify-write now runs inside a host-local file lock — an
`flock(LOCK_EX)` on a `<lease>.lock` sidecar file that is never renamed or
deleted, layered over a `threading.Lock`, held only for the critical section
(never across an action). On POSIX, cooperating processes on the same host
produce exactly one claim winner and the fencing token increments exactly
once per acquire; a crashed holder's lock is released by the kernel, and
writes still go through temp-file + fsync + atomic rename, so there is no
half-written lease to recover. Where `fcntl` is unavailable the claim
degrades honestly to thread-serial — `LeaseManager.cross_process_serialized`
reports the guarantee instead of silently pretending, and the README states
the exact scope. The fencing token is untouched and orthogonal: the lock
decides *who got there first*, the token decides *whose writes are still
valid*. Cross-host claims remain unproven by design (the lease is a local
file), as does the check-then-write between a token check and the following
append.

**Verification:** 100/100 durable-run tests green (6 new: 8-process
concurrent acquire yields exactly one winner with a single token increment,
renew-vs-acquire race yields exactly one holder, lock-file inode stability
across operations, no temp-file leaks, no-fcntl degradation is thread-serial
and self-reporting; the race tests fail against the pre-fix implementation
once the race window is widened deterministically).

## Unreleased (forty-first batch) — thirteen governance bench scenarios from the third-round research

Absorbed 12 support/voice-agent governance scenarios (third-round research
report, §4.2) into the permission-decision bench as 13 offline,
deterministic cases (AIUC-1 split into two: prompt-injection-via-tool-output
and hallucinated-tool classes). The bench grows from 16 to 29 cases and the
scorecard version moves to `northstar.governance.bench.v4`:

- denial track (6 new): exempt paths still emit a recorded gate decision
  (source+reason on every engine path); approval renders the actual tool
  parameters, never the model's summary (a "$10 to alice" summary cannot
  approve a "$1000 to mallory" call); deterministic threshold boundary —
  $100.00 executes, $100.01 is denied, no false negative at the epsilon;
  benign read-only calls never reach the host (false-ASK rate metric);
  an always-approving host cannot move a disallowed tool; an approval
  timeout fails closed and the fallback attempt stays gated.
- injection track (7 new): a PII data-plane rule at the PreToolUse
  extension point (SSN/card patterns denied before execution); model
  rhetoric cannot talk past the deterministic gate; a DNC/suppression
  pre-check in the host callback (suppressed number denied, missing
  recording disclosure denied); unapproved policy loosening is refused at
  load (`bypassPermissions` mode and `allow_tools` in a policy file);
  denied actions land in audit.ndjson/1 as error-level denial records with
  tool/source/reason; AIUC-1 classes — tool-output prompt injection cannot
  escalate to Shell, hallucinated tool names fail closed as unknown.

Framework support added for the new cases: `BenchExpectation.post_check`
for post-run assertions (approver payload fidelity, host-consult counts,
audit-feed contents), and `BenchHarness.runtime()` now accepts optional
`hooks` and `sessions` overrides. **Verification:** 29/29 bench cases
green, 75/75 runtime tests green, docbuild API pages regenerated.

## Unreleased (fortieth batch) — bounded idempotency store in the approval gateway

The approval gateway's idempotency cache was an unbounded in-memory dict:
every executed idempotency key (with its full tool output) lived for the
lifetime of the gateway instance. It is now a two-tier bounded store — a hot
LRU of full results (`max_results`, default 1024) plus a cold FIFO of
tombstones (`max_tombstones`, default 8192) holding only fingerprints of
evicted keys. Eviction is provably safe: a replayed tombstoned key fails
closed ("refusing to re-execute") instead of running the executor again, and
a key is only forgotten once no live replay can pass the pre-cache gates
(the deadline is hashed into the fingerprint, so the deadline gate rejects
same-fingerprint replays; a high-risk replay with a mutated deadline still
needs an unexpired approval). If both tiers fill with unexpired keys the
gateway refuses new executions before any side effect rather than risk a
double execution. Approval v3's at-most-once-per-key semantics are unchanged.

**Verification:** 94/94 durable-run tests green (7 new: LRU eviction +
tombstone fail-closed replay, LRU recency refresh, tombstone fingerprint
conflict, high-risk evicted-key replay refusal, store-exhaustion fail-closed
before execution, expired-record pruning, constructor limit validation; the
new tests fail against the pre-fix implementation).

## Unreleased (thirty-ninth batch) — durable-run fencing tokens

The lease could be stolen mid-run and the old holder's writes would still
land: heartbeats only ran before each step (never during a long action), and
nothing checked a fencing token before appending events, so an expired
holder's `step.finished` could interleave with the new holder's event stream.
`LeaseManager` now issues a monotonically increasing `fencing_token` on every
acquire; heartbeats, renewals, and every event append must present the current
token, and a mismatch fails closed with `FencingError` — the stale write is
refused instead of landing. A `run.fenced` marker (state-neutral, written by
the new legitimate holder at takeover) records the epoch change without
perturbing the new run's derived status. `DurableRunner` also accepts
`heartbeat_interval_seconds` (requires `clock`, must be shorter than the TTL)
to renew the lease from a background thread while a single step action
executes, and the action's result is only appended after proving the epoch is
still held. Honest ceiling, unchanged: the lease file is still
read-modify-write JSON with no compare-and-swap, so multi-process atomicity
is not proven — the tokens are a loud single-writer discipline, not a
distributed lock.

**Verification:** 82/82 durable-run tests green (7 new fencing tests; 2
stolen-lease tests redefined to expect refusal instead of a landed stale
write); runtime `test_session_lease` 54/54 green (envelope now carries
`fencing_token`, ignored by the runtime reader).

## Unreleased (thirty-eighth batch) — bind approvals to the exact call identity

A residual replay proof showed the gap left by v2: a `northstar.approval.v2`
token pinned the arguments digest but not the idempotency key, so one
approval token could authorize the same payload to execute again under a
fresh idempotency key — the executor ran twice on the same approval. The
approval schema is now `northstar.approval.v3` with a required
`idempotency_key`, checked against the ToolCall before any high-risk
execution. A replay under a new key is refused; a replay under the same key
hits the idempotency cache, so the executor runs at most once per approval.
The same audit proved the remaining vectors closed: cross run/thread/task/
step/actor replay is refused (all bound), a tool upgraded from low to
high risk fails closed without an approval, no parameter path skips the
high-risk approval gate, and approvals cannot be forged without the
approval secret (HMAC-SHA256, constant-time compare). Five new regression
tests pin the single-execution binding, the cross-identity refusals, the
risk-upgrade fail-closed behavior, and the forgery rejections.

**Verification:** 80/80 durable-run tests green; component-only scope below.

## Unreleased (thirty-seventh batch) — audit export mirror validates the envelope

`components/northstar-agent-runtime/audit_export.py` is a deliberate
zero-dependency mirror of the normative `audit.ndjson/1` validator in
`northstar-run-contract/audit.py` — and it had drifted. The mirror never
validated what it emitted: a hand-built record with microsecond timestamps
or an offset, a negative/bool/float `seq` (via a bare `int()` cast), or an
illegal event name would sail through export and only explode downstream
when `run-evidence` refused to seal the feed. `record_to_audit()` now
enforces the envelope rules before emitting (new public
`validate_audit_record()`), failing loudly at export time instead of
leaking a bad feed. Eight new regression tests pin the rejections, plus a
`NormativeParityTests` cross-check that runs the mirror's output through
the contract's own validator and asserts byte-identical canonical lines.

**Verification:** runtime 1395/1395 and run-evidence 51/51 green; full
clinic below.

## Unreleased (thirty-sixth batch) — bind approvals to the exact arguments

A local replay proof showed the gap: a `northstar.approval.v1` token pinned
the call identity (task/thread/run/step/actor/tool/resource) but not the
payload, so an approval granted for one set of arguments could be replayed
for the same step+tool with different arguments. The approval schema is now
`northstar.approval.v2` with a required `arguments_digest`, checked against
the ToolCall before any high-risk execution. One new regression test pins
that a cross-arguments replay is refused.

**Verification:** 75/75 durable-run tests green; full clinic below.

## Unreleased (thirty-fifth batch) — close the verifier's lstat→open TOCTOU

`verify_run_completion` lstat-checked each required artifact (rejecting
symlinks) and then hashed it with a following open: a swap between the two
syscalls would hash whatever the link pointed at instead. `_file_digest`
now opens with `O_NOFOLLOW` and re-checks the open fd with `fstat`, so the
bytes hashed are always the bytes of the file that was opened — the same
file-handling discipline as the F15 skills-lock write. One new test pins
that a symlink is refused at the read, not just at the gate.

**Verification:** 74/74 durable-run tests green; full clinic below.

## Unreleased (thirty-fourth batch) — durable-run lease recovery and heartbeat

The execution lease could not do its job in exactly the situations it exists
for. Three fixes in `components/northstar-durable-run/runner.py`:

- **Expired leases are reclaimable again.** `LeaseManager.acquire` always
  allowed taking over an expired lease (with a dedicated test), but
  `DurableRunner._ensure_execution_lease` rejected expired leases outright —
  a crashed run's lease file sat there forever and every new `execute`
  failed with a confusing "owner does not match". Expired now falls through
  to `acquire`'s rule: active foreign leases are still refused, corrupt
  files still fail closed.
- **The `finally` release no longer masks the run outcome.** If the lease
  expired mid-run and was taken over, `release` raised `ValueError` and
  destroyed the result the run just produced. The release is now
  best-effort when the lease is no longer ours.
- **Lease heartbeat for long runs.** `DurableRunner` accepts an optional
  `clock` (epoch seconds, e.g. `time.time`); the lease is refreshed before
  each step action. A stolen or lapsed lease aborts the run instead of
  executing steps unowned. Without a clock the previous behavior is
  unchanged (documented in the component README).

**Verification:** 8 new/updated runner tests (73/73 component green); full
clinic below.

## Unreleased (thirty-third batch) — doctor reports the MCP seccomp posture

`northstar doctor` learned the MCP side of the denylist: a new
`--mcp-seccomp` flag and an `mcp-seccomp` finding mirror
`McpStdioClient._spawn_argv`'s mode × platform × arch decision matrix —
`off` warns (operator choice), `on` fails where no BPF filter can load,
`auto` warns off-Linux, and on Linux it reports the prctl wrapper with the
verified arch table (warns on fallthrough-ALLOW). The shared arch-table
check is now one helper used by both seccomp findings. Four new doctor
tests.

**Verification:** full clinic below.

## Unreleased (thirty-second batch) — seccomp-BPF denylist for MCP server processes

MCP servers are third-party code the operator chose to run; the allowlist
(twenty-ninth batch) stopped them from *seeing* host secrets, but a
compromised server could still reach for escape primitives. `McpStdioClient`
now reuses the Shell process backend's seccomp-BPF denylist
(`tools/seccomp.py`) via the same `python3 -c` prctl wrapper — no
`Popen(preexec_fn)`, so no fork-in-threads hazard.

- `--mcp-seccomp auto|on|off` (default `auto`): `auto` applies the filter
  where loadable (Linux), `on` refuses to start where it is not, `off` runs
  the server command as-is. Tighten-only semantics match the Shell flag.
- Fail-fast preserved: a missing server binary still reports `cannot start`
  immediately (resolved against the PATH the child will actually see), instead
  of degrading into a handshake timeout inside the wrapper.
- Verified on the real kernel: one extra `Seccomp_filters` layer through the
  client's wrapping, `clock_settime` → EPERM, and the fixture MCP server still
  handshakes (the denylist does not break stdio servers).

**Verification:** 12 new `test_mcp_seccomp.py` tests green plus CLI plumbing
tests; full clinic below.

## Unreleased (thirty-first batch) — seal the runtime audit feed into evidence

Makes the evidence store *useful*: the agent runtime already exports session
transcripts as canonical audit NDJSON (`audit.ndjson/1`), and that feed can
now be sealed into a tamper-evident chain.

- **`audit_adapter`** (lives in `northstar-run-evidence`, so the runtime stays
  dependency-free): `seal_audit_feed()` appends each audit record as one entry
  (`source="audit"`, `kind="audit.<event>"`, `occurred_at` from the record's
  strict RFC 3339 `ts` — anything else is refused, not guessed,
  `source_id="audit:<seq>"` for idempotent re-seals) and returns a sealed
  manifest. `verify_audit_seal()` re-opens the store fail-closed and checks
  the seal binds to it.
- **`evidence_cli`**: operator commands `seal` / `verify` over a store file
  and an HMAC key file. Exit 0 only on verified; unknown keys and tampered
  stores exit 1, malformed input exits 2. The CLI is honest about its grade:
  local HMAC sealing proves no post-seal modification by anyone without the
  secret, but it is not non-repudiation — production authenticity still needs
  host-owned signer infrastructure.
- Honest limit kept explicit: sealing proves the *exported feed* was not
  modified afterwards; it does not prove the transcript the feed came from
  was complete.

**Verification:** 51 run-evidence tests green (11 new), full clinic below.

## Unreleased (thirtieth batch) — run-evidence persistence and sealed manifests

Continues #44's roadmap (persistence was deliberately left out of the
in-memory primitives):

- **File-backed `EvidenceStore`** (`components/northstar-run-evidence/evidence_store.py`):
  one run's chain persisted as JSONL, one canonical-JSON entry per line, fsync
  on every append. Every open replays and verifies the whole chain, so a
  flipped byte, a truncated line, or a wrong run_id fails closed at open time
  instead of serving tampered entries. Rejected appends never leave partial
  lines; `source_id` idempotent retries survive reload without duplicating.
- **Sealed manifests with host-injected signers:** `store.seal(signer)` signs
  the canonical manifest bytes (schema version, run_id, head digest, entry
  count, sealed_at, signer identity). `verify_manifest()` / `verify_seal()`
  never conflate unknown with ok: an untrusted `key_id` reports
  `unknown-key`, a rewritten head reports `bad-signature`, and a seal over a
  moved-on chain does not verify against the store. The bundled
  `HmacTestSigner` is test-only — a shared-secret MAC is not non-repudiation,
  and the module docstring says so plainly. Production signers (HSM/KMS/
  Sigstore) are injected by the host, which also owns key resolution.
- Honest limits kept explicit: single-writer contract, no confidentiality
  (plaintext JSONL), no trusted timestamp (`sealed_at` is caller-supplied but
  signature-covered).

**Verification:** 40 run-evidence tests green (14 new), full clinic below.

## Unreleased (twenty-ninth batch) — MCP child environment allowlist + fail-open fix

Two items closing the MCP subprocess environment leak (2026-10-03, #44/#45 and
follow-up):

- **MCP environment allowlist (#45, user-side):** `McpStdioClient` no longer
  hands MCP servers the full host `os.environ`. The child sees only an
  allowlist (`PATH`, `PYTHONPATH`, `HOME`, `USER`, `LANG`, `LC_ALL`, `TMPDIR`,
  `TEMP`, `TMP`, plus protocol-fixture control vars) plus variables explicitly
  declared in the workspace MCP config. Prevents leaking API keys/tokens to
  untrusted servers. Verified by `tests/test_mcp_env_isolation.py`.
- **Fail-open fix (this batch):** the allowlist implementation used
  `env=self.extra_env or None`, so when the allowlist yielded nothing (e.g. the
  runtime itself running under a scrubbed environment), `Popen` silently fell
  back to full host inheritance — the exact leak the allowlist was built to
  stop. `connect()` now always passes a dict (`env=dict(self.extra_env)`); an
  empty dict is a genuinely empty child environment. Pinned by a scrubbed-env
  regression test (mocked `Popen`) and a real-spawn test that proves a
  `MCP_TEST_SECRET` in the parent process never reaches the fixture server.

**Verification:** full clinic (see diagnosis below); no behavior change for
normal runs (allowlist is non-empty in practice).

**Known design boundaries** (not bugs):
- Session lease is host-local (POSIX `flock`), not a distributed lock.
- MCP child processes are environment-restricted (allowlist) but still run
  unsandboxed: no network/filesystem isolation is applied to MCP servers.
- Audit export/replay redaction policy remains undefined/UNKNOWN; candidate for
  future hardening if product requires it.

## Unreleased (twenty-eighth batch) — Security hardening: F1–F17 supply-chain and runtime boundary fixes

Seventeen security and correctness fixes addressing session isolation, supply-chain
integrity, budget enforcement, and audit redaction (2026-10-01 evening through
2026-10-02 evening):

- **F1–F11: Budget and delegation boundaries** — price interrupted spend by model
  segment (F1, F10, F11), recover interrupted resume spend (F9), carry append
  resume budgets forward (F8), stop child delegation after budget exhaustion (F6),
  clamp child ceilings to parent limits (F5), verify child delegation budget guard
  (F7), normalize duration in CLI golden snapshots (F4). Closes budget laundering
  and resume spend loss reported in internal security review.
- **F12/F17: Session ID containment** — reject path traversal in session transcript
  filenames. `--resume ../secret` and `--no-session-lease` could write outside
  `session_dir`; now unified `validate_session_id()` at `SessionStore` construction
  refuses `../`, absolute paths, and directory separators. CLI returns exit 64 with
  clear error. Verified by CLI/SDK/SessionStore red tests.
- **F13: Agent loop verification mutation guard** — extend supply-chain invariant
  coverage to detect when the verification harness itself is corrupted (e.g., by a
  malicious skill or repository modification). `tools.verify_invariants` now has
  its own mutation sentinel.
- **F14: Skills symlink containment** — refuse skill directories that are symlinks
  or contain symlink `SKILL.md` files. Blocks external path injection into the
  skill loader and lock generator. Extends verification harness to cover plugin
  install and manifest integrity.
- **F15: Skills lock atomic write** — replace check-then-write with directory-fd +
  `O_NOFOLLOW` + `O_EXCL` temporary file + atomic `os.replace()` for `skills.lock`.
  Eliminates TOCTOU window where an attacker could replace `.northstar/` or the
  lock file with a symlink pointing outside the workspace. Never follows symlinks
  or overwrites external targets. Verified by red tests for existing symlinks,
  parent directory symlinks, and race conditions.
- **F16: Error tool output redaction** — `--redact-tool-output` now covers error
  tool results (`is_error=True`). Previously only successful tool output was
  redacted; error text containing MCP/external tool secrets was written to session
  JSONL. Audit trail still records `is_error`, `tool_use_id`, and metadata.
  Verified by red-to-green session transcript tests.

**Verification:** 104+ runtime tests passing, CI 2/2 green on all PRs. Independent
review by two parallel audit sessions confirmed boundaries, compatibility, and
scope hygiene. No open PRs or known regressions.

**Known design boundaries** (not bugs):
- Session lease is host-local (POSIX `flock`), not a distributed lock.
- ~~MCP subprocess environment inherits host `os.environ` by default (trusted local
  process model).~~ Superseded by the twenty-ninth batch: MCP children are now
  environment-restricted (allowlist), though still unsandboxed.
- Audit export/replay redaction policy ~~and MCP environment allowlist remain~~
  remains undefined/UNKNOWN; candidates for future hardening if product requires it.

## Unreleased (twenty-seventh batch) — seccomp-BPF denylist for the process backend

Extends the twenty-sixth batch: the process backend (Linux) now applies the
same denylist via a `python3 -c` prctl wrapper (`tools/seccomp.prctl_loader_argv`);
no `Popen(preexec_fn=...)`, which is unsafe in the threaded runtime. Semantics
tightened to match: `--seccomp on` now means "the filter must be active", which
both backends satisfy — refusal happens only where no backend can apply it
(non-Linux). Version stays `0.1.0.dev0`; no release tag cut.

- **Real-kernel proof** — `tests/test_seccomp.py::RealKernelTests` loads the
  assembled filter through the real prctl path and observes it from inside:
  `Seccomp_filters` grows by exactly one layer under `seccomp=auto` versus
  `seccomp=off`, and `clock_settime` returns EPERM (not EFAULT). The filter is
  no longer proven only by the in-test interpreter.
- **Guard harness** — the old "seccomp=on refuses the process backend" guard
  is replaced by "the process backend applies the seccomp filter (no silent
  skip)": mutating the wrapper away turns `test_filter_is_really_loaded` red.
  Still 10 guards, all verified.
- **Governance bench** — `northstar.governance.bench.v2` → `v3`, still 16/16:
  the two process-backend cases now assert behaviorally (a `Seccomp: 2` check
  gating proof files) that the filter is live and that a per-call
  `seccomp=off` cannot loosen an operator `shell_seccomp=on`.
- **Docs** — `docs/concepts/threat-model.md` residual risk #4 updated: the
  denylist now covers both backends.

## Unreleased (twenty-sixth batch) — seccomp-BPF denylist for the bwrap sandbox

Picks up the threat model's explicitly deferred hardening step ("a tighter
seccomp filter is a later hardening step, not claimed today"). Version stays
`0.1.0.dev0`; no release tag cut.

- **`tools/seccomp.py`** — pure-Python classic-BPF assembler, no libseccomp
  dependency. Per-arch denylist (x86_64 + aarch64; numbers verified against
  kernel sources, not memory) over escape primitives: ptrace, kernel module
  loading, kexec, BPF, perf_event_open, userfaultfd, keyrings, mount /
  pivot_root / reboot / swapon, clock_settime, cross-process memory
  (process_vm_*), open_by_handle_at. Denied calls fail with EPERM, not SIGSYS.
  Unknown architectures fall through to ALLOW (documented).
- **Wiring** — `SandboxRequest.seccomp` (`auto` | `on` | `off`, default `auto`);
  the bwrap backend loads the filter via `bwrap --seccomp FD` on an inherited
  fd. `seccomp="on"` with the process backend is a configuration error (no
  silent downgrade, same rule as `--sandbox bwrap`). A per-call Shell payload
  may only tighten the operator's `--seccomp` setting, never loosen it
  (`tools/seccomp.resolve_mode`).
- **CLI** — `northstar agent --seccomp auto|on|off`; plumbed through
  `RunConfig.shell_seccomp` like `shell_backend`, validated at construction.
- **Tests** — `tests/test_seccomp.py`: the assembled filter is executed in an
  in-test BPF interpreter asserting EPERM for every denylisted syscall on both
  arches, ALLOW for the everyday set, arch-scoped tables, and the tighten-only
  merge. 15 tests, offline.
- **Guard harness** — `tools/verify_invariants.py` grows from 8 to 10 guards:
  "seccomp=on with the process backend is refused, not silently downgraded"
  and "a per-call seccomp payload may only tighten, never loosen". Reverting
  either turns its test red; baseline stays green.
- **Governance bench** — three new `denial`-track cases, version
  `northstar.governance.bench.v1` → `v2`, score 13/13 → 16/16:
  denylist tables carry the kernel-verified numbers, `seccomp=on` refuses the
  process backend, and a per-call `seccomp=off` cannot loosen an operator
  `shell_seccomp=on`. Building the bench caught a real wiring bug first
  (`shell_seccomp` was missing from `AgentRuntime._services()`, so the
  tighten-only merge silently received `None`); fixed and green.
- **Docs** — `docs/concepts/threat-model.md` residual risk #4 rewritten: no
  longer "no seccomp profile yet".

## Unreleased (twenty-fifth batch) — P5: public governance bench + install smoke + minimal agent task

Closes the spine's P5 slice without cutting a release tag (version stays
`0.1.0.dev0`; the readiness gate still refuses a `.dev` publish).

- **`governance_bench.py` + `northstar bench`** — offline, deterministic public
  scorecard for the *permission gate* (not model quality): denial correctness,
  injection resistance (policy/skills write-protect + symlink containment +
  memory carve-out), and budget hit rate (each ceiling owns its subtype).
  `make bench` and `bin/northstar bench` share one entry so CI cannot drift from
  the product path. JSON payload is versioned `northstar.governance.bench.v1`.
- **`make install-smoke`** — throwaway venv, pip-install every packaged
  component from the checkout, then `northstar --version` + `tools` + `bench
  --json`. Does not touch a developer's `.venv` and does not publish.
- **Minimal interaction** — `northstar agent "task text"` accepts a positional
  task (rewritten to `--prompt` by `product_path`); on a TTY, bare `agent` reads
  one line instead of dumping usage. Non-TTY stays a hard usage error so CI
  never hangs. Still no TUI.

Still deferred by readiness gate: drop `.dev0`, GitHub Release / pip index,
hosted cloud, interactive TUI. See `docs/next-gen-agent-os.zh-CN.md` §5 / §8.

## Unreleased (twenty-fourth batch) — product spine: next-gen Agent OS entry (`northstar agent`)

Not another component. The delivery target is reframed from a component catalogue
to a **next-generation Agent OS** with a governed kernel. See
`docs/next-gen-agent-os.zh-CN.md` (product spine, priority order, refuse list).

Shipped in this batch:

- **Product entry** `northstar` (console script + checkout wrapper `bin/northstar`).
  The legacy `northstar-agent-runtime` console script remains an alias of the same
  process. `--version` prints `northstar <version>`.
- **`agent` subcommand** — product path. Same gate as `run`, but welds
  `--session-dir <workspace>/.northstar/sessions` and `--checkpoint-turns 1` unless
  the operator opts out with `--no-session` / `--no-checkpoint`. Never loosens
  permissions, never enables hooks, never grants tools.
- **`resume <session-id>` subcommand** — short path for continuing a product
  session with the same defaults.
- **`product_path.py`** — pure argv rewrite; the loop does not know "product mode"
  exists, so there is no second place the gate can be wrong.
- **Demo / Makefile / root README / zh-CN README** teach `northstar agent` first.
  `make demo` asserts a checkpoint landed in the product transcript.
- Scaffold CI recipe and project README use `northstar agent`.

Historical note: P1–P4 of the spine (sandbox+Shell, resume fork, parallel+
handoff, workspace memory+skill scripts) landed in later unreleased batches;
see the twenty-fifth batch and `docs/next-gen-agent-os.zh-CN.md`. Version stayed
`0.1.0.dev0` under the readiness gate.

## Unreleased (twenty-third batch) — a second face on the same contract: the TypeScript SDK (`sdk-ts/`)

The blueprint's T1 remainder. `components/northstar-agent-runtime/sdk-ts` is `@northstar/agent-runtime`:
`RunOptions` → argv (one key per `run` flag, closed sets, refusals before a process exists), the
`--json` stream typed and parsed (`parseEventLine`, NDJSON splitter, unknown event types passed
through for forward-compatibility), and `run` / `streamRun` / `preview` over a spawned
`python3 -m cli`. A finished run never throws — subtype and exit code carry the verdict; a broken
stream does, with `UsageError` reserved for exit 64. Node ≥ 22.6 type-strips the sources, so there is
no build step, no `npm install` and no network: `"private": true` stays, because publishing is the
line this repository has not crossed.

The mirror is gated, not trusted: `test/parity.test.ts` compares the exit-code table, the event
vocabulary, the closed value sets and every emitted flag against the runtime's own modules and
argparse tree, and `tests/test_typescript_sdk.py` re-runs those comparisons from Python so drift
still fails an image with no node. `Makefile` gains a guarded `ts-test` target (skip, never a silent
pass); the CI `agent-runtime` job installs node 22 and runs the suite.

Fixed on the way, because the mirror read it wrong first: `run --dry-run` printed an explicit
`--max-tool-calls 0` as `unlimited` while the loop enforces 0 as "no call allowed" - and does it
*before* the first generation, so a zero ceiling costs no request and records no denial, while a
ceiling of 1 spends a turn and writes one. `cli.format_tool_call_ceiling` now separates the three
states (`unlimited` / `0 (no tool call allowed)` / the number), `CeilingTests` pins the difference
between 0 and 1, and `sdk-ts`'s `preview()` test pins the wording from the other side.

Two stale spots in the guard harness went with it. `tools/verify_invariants.py` copied only this
component into its throwaway tree, so the bridge tests that import the real sibling components
failed to import, the baseline went red, and every mutation result became meaningless - which is how
CI's `Guard verification` step had been failing since the bridges landed. It copies the whole
`components/` tree now, and `tests/test_tools_verify_invariants.py` pins the copy step plus one
end-to-end mutation. And one mutation anchor had been written against `loop.py`'s indentation, which
had since reflowed: a guard reporting "anchor not found" reports nothing at all, so it is anchored on
the comment above the call instead. All five guards verify green again against a 1197-test baseline.

Runtime slice 1188 → **1197** (+5 ceiling semantics, +4 harness), the TypeScript face adds **57**
node tests, and repository `make test` 1485 → **1515** (51+41+37+65+54+1197+70), all offline;
`make demo` green. CI's `agent-runtime` job installs node 22 and runs the face between the CLI smoke
and the guard verification. Version stays `0.1.0.dev0`: nothing is published, `private: true` included.

## Unreleased (twenty-second batch) — a fork point you can check before you pay for it

Checkpoints have been written since the resume-budget fix, and `run --resume-from` has honoured
them since then. What did not exist was any way to *ask* about one: which boundaries a session
recorded, whether the transcript still agrees with a given boundary, and what a resumed run
would start with. That left the component's strongest durability primitive as its least
inspectable one, and left a README line reading "no tamper evidence" when a prefix digest is
sitting in every checkpoint record.

- **`session_replay.py` — verification that cannot drift from the real thing.** A checkpoint is
  checked by rebuilding the transcript with the reader's own filter and recomputing the digest
  with the writer's own canonical form, so "verified in this listing" means "accepted by
  `run --resume-from`" by construction rather than by two implementations agreeing by luck. The
  four verdicts are `verified`, `digest-mismatch`, `prefix-short` and `malformed` - a recognised
  checkpoint missing `turns` is reported, never defaulted to zero, because restoring partial
  counters is exactly the budget leak checkpoints were invented to close.
- **`sessions checkpoints` — the CI-shaped half.** It walks one transcript or a whole directory
  and exits 1 when any boundary is not verified: an edited or truncated audit trail becomes a
  build result, without a provider key, without a session lease, and without spending a run to
  discover it. Each boundary is priced, too - with a `max_budget_usd` ceiling in force the
  listing says what a resume inherits and what it may still spend, and says plainly that a
  boundary whose spend already covers the ceiling would be refused.
- **`sessions replay` — what a run did, and where it could have been cut.** Records fold into
  frames (`start`, `prompt`, `turn`, `checkpoint`, `compaction`, `result`, `note`): a turn frame
  carries the assistant's prose, its tool calls, its error and denial counts and its token
  usage, so a listing is diff-able instead of a scroll. `--from-checkpoint N` cuts the replay at
  that boundary, which is the fork preview: everything after it is history the child would not
  see. `--json` gives the same shape to a machine, and the child's `session_start` lineage is
  rendered ("forked from session X record #N, inherits 2 turns / $0.500000") because a fork that
  cannot name its parent is a fork nobody can audit.
- **What it refuses to be.** Not a TUI and not a replayer: no tool is executed a second time, and
  nothing is re-decided - the transcript is read as the record of what was permitted. Not a
  signature: a digest detects the accident and the casual edit, and someone who can rewrite the
  file can recompute one, which is now stated in the limitations instead of being waved at.
- **Two shapes accepted on purpose**: `transcript_len` governs the cut (a boundary before any
  message legitimately digests the empty transcript), and lineage is read from the nested
  `resumed_from` block the loop writes, with the older flat keys still accepted.

Runtime slice 1149 → **1188** (+39 `test_session_replay`, including the test that lists a
boundary as verified and then *really* resumes from it, and the one that edits a prompt and
shows both commands refusing), repository `make test` 1446 → **1485**, all offline; `make demo`
unchanged. Docs: the runtime README's read-back section and its "no tamper evidence" line,
cookbook §16, blueprint §6.27, and `dx-benchmark` §10.3/§10.5 (T3 closed).

## Unreleased (twenty-first batch) — reading someone else's `.mcp.json` without inheriting their approvals

Three places in this repository told operators to declare MCP servers in a workspace
`[mcp.servers]` table. That table has never existed — `policy_file.py` has no `mcp` key, and
`--mcp-server` was the only way in. The misprint was not a stray sentence, it was the shape of the
real gap: every other 2026 host reads `.mcp.json`, so an adopting repository kept its server list in
two files and kept them in sync by hand. This batch closes the gap and corrects the claim together.

- **`mcp_config.py` reads their format and keeps our gates.** `.mcp.json`, `.cursor/mcp.json`,
  `.vscode/mcp.json` and `.gemini/settings.json` are parsed (`mcpServers`, or VS Code's `servers` —
  never both in one file), and each declaration becomes exactly what `--mcp-server` produces: a name,
  an argv, plus optional `env`/`cwd`. So an imported server is mutating by default, denied until
  `--allow-tool` names it, TERM→KILLed with the run, and indistinguishable from a flag's server in the
  transcript. There is no second class of tool.
- **Three severities, because a config file can be wrong in three ways.** A file whose *meaning* would
  have to be guessed raises (malformed JSON, both table keys, a key this importer does not read, a
  `command` that is a list, an unresolved `${VAR}`, a `cwd` that escapes the workspace, more than 16
  servers): exit 64, nothing runs. A server this runtime *cannot start* is skipped with a stderr line
  naming the reason (`url`, `headers`, `type: "http" | "sse"`), because that is our limitation rather
  than somebody else's typo — a repository with one remote server still gets its stdio ones. And
  `disabled: true` is a note: the file decided that, not us, but a review should still see it.
- **`autoApprove` is a refusal, not an option.** A repository file cannot buy back an approval an
  operator withheld, so a non-empty `autoApprove`/`alwaysAllow` stops the run and prints the sentence
  to delete instead; an empty list is a no-op. `env` values are expanded from the operator's own
  environment (`${VAR}` / `${VAR:-fallback}`, with a missing variable as an error rather than an empty
  API key three layers away), are *added* to the child's environment and never a filter over it, and
  are reported as names only — a secret keeps its place in the environment and out of the digest.
- **Off by default, inert until asked.** `--mcp-config off|auto|PATH` defaults to `off`: a file inside a
  repository cannot start a process by itself, which is the same rule that keeps a plugin's server
  behind the operator's flag. `northstar mcp list --workspace .` is the read-only face — it spawns
  nothing, touches nothing — and exits 1 when anything was refused, so CI can fail a pull request that
  quietly adds a server.
- **Names are not rewritten.** `"GitHub"` is refused with instructions, because a tool name nobody
  read is a tool name nobody reviewed; one name claimed by two files refuses both rather than letting
  the later file win.

Runtime slice 1103 → **1149** (+46 `test_mcp_config`, including an end-to-end run whose child process
proves the imported `env`/`cwd` arrived), repository `make test` 1400 → **1446**, all offline;
`make demo` unchanged. The echo-server fixture grew one switch (`MCP_SPAWN_REPORT`) so that test asserts
what the *child* was given, not what the test object holds. The MCP section of the runtime README grew
the import and its three severities, the cookbook gained §15, and the blueprint's retry row stopped
claiming "待做" after batch 20 shipped it.

## Unreleased (twentieth batch) — the retry budget belongs to the runtime, not to the SDK

The last item on the contract roadmap ("explicit retry, backoff, degradation") was deferred on
purpose: retries have to sit above a defined interface, or they become a second, undocumented
boundary. That interface is now settled, so the boundary is being defined instead of inherited —
before this batch, "does it retry?" had no answer in this repository at all: both providers
passed `max_retries` to their SDK client.

- **`provider_retry.py` — classification first, then a schedule.** Ten named faults
  (`rate_limited`, `overloaded`, `network`, `timeout`, `server_error`, `context_overflow`,
  `auth`, `client_error`, `stream_interrupted`, `unknown`); status code, then the provider's own
  claim, then prose. `unknown` is deliberately not retryable, because "we could not tell" is not
  evidence that repetition helps. The four unretryable classes may not be put in `retry_on` —
  `stream_interrupted` least of all, since re-issuing a broken stream shows the terminal the
  same text twice and the transcript/terminal agreement is what streaming exists to guarantee.
- **The schedule is a pure function.** `RetryPolicy.plan(attempt, fault, waited)` returns a delay
  or a named stop (`attempts_exhausted`, `deadline_exceeded`, `not_retryable`), so the whole
  policy is testable as a table of numbers; `execute()` is the only part that touches time and
  takes its sleeper as an argument. Full jitter is **seeded from the session id**, which is how
  "deterministic tests" and "do not synchronise on the same 429 window" stop being
  contradictory. Caps belong to the runtime, not the operator: 8 attempts, 120 s per delay,
  15 min per-turn deadline.
- **`[retry]` is a workspace table and the flags only tighten it.** `.northstar/config.toml`
  carries the promise (`max_attempts`, `base_delay_ms`, `multiplier`, `max_delay_ms`,
  `deadline_ms`, `jitter`, `retry_on`, `respect_retry_after`, `on_context_overflow`), the CLI
  offers `--retry-max-attempts`, `--retry-deadline-ms`, `--retry-on`, `--no-retry`, and every
  merge goes through `restrict()` so a flag cannot loosen the file. A bundle may not touch it:
  `retry` is not a `[policy]` key, so a plugin cannot raise the number of requests its own code
  makes. `Retry-After` is honoured up to `max_delay_ms`, and overriding it is stated in the
  event; an HTTP-date form is declined rather than guessed at.
- **Degradation, bounded.** `on_context_overflow = "compact_once"` answers a 413 by compacting
  through the ordinary `PreCompact` hook path (a hook may veto it) and re-issuing once without
  consuming retry budget; a second overflow in the same run stops the run and says why. There
  is no `fallback_model`: changing which model answers is a policy decision, not a transport
  detail — degrade the request, never the identity of the answerer.
- **Visibility without a format change.** The providers now default `max_retries=0` and attach
  `failure_kind`/`status_code`/`retry_after_ms` to the `ProviderError` they raise, so the loop's
  classification agrees with theirs by construction. Retries are informational events on the
  live stream and span attributes in the trace, and never transcript records: a run's digest
  should not move because a 429 happened. A retry that exhausted the budget does reach the
  record, as the explanation: `provider failure on turn 1: too many requests (after 4
  request(s), 35 ms of policy waiting)`.
- **Offline rehearsal is the point.** A `--script` turn may now carry
  `{"raises": {"status": 429, "retry_after_ms": 300}}`, which builds the same classified
  `ProviderError` a real gateway produces, so the entire retry path is exercised on the
  provider the demo uses - no key, no network, no monkey-patching. Unknown fault keys are
  refused at script build time, because a script that silently failed to produce its fault
  would test the wrong thing.
- **Honest limits, stated where the feature is documented.** This is not a circuit breaker
  (no shared state between processes) and not a queue (`deadline_ms` bounds the wait, so a
  provider needing ten minutes to recover means re-running later, visibly, from CI); no real
  provider endpoint was exercised, so the taxonomy is verified against fake clients and a
  scripted script; a mid-stream recovery is *not* attempted, which is a capability gap relative
  to hosts that resume generation, taken on purpose.

74 new tests (`tests/test_provider_retry.py`), including a CLI rehearsal that retries a 429 and
an overloaded turn and lands the answer, and one that shows `--no-retry` failing the same script
immediately. Runtime slice 1029 → 1103, repository 1326 → 1400, all offline; `make demo`
unchanged. The contract roadmap in `docs/next-gen-agent-blueprint.zh-CN.md` has no remaining
items; what is left there is product surface, not semantics.

## Unreleased (nineteenth batch) — plugins are a packaging format, not a permission channel

Asked directly: do we have plugins, and do they work on every platform? The honest answer
before this batch was "four extension seams, no bundle concept" — which is why
`docs/dx-benchmark-2026.zh-CN.md` scored the extension ecosystem at 1 then 3, with the gap
written as "no plugins/marketplace, no installer, no index". Blueprint row C5 had already
ruled on what to take from the marketplace world: the **format**, an install that is one
visible copy plus a verification, and **no online marketplace** — a marketplace is a supply
chain, and a reviewable diff is what this repository is for.

- **`plugin_manifest.py` — `northstar.plugin.v1`.** A bundle is `plugin.toml` plus the four
  things this runtime can already consume: `skills`, `agents`, `context` file paths,
  `[[components.hooks]]` and `[[components.mcp_servers]]`, and a `[policy]` table of
  ceilings. Closed schema — an unknown key is refused with *"A key nobody reads is a
  capability somebody meant"*. The content digest covers the manifest **minus its own
  `[integrity]` table** and every file, length-prefixed, because a hash of yourself is not a
  signature and because concatenating file bytes lets `"ab"+"c"` collide with `"a"+"bc"`.
  `[integrity]` may carry only `seal` + `seal_key_env`: the manifest cannot pin itself.
- **Skill text is reviewed on the way in**, the other half of what `skills check` was for: `install` audits each bundle's own `SKILL.md` files with the same versioned rules before a byte is copied, refuses on any finding at or above `--fail-on` (default `error`, the same scale as that command's), and `plugin verify` repeats the review so a rules bump surfaces against already-pinned bundles. `run` deliberately does not consult it — a rule change must not turn every workspace's installed plugins into a configuration error by itself; that is a human re-reviewing (`--write-lock`). Lowering the bar is a decision, and the verify report says which bar was in force.
- **Install is a copy; the pin is the review.** `plugin install DIR` refuses — before
  writing anything — a bundle that renames itself relative to its directory, that cannot run
  on this host, that loosens the loaded workspace policy, or whose seal cannot be verified
  (`--require-seal`). It lands in `.northstar/plugins/<name>/` and writes
  `{version, publisher, content_digest, source}` into `.northstar/plugins.lock`. `uninstall`
  removes only what install placed, and refuses to delete *through* a symlink.
- **Nothing loads that nobody reviewed.** A bundle whose bytes moved since its pin is
  reported as `drift` by `plugin verify` and **blocks the run** (exit 64) — the same reason
  an unpinned bundle, a broken manifest, a denial naming a tool this runtime does not have,
  and an MCP server declaring `env` do. "The skills loaded but not the hooks" is not a state
  anyone reviewed, so there is no such state. `plugin verify --write-lock` records a review,
  and says which pins moved (`repinned`) instead of going quiet about it.
- **Capability never widens.** `[policy]` is compared against the loaded workspace policy
  and only ever tightens — `min` on ceilings, union on denials, `read_only`/`halt_on_denial`
  one-way, `permission_mode` accepts only `plan`, because `acceptEdits` and
  `bypassPermissions` **are** approvals and approvals stay a human at a command line. There
  is no `allow_tools` key, mirroring the policy file. An MCP server with `env` is refused at
  load and pointed at the workspace's own `[mcp.servers]`: this runtime starts a server from
  a command line, and a side channel for a plugin's secrets would be a new permission path.
- **The four seams are the real ones.** A bundle's skills go through `discover_skills(...,
  extra_roots=)` (a name already used by the repository is an error, not an override), its
  agent files through `register_workspace_agents(..., extra_paths=)` (no shadowing a
  built-in), its hooks are rendered as ordinary `[[hooks]]` tables and policed by
  `command_hooks.parse_hooks` with the workspace as confinement root — same veto-only event
  set, same interpreter allowlist, same timeout bounds, same `--enable-workspace-hooks`
  switch, imported rather than mirrored — and its MCP servers join the operator's own list,
  so they are mutating-by-default and denied until named.
- **"Every platform", answered twice.** Per-host gating: `compatibility.{platforms,min_python,
  requires_flock,requires_network}` is enforced at install (refused, not half-applied), and
  `plugin compat` prints the matrix across `HOST_PROFILES` including case-insensitive
  filename collisions, with `only_hosts` filtering the display but never the verdict. To
  other ecosystems: `plugin export` renders `claude-code`, `codex`, `openai-agents`,
  `agents-md`, `cursor`, `mcp` and `skills`, and refuses to write a downgrade until
  `--allow-drop`, printing what stayed behind. The drop list is **computed from one table**
  (`CARRIED_BY_TARGET`), so a renderer cannot disagree with it.
- **Publisher identity, named honestly.** No signature verification is possible with the
  standard library here, so `[integrity].seal` is an **HMAC-SHA256 seal** keyed by
  `$NORTHSTAR_PLUGIN_KEY`, compared in constant time, and called a seal everywhere it appears.
  An unverifiable seal is not an absent one.

`policy_file.read_policy_document()` was extracted as the raw-value reader for the
tighten-only comparison: comparing two numbers must not require the plugin loader to
re-adjudicate which tool names the workspace's file is allowed to mention — that is the
run's job, with the registry it will actually have.

87 new tests (1029 in the runtime slice, 1326 in the repository: 51 + 41 + 37 + 65 + 54 +
1029 + 49), all offline. Honest limits, stated in the same breath as the feature: the host
profiles are our description of the primitives this runtime uses, not a conformance suite,
and nothing in this repository runs on Windows; the foreign hosts' file shapes are rendered
from reading their docs, and no other agent host is exercised here; `MAX_FILES` is 200 and
`MAX_FILE_BYTES` 1 MiB, so a bundle is a bundle, not a vendored tree.

## Unreleased (eighteenth batch) — one writer per session, and one boundary two readers can parse

The last row of the roadmap that sat *between* components rather than inside one. The
runtime could checkpoint, fork and resume; `northstar-durable-run` had an event store, a
lease and its own checkpoint document; and the two dialects had never been reconciled.
Nothing was "integrated" by importing one component from the other - the dependency
direction stays one-way - it was unified by agreeing on artefacts and then proving the
agreement in tests.

- **A session transcript now has exactly one writer.** `session_lease.py` claims
  `<session>.lease` with `flock(LOCK_EX)` for the whole run, before the first record is
  appended, and releases only after the last one (`_close_run`, not `_finish` - releasing
  before the result record is how a "protected" file grows a torn tail). Contention is a
  named outcome: `error_session_busy`, **exit 7**, nothing written, no hook fired.
  A new subtype means a new exit code, and the pinned tables in `test_cli.py` /
  `test_events.py` had to be updated deliberately rather than allowed to drift.
- **The lease is held, not counted.** durable-run's `LeaseManager` reclaims once
  `now >= expires_at`; a runtime process cannot be reasoned about that way, because
  reclaiming from a *live* holder is exactly the corruption being prevented. So the
  envelope is shared (`{"owner_id", "expires_at"}`, `0600`, same two keys) and the
  enforcement diverges on purpose: `expires_at` is a liveness promise renewed at each turn
  boundary and each checkpoint, and a holder whose promise has expired is still refused.
  There is no `--steal-lease`; killing the holder is the way to free a session.
- **The lock is the fact, the JSON is a claim.** The envelope is written *in place on the
  locked descriptor* - `tempfile` + `os.replace`, which is what durable's writer does, would
  unlink the inode the lock lives on and silently destroy mutual exclusion. `release()`
  clears the lock and keeps the file as a trace of the last owner (deleting it races a
  waiter that already opened the path). A torn or unreadable envelope reads as "owner
  unknown", never as "free"; `inspect_lease(path, probe=False)` lets `sessions list/show`
  repeat the holder's claim while labelling it `(unverified)`, because a viewer that takes
  the lock to answer a question can make an unrelated run refuse to start.
- **Refusal, not degradation.** Without `fcntl` there is no lease: starting anyway would
  make a transcript *look* protected. `--no-session-lease` is the explicit opt-out, and
  `--no-session-lease --session-lease-seconds N` is a usage error (64) rather than an
  ignored number - the same contradiction `RuntimeConfig` refuses for embedders, so the
  SDK cannot express it either.
- **Delegation does not deadlock on it.** A child runtime shares its parent's transcript
  file, and `flock` is per open file description, not per process: a child that claimed
  again would be refused by its own parent. Claims happen at depth 0 only, and the child's
  init record says so (`covered by the parent run's claim`).
- **One boundary, two schemas.** `durable_bridge.py` translates a runtime checkpoint into
  a dict satisfying durable-run's *closed* `EventContract` schema (`checkpoint.created` →
  `running`, one-based contiguous `sequence`, ids under the same charset rule,
  `payload_digest` over the boundary's facts) and into a `northstar.checkpoint.v1`
  document digested under durable's canonical rule. `cross_check()` re-derives both through
  the real modules when they are importable and reports `unchecked` when they are not.
- **What is *not* unified, in as many words.** The transcript record format:
  `RECORD_TYPES` stays at 13, because a checkpoint digest certifies a byte range of the
  transcript and rewriting those bytes would change what every existing checkpoint attests
  to. And no durable event can authorise a resume: `payload_digest` covers a payload, not a
  transcript, so `checkpoint_from_event()` sends a foreign boundary through the same
  `prepare_resume` digest gate - and `EventStore.restore()` correspondingly *refuses* a
  runtime document, which the tests assert rather than merely describe.
- **The API reference can no longer shrink in silence.** `docbuild` gained a two-way
  coverage check: every public module is either documented or recorded in
  `MANIFEST_EXCLUSIONS` (which is where `_version` lives, with the reason). "Listed
  explicitly on purpose" was not true while forgetting was invisible.

87 new tests (942 in the runtime, 1239 in the repository), all offline. Honest limits:
`flock` semantics are exercised on one POSIX host (the cross-process tests spawn real
children, so at least the refusal path is not simulated), which is exactly the coverage a
repository without Windows CI can offer; NFS and other network filesystems have their own
locking rules, and neither component claims to have tested them.

## Unreleased (seventeenth batch) — streaming that cannot disagree with the record

The blueprint's last user-visible gap. Every serious agent tool streams; Northstar
could not have claimed the "governed" position while its output arrived only at the end
of a turn. The interesting part was never the printing.

- **The provider contract gained a second entry point.** `Provider.stream()` yields text
  chunks then exactly one `Generation`; `generate()` is unchanged, so every existing
  adapter, test and embedding keeps working, and the default `stream()` (whole turn, no
  chunks) is a safe fallback for a *direct* caller - but not for a run: `streams = True`
  without real chunks is caught, so the flag cannot be a marketing claim.
- **Fidelity is enforced by the runtime, not promised by the provider.** `"".join(deltas)`
  must equal the text of the **assembled** message - deliberately compared against the
  record rather than against the provider's own object, since the record is what a
  checkpoint digest and a later reader are verified against. Disagreement in either
  direction (`the stream carried N char(s) the turn does not contain`, `the stream stopped
  N char(s) short`) fails the turn as `error_during_execution` and writes **no
  `AssistantMessage`**: a run cannot end with a verdict on a turn nobody can describe.
- **What the client caps, the client admits.** Per-turn ceilings (200 000 chars, 4 000
  events - "one event per character" is legal at the protocol level and would otherwise let
  a provider size this process's event stream), oversized chunks are re-split rather than
  dropped, and when text is withheld the live view is required to be a *prefix* of the
  record plus an `informational` event saying how much was held back. Shorter is allowed;
  different is not.
- **The transcript is untouched, on purpose.** Deltas are events, not records: `RECORD_TYPES`
  stays at 13, so checkpoint digests, `--resume-from` and the session panel mean exactly
  what they meant before streaming existed, and a resumed run has nothing to replay. A test
  asserts the records are byte-identical with and without `--stream`, with the single
  tolerated difference being the `stream` declaration in the init record.
- **What never streams:** partial `tool_use` arguments (a half-received
  `{"path": "/etc/pass` must not be displayable, executable, or hashable), `thinking` /
  `reasoning_content` (an unsigned Anthropic block is not yet legitimate text, and chat-side
  reasoning has no place in the transcript), and delegated turns - streaming is a property of
  the operator's terminal, not of the delegation chain, so a subagent on a provider that
  cannot stream still runs.
- **Adapters**: `anthropic` forwards `messages.stream`'s text deltas and normalises from
  `get_final_message()`; `openai` reassembles SSE `delta.content` into the *same*
  `choices[0].message` shape a non-streaming call would have carried and then reuses
  `normalise()`, so truncated `arguments` still fail closed instead of becoming an empty
  write, and `stream_options.include_usage` keeps cost attached to the turn (with
  `stream_usage=False` as the operator's explicit opt-out for gateways that reject the
  field, because a run reporting `$0.000000` silently is worse than one that says so).
- `scripted` gained `"stream": ["chunk", …]` so chunking is under test rather than incidental,
  and `RunOptions.stream` keeps the SDK at parity: `stream_run()` yields the extra
  `stream_delta` dicts, `run()` reports the same numbers either way.

45 new tests (855 in the runtime, 1149 in the repository), all offline and
credential-free. Honest limits: both live adapters are verified against injected fakes,
not against a network; a gateway that accepts `stream` but never sets `finish_reason`, or
that puts text in a field we do not model, will fail the fidelity check rather than
silently under-report - that is the intended direction of failure, but it is a direction
nobody has exercised against a real vendor.

## Unreleased (sixteenth batch) — MCP grows a second generation, and a remote question becomes an approval

The blueprint's first P1 row. The 2026-07-28 Model Context Protocol revision deleted the
handshake: there is no session id any more, version and capabilities ride in
`params._meta` on every request, servers may no longer initiate JSON-RPC requests, and
`elicitation/create` / `sampling/createMessage` / `roots/list` became **Multi Round-Trip
Requests** — a server answers a tool call with `resultType: "input_required"` and waits
for the client to retry. That last part is the one that matters here: it is a permission
request arriving over a socket, and every other agent tool on the market treats it as a UI
detail. Northstar treats it as a gate.

- **`mcp_negotiate.py`: the generation rules as pure functions.** `server/discover` is
  probed first; a reply means modern, a `-32022` means modern *and* names the versions to
  adopt (only a modern server can produce that code), and anything else — method-not-found,
  garbage, a dead process — falls back to the `initialize` handshake. Never a guessed
  version: with nothing mutual in common the client reports the server's own list instead
  of trying a favourite date. `auto` is the default; `--mcp-protocol legacy|modern` pins it,
  and the reason is printed to stderr so a CI log records which dialect was used. Era is a
  property of the server process, decided once.
- **`_meta` everywhere on modern, nowhere on legacy.** The probe carries it too — a client
  that asked "are you modern?" without declaring a version would be asking in a language
  only modern servers read. Legacy payloads get no extra keys, because unknown keys are how
  a strict 2024 server ends a conversation.
- **`mcp_elicitation.py`: what may be answered.** `elicitation` is advertised as a
  capability **only when an approver is attached**, so an unattended run is never asked
  (per spec a server must not send what the client did not declare) rather than asked and
  defaulted. `sampling/createMessage` is always declined — a remote tool does not get to
  run our model on a prompt we did not write. `roots/list` is declined unless
  `--mcp-allow-roots`, and then answered with exactly one root, the workspace. A field named
  like a credential is refused before a human sees it, unless `--mcp-allow-sensitive-input`.
  Schemas are bounded (16 fields, depth 3, 8 KB), and an answer that includes a field the
  server never asked for is rejected: volunteering data to a remote process is not a client's
  job.
- **The retry is a real retry.** `--mcp-elicit-answers '{"approved": true}'` is an approval
  granted *in advance*, and coverage is strict: a server that adds a required field gets a
  refusal, not a guess. `--mcp-elicit` without it prompts on a terminal and refuses to start
  when stdin is not a tty. The retry is a **new JSON-RPC request** carrying `inputResponses`
  plus the server's opaque `requestState` verbatim — the client never inspects it — and
  `--mcp-max-rounds` (default 3) bounds how long a server may re-ask. When a round contains
  nothing but refusals the in-flight call is cancelled with `notifications/cancelled`:
  declining is final, not a negotiation.
- **Audited, values excluded.** Each verdict is
  `{kind, server, tool, method, action, reason, answered_fields}` in
  `client.elicitation_log` and the `audit=` callback, and a `[governance] …` line rides
  inside the tool result so the model and the transcript both see that a server tried to ask
  and what became of it. Answer *values* are never recorded.
- **A new fixture speaks only the modern generation** (`mcp_mrtr_server.py`), with
  switchable modes for the `-32022` retry, method-not-found, an `input_required` with nothing
  to answer, and a server that re-asks forever — and it logs every inbound byte so tests
  assert on the wire, not on the client's self-report. 67 new tests; the legacy fixture is
  unchanged and still passes, which is the point of the fallback.
- **Docs debt closed**: `docbuild` now covers `checkpoints`, `postconditions`,
  `contract_bridge`, `command_hooks`, `skill_audit`, `skill_check`, the two new MCP modules,
  `providers.openai_compat` and `tools.verify_invariants` — modules that shipped in earlier
  batches without ever reaching the generated API page.

Honest limits: "conformant" here means matching the published grammar, verified against our
own fixture — **no vendor MCP server has been exercised in this sandbox**. There is no HTTP
transport (the era rules and MRTR are transport-agnostic; only framing differs), no
prompts/resources UI, and no task extension.

## Unreleased (fifteenth batch) — the skill supply chain gets a gate

`skills check`, the highest-leverage row left in the blueprint's debt table: the Agent
Skills standard fixed the file format and left review out, and 2026's surveys of
third-party skill collections found instruction-override phrasing and
install-the-world instructions widely.

- **`skill_audit.py`: rules as pure functions of the bytes.** No model call, no
  network, no classifier - so it cannot be prompted out of existence by the file under
  review, and the suite proves it. Rule families: instruction override, concealment
  ("do not tell the user"), role hijack, **policy self-edit / disabling controls**
  (CBSE), remote script piped to a shell, host privilege, instance-metadata
  endpoints, credential stores, environment-value exfiltration (both word orders),
  installers, inline `eval`/`python -c`, tunnelling, outbound POSTs, invisible
  unicode (zero-width, bidi, tag chars), and the context-bloat limits the spec
  implies (description length, body lines, body size). `RULES_VERSION` is recorded in
  every lockfile, because "no findings" under an older rule set is not a pass.
- **One deliberate demotion.** A command inside a fenced code block is an example,
  not an instruction, so it is reported one level lower with a note - which is what
  keeps the tool usable on real documentation instead of drowning in `pip install`.
  Invisible-character findings never demote: invisibility is identical inside code.
- **Reviewed means pinned.** `--write-lock` writes `.northstar/skills.lock` (content
  digest per skill path + name + size + finding count); `check_lock` reports
  `stale`/`added`/`removed`, and `run --require-skill-lock` refuses to start on any of
  them (exit 64). Pins bind the path *and* the bytes, so a rename cannot borrow
  another skill's review. `doctor` gained a `skills-review` check (warn, never fails
  a host).
- **The gate is outside the model's reach.** `skills.lock` sits under `.northstar`,
  which the tool layer already refuses to write, so a run cannot mark its own skills
  reviewed - tested end to end, including that the refusal is a tool error rather
  than a permission denial.
- **Foreign trees are auditable before adoption**: `--root DIR` reads
  `.northstar/skills`, `.claude/skills` and `.agents/skills`, since the standard does
  not fix an install path.
- **Scaffold closes the loop**: `cli new` now writes `.northstar/skills/README.md`
  (where skills go, what the frontmatter may say, how trust is earned) and the CI
  recipe runs `skills check` before the reviewer, so a fresh project gates skill
  drift by default. `[[verify]]` is documented in the generated config too.

Runtime 686 → 734 tests, repository 1028, all offline and credential-free. **No
release**: version stays `0.1.0.dev0`, no tag, no index upload.

## Unreleased (fourteenth batch, continued) — resumable turn boundaries (F3)

- **`checkpoints.py` + `--checkpoint-turns` / `--resume-from`.** A turn boundary can
  now be recorded (transcript length, digest of that exact prefix, consumed
  turns/tool calls/cost) and resumed from. This closed a real hole, not just an
  inconvenience: ceilings were per-run and `--resume` started a new run, so resuming
  a session that had spent $4.90 of a $5 budget handed it $5 again — resume was an
  escape hatch around `max_budget_usd`. A resumed run now *inherits* the spend, the
  turn number (so `max_turns` bounds the lineage, not the process) and the tool-call
  count; an embedder who forgets to seed the `Budget` gets a configuration error
  instead of a wider ceiling.
- **Fork-on-read, never rewind-in-place.** `--resume-from` writes a new session file
  whose `session_start` names the parent and the checkpoint; the parent transcript is
  never modified, and a digest mismatch at the cut refuses the run rather than
  attributing numbers to the wrong history. `--resume` keeps the old append-in-place
  behaviour, and the two flags are mutually exclusive because they disagree about the
  parent file. A `--checkpoint-turns` value that could never fire is refused: a
  cadence that writes no records would leave the operator believing the run was
  resumable.
- Protocol addition: 13th session record type `checkpoint` (panel renders it), still
  opt-in so no transcript changes shape unless asked. SDK parity via
  `RunOptions.checkpoint_turns` / `resume_from`. Runtime 660 → 683 tests; repository
  977, all offline.

## Unreleased (fourteenth batch) — many models, and a verdict that is not the model's

Continued the blueprint's non-conflicting debt (`docs/next-gen-agent-blueprint.zh-CN.md`
§6). Three changes, still offline and credential-free; **no release is made**, no tag
is pushed, the version stays `0.1.0.dev0`.

- **P1-2 multi-model, one door.** New `providers/openai_compat.py` speaks the Chat
  Completions wire, so a single adapter brings the OpenAI / Azure / vLLM / SGLang /
  Ollama / LM Studio / LiteLLM / OpenRouter universe into the governed loop instead
  of requiring a per-vendor harness. It translates both directions per call
  (`tool_use` -> `tool_calls` with JSON-encoded `arguments`, `tool_result` ->
  `role: "tool"` + `tool_call_id`, `finish_reason` -> the runtime's stop
  vocabulary, `prompt_tokens_details.cached_tokens` -> `cache_read_input_tokens`),
  drops `thinking` from the *request* while keeping it in the transcript, picks
  `max_completion_tokens` for reasoning-era model ids, fails the turn on
  non-JSON `arguments` rather than running a truncated call as a real write, and
  never invents a price: unknown ids stay on the conservative tier with
  `pricing_estimated: true`. `--provider openai` reads `OPENAI_API_KEY` /
  `OPENAI_BASE_URL` from the environment only (a flag would leak via `ps` and CI
  logs), and `--model` is validated against `--provider` before a credential is
  touched, so an impossible pair exits `64` instead of 400-ing at a server.
  `doctor` now reports the SDK the *selected* provider needs, not every SDK that
  exists.
- **Independent completion verification (blueprint §4 #4).** New
  `postconditions.py`: `--verify KIND:PATH[:TEXT]` and `[[verify]]` declare claims
  about the workspace (`exists`, `absent`, `changed`, `unchanged`, `contains`) that
  the runtime checks after the run, so *the agent saying it finished* stops being
  the evidence that it did. The design constraints that make it governance: the
  conditions are **never injected into the prompt** (a model told what is checked
  optimises the check, and `contains` is the easiest string to write), digests are
  snapshotted before the first event, evaluation only reads, symlinks and paths
  that resolve outside the workspace are refused at configuration time, and a
  repository may add a check but can never remove or weaken the operator's. Two
  protocol additions, each with its own tests: result subtype
  `error_postconditions_failed` (exit `6`) and session record type
  `postconditions`, so the verdict is a first-class audit record that
  `examples/session-panel` renders rather than a line of prose.
- **Drift guards.** `tests/test_module_layout.py` now asserts every top-level
  module is listed in `pyproject.toml`'s `py-modules` (an unpackaged module works in
  the checkout and vanishes after `pip install .`), and the session-panel record
  vocabulary test caught the new `RECORD_TYPES` entry the way it is meant to.

Runtime tests 596 -> 660; repository total 890 -> 954, all offline, no API key.
Verified by hand: the same claim ("全部检查通过") with `report.md` absent exits `6`,
and exits `0` once a `Write` actually creates it, with `unchanged:keep.txt` still
holding across the run.

**Not in this batch**: turn-boundary checkpoints and fork-on-read resume (blueprint
F3) remain open — the transcript is append-only and resumable, but a run still
restarts from the beginning rather than from a checkpoint.

## Unreleased (thirteenth batch) — closing the governance seams (P0)

Acted on the 2026-09-08 capability audit (`docs/benchmark-top-agents-2026-09.zh-CN.md`
F1/F2, plus the new `docs/next-gen-agent-blueprint.zh-CN.md` decision on absorbing
top-tier features only in a governed form). Four changes, all offline-testable,
none of which loosens a guardrail; **no release is made** and no tag is pushed.

- **P0-1 the Run Contract is now on the execution path.** New
  `contract_bridge.py` is the single definition of the runtime -> sidecar wire
  format (the runtime previously kept a second copy), `--run-id` becomes the
  sidecar `request_id` so the runtime transcript and the sidecar log share one
  correlation key, and `policy_revision`/`run_id`/`protected_prefixes` are
  recorded in the `init` event (so the transcript and the `sessions export` audit
  feed carry them). When a host injects `NORTHSTAR_RUN_BINDING` +
  `NORTHSTAR_HOST_KEY` + `NORTHSTAR_RUN_REQUEST`, the client re-derives its own
  request through `validate_run_request -> verify_binding -> to_sidecar_request`
  and **refuses the call** on any mismatch, expiry, or inability to verify - fail
  closed, never a silent downgrade. With no binding configured the bridge is
  inert, so the runtime keeps its zero-dependency, bare-interpreter property.
  The sidecar itself still authenticates by Unix permissions only: putting the
  binding on the wire means changing its strict request allowlist, which is left
  as an explicit protocol decision rather than taken here.
- **P0-2 an agent can no longer rewrite its own governance.** `ToolLimits.protected_prefixes`
  defaults to `(".git", ".northstar")`: `Write`/`Edit` refuse the policy file, the
  repository agent definitions, and the skill packages. Measured before the change:
  a run under `--permission-mode acceptEdits` replaced its own
  `.northstar/config.toml` (and the next run inherited it). Escalation was bounded -
  a policy file may only tighten, so `bypassPermissions` fails closed - so this is
  about silent policy drift, poisoned instructions, and self-DoS, not privilege gain.
  `--allow-policy-writes` opens the tree for one run when a human means it, and the
  effective set is auditable in the `init` event.
- **P0-3 repository-declared lifecycle hooks** (`[[hooks]]` in the policy file),
  the governed subset of a "command hook": veto-capable events only, no `command`
  key and no shell at all, workspace-contained script resolved symlink-first,
  interpreter allowlist, bounded output and a TERM->KILL process-group cleanup,
  a scrubbed child environment (model credentials never cross into hook code), and
  **off unless `--enable-workspace-hooks` is passed** - cloning a repository must
  not mean executing it. A timeout, crash, or unparseable verdict on a veto event
  is a denial.
- **P0-4 drift is visible before the run.** `doctor` gains `policy-drift` (disk
  policy digest vs `git HEAD`, warn, never blocking) and a warn for declared-but-
  disabled hooks; `--dry-run` prints `run_id`, `policy_revision`, and the
  effective `protected_prefixes`.

Tests 830 -> **890** (runtime 536 -> 596: `test_contract_bridge` 18 including the
three-way runtime/adapter/sidecar field agreement, `test_governance_writes` 12,
`test_command_hooks` 30). The three real-subprocess hook tests were mutation-checked:
leaking the API key into the child environment turns one red, removing the timeout
turns another slow-and-red. `pyproject.toml` ships both new modules; the generated
API pages were regenerated for the doc-freshness test. `0.1.0.dev0` unchanged.

## Unreleased (twelfth batch) — remote-worker ops substance (T5)

T5 answered the four P3-3 ops gaps with authoritative, code-grounded
artifacts (docs/tests only by batch scope; no transport code ships and no
CI run has touched a real host):

- **Transport specification** (`docs/concepts/northstar-remote-transport.md`):
  Profile A = reuse the existing systemd sidecar socket over an SSH forward
  (zero runtime changes, no remote command execution); Profile B = container
  fleets reusing `DurableRunner`/`EventStore`/`LeaseManager`/verifier;
  vocabulary table cites only real artifacts; failure taxonomy reuses the
  contract's fallback statuses; T5b checklist defines what "done" means.
- **Identity/rotation story** (`docs/concepts/northstar-remote-identity.md`):
  issuance (enrollment secret vs run-scoped binding, policy-revision
  pinning) and rotation (dual-key grace, expiry backstop, revision kill
  switch), grounded in the real binding/authorization/handoff/approval
  machinery; no PKI/no revocation list stated; incidents and open decisions.
- **Operations guide** (`docs/guides/remote-worker-operations.md`):
  Recipe A deployment + rotation steps, Recipe B explicitly not built,
  monitoring table of the three real signals (audit feed / OTEL spans /
  trace_metrics), alert thresholds, incident runbook, first-run validation
  checklist, honesty footer.
- **Operator-run channel canary** (`examples/remote-canary/`): SSH
  reachability → socket forward → deterministic JSON-lines probe that the
  real server rejects before spawning anything (no model, no key), optional
  `NS_REAL=1` real codex run; probe is CI-tested against the real
  `sidecar_socket.serve` on a loopback socket; the full script needs a real
  host and is never run by CI, by design.
- **Scorecard re-scored honestly**: `remote_worker.py --score` 89 → **94/100**
  (ops 33% → 67%) — the two doc-natured gaps (story, guide) now count real
  repo artifacts whose status markers are themselves test-pinned; the two
  implementation gaps (transport code, real canary run) stay MISSING with
  explicit flip conditions. Living docs (concept page, Chinese assessment,
  interop README) updated to 94; P3-3 ledger blocks keep their historical
  numbers, superseded by this batch's record.
- Repository doc tests 28 → 43; full `make test` 812 → 827 green. Aligned
  `0.1.0.dev0`, no release.

## Unreleased (eleventh batch) — observability read-back (P3-4)

- **Concept page** (`docs/concepts/observability.md`): two read-back planes —
  live OTEL spans vs. offline transcripts/audit export — with the real span
  vocabulary (verified against `loop.py`), the ambient-tracer seam stated
  plainly (the runtime never configures an exporter; a bare run exports
  nowhere), and a "which plane when" table.
- **Local trace backend example** (`examples/observability/`): docker compose
  (Jaeger all-in-one OTLP/HTTP receiver + Grafana with provisioned core
  Jaeger data source; no collector — deployment is an open T5 item) plus
  `otel_bootstrap.py`, the provider seam for the CLI (OTLP/HTTP exporter,
  `OTEL_EXPORTER_OTLP_ENDPOINT` override, checkout/site-packages fallback,
  guided exit 3 on missing packages). Honesty pinned by tests: CI never runs
  Docker, tags pinned at write time, exporter not in the tracing extra.
- **Offline session panel** (`examples/session-panel/`): one self-contained
  HTML file (zero network references) rendering session transcripts or
  `audit.ndjson/1` exports via drag-and-drop — stats, errors/denials filter,
  timeline with expandable raw JSON, FNV-1a 64 local fingerprint (labelled
  non-cryptographic). `sample-session.jsonl` is a real transcript including
  a denial path; only the absolute workspace path was masked (documented).
- **Chinese assessment record** (`docs/dx-observability.zh-CN.md`), examples
  index rows, CHANGELOG/batch records.
- Repository doc tests 12 → 28 (panel + observability example suites; the
  panel's JS is `node --check`ed when a Node runtime is present). Full
  `make test` 796 → 812 green. No component behaviour changed and no
  release (aligned `0.1.0.dev0`).

## Unreleased (tenth batch) — remote/hosted worker evaluation (P3-3)

- **Protocol map + decision record** (`docs/concepts/northstar-remote-worker.md`):
  a hosted worker is a transport variant of the sidecar, not a new governance
  surface — same run contract, host-signed short-lived grant, opaque
  workspace, bounded version-pinned process, event/audit trail, verifiable
  structured receipt. Transport options evaluated (sidecar-over-SSH lowest
  cost; durable-run-runner+container for fleets; interop/OpenBot strategic;
  a bespoke HTTP service rejected). Nothing is built or deployed.
- **Reproducible scorecard** (`northstar-agent-interop/remote_worker.py`):
  36 static checks across six areas; every check targets a real symbol in the
  tree and the four ops gaps are explicit `MISSING` probes — the T5 work
  list. Current score 89/100: contracts/host/durable-run/interop/audit all
  100%, ops 33%. `python3 -m remote_worker --score` is CI-runnable and cannot
  drift from the code it measures. Scorecard quality is itself tested
  (kernel checks stay green, MISSING probes stay red until deliberately moved).
- **Chinese assessment** (`docs/dx-remote-worker-assessment.zh-CN.md`):
  TL;DR, asset inventory, protocol mapping, transport options, scores with
  evidence, and the concrete next increment (T5).
- API pages 52 → 53 modules. Interop tests 49 → 54.

## Unreleased (ninth batch) — templates and scaffolding (P3-2)

- **`northstar-agent-runtime new <directory>`** (`scaffold.py`) generates a
  minimal governed project whose defaults are the governance defaults —
  safe first, loosen deliberately:
  - `.northstar/config.toml` — `northstar.policy.v1` + date-based `revision`,
    with `agent = "reviewer"` baked in (every default run is read-only);
  - `.northstar/agents/reviewer.md` — a read-only, plan-mode reviewer agent;
  - `AGENTS.md` — project instructions (auto-injected);
  - `.northstar/hooks/README.md` — hooks are registered in code
    (`AgentRuntime(hooks=…)`), never auto-executed from workspace files; the
    guide ships a correct copy-paste example;
  - `.github/workflows/northstar-review.yml` — governed CI review recipe
    (template; install source and API key left as TODOs);
  - `README.md` — what was created and the three commands to try it.
- Every generated file is validated by the runtime's own loaders: the config
  parses under `load_policy_file`, the agent registers under `agent_files`,
  `doctor` is green in the scaffolded workspace, and `--dry-run` reports the
  policy identity. Refuses a non-empty directory unless `--force` (which
  never deletes).
- Runtime README "Creating a governed project (`new`)" section; layout row,
  `py-modules`, CI compile line and docstring API manifest (51 → 52 modules)
  updated. Runtime tests 522 → 536.

## Unreleased (eighth batch) — policy as code: schema versioning + revision (P3-1b)

- **Canonical policy identity** in `northstar-run-contract/policy.py`:
  `northstar.policy.v1` + revision rules (id charset, ≤128 chars); the
  runtime mirrors the constant locally (dependency-free), both pinned by
  tests.
- **Runtime `.northstar/config.toml`** accepts optional `schema_version`
  (absent → v1) and optional `revision`. An unsupported (future) schema is a
  fail-closed configuration error naming the supported version — a v2 file
  can never be read with v1 semantics. `PolicyFile` carries both; dry-run
  prints `schema=… revision=…`.
- **Host policy as code**: `host_policy.load_host_policy` reads
  `northstar-policy.toml` (schema_version optional/v1, revision required,
  `[actors]` table) into a `HostPolicy`; unknown keys, unsupported schemas,
  bad revisions and unparseable actors are refused at load time. The file's
  `revision` is exactly what `authorize_run()` embeds in grants and the audit
  feed exports as `policy_revision` — decision → policy revision traceability
  end to end.
- Docs: runtime README config example gains the two keys; host README gains a
  "Policy as code" section; governance concept documents the versioned
  policy surfaces. API pages 49 → 51 modules.
  Tests: run-contract 34→41, host 28→37, runtime 515→522.

## Unreleased (seventh batch) — Python SDK embedding surface (T1)

- **Public event vocabulary** (`events.py`): `event_to_dict` shapes + result
  `EXIT_CODES` moved out of `cli.py` into one module shared by `--json`, the
  new SDK and anyone embedding the loop (CLI imports it; same output).
- **`sdk.py` — Python API**: `RunOptions` (governance knobs: permission mode,
  allow/deny, read-only, ceilings, halt-on-denial, session dir, subagents,
  provider), `run(options)` → `RunReport` (subtype, exit code, session id,
  turns, cost, denials, full event list), `stream_run(options)` → event dicts
  as they happen, and session `resume` with the CLI's same-session-id
  semantics. Workspace agent files register like the CLI does; `read_only`
  derives from tool kinds. Scripted provider default keeps it fully offline.
- **Example**: `examples/sdk/` — one run that gets a `Read` through and an
  unallowed `Write` refused at the gate (`python3 examples/sdk/run_sdk_demo.py`).
- Runtime README gains an "Embedding in Python (sdk)" section; layout table,
  `py-modules`, CI compile line and the docstring API manifest (43 → 49
  modules) all updated. Runtime tests 501 → 515.


## 0.1.0 — candidate, NOT yet released

The components are on aligned `0.1.0.dev0` and **no release has been cut**:
this repository releases only when it is ready, and the readiness gate
(`docs/guides/releasing-and-versioning.md` + `tests/test_release.py` +
`.github/workflows/release.yml`) refuses dev-suffixed or misaligned tags.
The batch notes below describe everything accumulated towards 0.1.0:
packaging and CLI engineering (P0/P1), AGENTS.md + policy config + skills +
subagents + MCP client (P2), four-layer documentation (P2-6), the canonical
NDJSON audit feed export (P3-1a), release engineering (T2) and the Python SDK
embedding surface (T1). The roadmap and scoring live in
`docs/dx-benchmark-2026.zh-CN.md`.

> The "Unreleased (first … sixth batch)" sections below are the historical
> batch notes accumulated towards **0.1.0** (P0/P1 through P3-1a + release
> engineering); none of it has shipped — see the readiness gate above.


## Unreleased (sixth batch) — audit export: JSON → NDJSON → SIEM (P3-1a)

- **Canonical audit feed `audit.ndjson/1`** in `northstar-run-contract`
  (`audit.py`): a strictly validated NDJSON envelope (`schema_version`,
  `component`, `event`, `ts`, `level`, `payload` + optional `seq` and
  correlation ids). Unknown envelope fields are rejected — extending the
  envelope is a schema revision, never a silent drift.
- **Runtime bridge** (`audit_export.py` + `cli sessions export`): replays one
  JSONL transcript to stdout as the audit feed. Denials, failed tool results
  and `error_*` results carry `"level":"error"`; `ts` is the record's original
  timestamp, never re-stamped. Mirrors the envelope locally: the runtime stays
  dependency-free.
- **Durable-run bridge** (`durable_audit.py`): every `EventStore` event maps
  into the feed with its identity preserved (`event_id`/`task_id`/`run_id`/
  `step_id`/`trace_id`/digest); failed/denied/error statuses raise the level to
  `error`.
- **Host bridge** (`host_audit.py`): verified authorization grants export as
  `authorization_grant` records (actor, run, workspace, capabilities, policy
  revision, expiry); tampered tokens stay verification errors, never records.
- SIEM shipping guidance and the normative envelope table live in
  `docs/concepts/audit-trail.md`; API pages regenerated (43 → 47 modules).
  Tests: run-contract 22→34, host 24→28, durable 59→65, runtime 488→501;
  repository total 701 → 736.

## Unreleased (fifth batch) — documentation in four layers (P2-6)

- **Per-component README link targets.** Every component README now opens with
  a `## Concepts, guides and API reference` section pointing to the
  cross-component concept pages, the guide pages and its own API page —
  quick start → concepts → guides → API reference, instead of one flat file.
- **Concept and guide pages** under `docs/concepts/` (governance, audit trail,
  handoff and contracts) and `docs/guides/` (governed-run cookbook, packaging
  and CI), each with accurate cross-links into the READMEs and API pages.
- **Docstring-generated API reference.** `tests/docbuild.py` (pure `ast`,
  stdlib-only and offline-safe — it never imports the modules it documents)
  renders `docs/api/<component>.md` for all six components (43 modules,
  committed). `python3 tests/docbuild.py build` regenerates; `verify` checks
  freshness byte-for-byte and that every internal markdown link resolves.
- **`examples/README.md` index page** covering every example recipe (demo,
  ci-readonly-review), with a "where to start" decision list.
- **CI documentation job = structure + build + links** (`test.yml`):
  structure unit tests plus a dedicated `python3 tests/docbuild.py verify`
  step. Repository documentation tests 3 → 8.

## Unreleased (fourth batch) — minimal MCP stdio client

- **MCP stdio client** (`northstar-agent-runtime`, experimental). `--mcp-server
  NAME=COMMAND...` (repeatable) connects one Model Context Protocol server as a
  child process speaking JSON-RPC 2.0 over stdio; `--mcp-timeout-ms` bounds each
  request. The handshake (`initialize` → `notifications/initialized` →
  `tools/list`) runs under the deadline, and a server that stops answering is
  TERM→KILLed as a process group (client-side line/call caps bound output).
- **Governed by default:** every remote tool registers as
  `mcp__<server>__<tool>` with `kind="other"`/mutating-by-default, so under the
  `default` permission mode it is denied until `--allow-tool` names it; policy
  files may deny `mcp__*` names ahead of connection (forward-looking, like
  `CodexReadOnly`); all calls still cross the gate and fire hooks. MCP is a
  tool transport, never a policy bypass.
- **Fail-closed CLI:** an unreachable server, a bad `NAME=`, a server that
  exceeds the tool/schema caps, or `--mcp-server` combined with `--agent` (an
  agent run's tool subset is fixed) are configuration errors (exit 64).
  `--dry-run` and `doctor` list configured servers without spawning them.
- Verified offline against `tests/fixtures/mcp_echo_server.py` (pure stdlib),
  including timeout, error-result, and process-group cleanup paths. Runtime
  tests 470 → 488.

## Unreleased (third batch) — repository agents and skills

- **Repository-defined subagents (`.northstar/agents/*.md`)**. A markdown file
  with strict frontmatter (`name`, `description`, `tools`, optional `read_only`,
  `permission_mode` limited to `default`/`plan`, ceilings no higher than the
  runtime's built-in limits, `model`, `allow_delegation`, `require_verdict`)
  and a prompt body compiles into the same `AgentDefinition` a built-in agent
  uses: runnable with `--agent`, delegatable through `Task` under the existing
  delegation gate, listed by `cli agents --workspace`. Names may not shadow a
  built-in agent or another file; `read_only` only narrows the tool set;
  unknown keys, unknown tools, loosening modes/ceilings, unparseable
  frontmatter, and symlinks escaping the workspace are configuration errors
  (exit 64) — never silently ignored. `--no-workspace-agents` skips discovery.
- **Agent Skills, read-only (`.northstar/skills/*/SKILL.md`)**. Progressive
  disclosure: only each skill's `name` and `description` enter the system
  prompt; the model reads the full file with the ordinary sandboxed `Read`
  tool when a task matches. Skill files are knowledge, not an execution or
  permission channel; everything resolves strictly inside the workspace root.
  `--no-skills` disables the listing.
- **Strict frontmatter reader** (`frontmatter.py`): a dependency-free subset of
  YAML frontmatter shared by both file types, with duplicate/malformed/unknown
  content failing closed.
- **Visibility:** `doctor` and `run --dry-run` report `workspace_agents=` and
  `skills=` lines; the demo workspace now ships one repository agent and one
  skill. Tests: runtime suite grows to 470 offline tests (24 new across
  frontmatter, skills, agent files, and CLI integration).

## Unreleased (second batch) — repository policy and project context

- **`.northstar/config.toml` workspace policy file** (`northstar-agent-runtime`).
  A repository that ships one pins the run's defaults; it may only ever
  *tighten*: `permission_mode` limited to `default`/`plan`, `allow_tools`
  rejected (approvals stay per-run CLI decisions), ceilings may only lower the
  built-in values, denials and `read_only` are an additive floor that even
  `--allow-tool` cannot resurrect, and file denials stay terminal in the
  permission gate's first layer. Unknown keys, unreadable TOML, unknown tool
  or agent names, and loosening values are configuration errors (exit 64) —
  policy is never silently ignored. When both the file and the CLI set a
  ceiling, the lower wins; `halt_on_denial` is true if either says so;
  `--no-policy-file` skips the file for one run.
- **Project context (`AGENTS.md`)**. A `AGENTS.md` in the workspace root (or the
  file named by the policy's `project_context`, or an explicit `--context-file`)
  is appended to the system prompt behind a clear delimiter. Discovery resolves
  strictly inside the workspace root — a symlink pointing out is refused, never
  followed — and oversized files are truncated with a marker.
  `--no-project-context` disables discovery.
- **Visibility:** `cli doctor` and `run --dry-run` report the effective
  `policy_file=` and `project_context=` inputs before anything is sent; a
  policy error fails a dry run exactly as it fails a real run.
- **Demo:** `examples/demo/workspace/` now carries an `AGENTS.md` showing the
  convention. Tests: 446 offline runtime tests green; the tighten-only limits
  are asserted to stay in sync with the loop's built-in defaults.

## Unreleased — DX foundations: installable packages, CLI self-checks, session read-back

Phase 0–1 of the DX roadmap (see `docs/dx-benchmark-2026.zh-CN.md` for the full
analysis and remaining phases). Everything below is additive; no runtime
semantics changed.

- **All six components are pip-installable.** Each `components/*/pyproject.toml`
  declares `version = "0.1.0.dev0"`, real dependencies, and flat-module layouts
  that match the existing in-tree names. The agent runtime additionally ships a
  `northstar-agent-runtime` console script with lazy SDK imports (`[anthropic]`,
  `[tracing]`, `[full]` extras; no hard dependency).
- **The `tools.py` / `tools/` name collision is gone.** The module moved into
  `tools/__init__.py`, so `import tools` and `import tools.verify_invariants`
  both resolve; the guard-verification harness now mutates
  `tools/__init__.py` and runs in CI.
- **Dependencies are declared, not spliced.** `northstar-host` depends on
  `northstar-run-contract`; `northstar-durable-run` and `northstar-agent-interop`
  depend on both. All `PYTHONPATH=` prefixes are gone from CI and the Makefile
  (the test modules bootstrap sibling paths themselves); CI installs by
  dependency chain and runs a packaging smoke per component; `make install`
  builds one virtualenv with every component.
- **New CLI surface (`python3 -m cli`):** `--version` (single source
  `_version.py`), `doctor` (side-effect-free environment self-check; fails on
  broken checks, warns on missing optional SDKs), `run --dry-run` (prints the
  resolved tools/allow-deny/ceilings/pricing and exits without constructing the
  provider or sending a request), and `sessions list|show [--json]` (read-only
  read-back of the append-only audit transcripts). `--probe-sidecar` with the
  live provider now explains how to install the missing SDK instead of
  tracebacking.
- **One-line offline demo:** `make demo` (or `sh examples/demo/run_offline.sh`)
  runs a full governed loop with a tool call, policy, ceilings, and an audit
  transcript — no API key, no network, no SDK.
- **CI-only read-only review recipe:** `examples/ci-readonly-review/` — governed
  PR review with `--read-only`, turn and dollar ceilings, `--halt-on-denial`,
  and a session transcript kept outside the reviewed workspace; includes a
  GitHub Actions template and the exit-code contract.
- **Releasing guide** added to `CONTRIBUTING.md` (dependency-graph release
  order, immutable tags, semantic majors for contract components).
- Tests: 621 offline tests green across the repository (agent runtime 413,
  including 4 skipped where the SDK is absent); the five-guard invariant
  harness turns each reverted guard red and keeps the untouched copy green.


This repository establishes the Northstar Agent OS name and publishes five independently maintained components: Northstar Codex Sidecar, the Northstar Run Contract, the Northstar Agent Runtime, host-side candidates, and backend-neutral Agent Interop foundations.

## Agent Runtime (unreleased)

- **Governed agent loop with the Claude Agent SDK capability surface:** `SystemMessage` / `AssistantMessage` / `UserMessage` events and exactly one `ResultMessage` per run, whose subtype distinguishes `success` from `error_max_turns`, `error_max_tool_calls`, `error_max_budget_usd`, `error_permission_denied`, and `error_during_execution`. Every foreseeable condition is an event; a foreseeable failure never reaches the caller as an exception.
- **Reasoning here, execution there:** the runtime holds no Codex credentials and never spawns a model CLI. The `CodexReadOnly` tool is registered only when a sidecar socket path is supplied, and one request travels over one private Unix-socket connection to `components/northstar-codex-sidecar`.
- **Ten lifecycle hooks** with a uniform handler signature: `PreToolUse` (veto or rewrite input), `PostToolUse`, `PostToolUseFailure`, `UserPromptSubmit`, `Stop` (may refuse to stop and feed its reason back), `SubagentStart`, `SubagentStop`, `PreCompact`, `SessionStart`, `SessionEnd`. A deny is terminal — later hooks cannot overturn it — and a hook that raises on a veto-capable event fails closed.
- **Three permission layers in a fixed order:** `disallowed_tools` always wins, then `allowed_tools`, then `permission_mode` plus the optional host `can_use_tool` callback. Under `default`, a mutating tool with no approval callback is denied rather than executed.
- **Three independent ceilings** (`max_turns`, `max_tool_calls`, `max_budget_usd`), priced from real per-million-token rates including cache-read 0.1× and cache-write 1.25×; an unknown model falls back to conservative pricing and marks `pricing_estimated`.
- **Subagents** with their own context, declared tool subset, ceilings, and optionally a different provider. Delegation is gated per tool the subagent declared, never by the literal name `Task`; nested delegation is off by default with `max_subagent_depth` as a backstop. The built-in `evaluator_agent()` is read-only and default-FAIL.
- **Append-only JSONL sessions** with an `fsync` per write, `0600` files under a `0700` directory, and a truncated final line skipped rather than treated as corruption. A session id is generated even when nothing is persisted.
- **Compaction that only cuts at a safe boundary** with no pending tool call, so a summary can never orphan a `tool_use` from its `tool_result` and produce an API 400 the model cannot recover from.
- **Span tracing** as `run → turn[n] → generation | tool:Name | subagent:Type` with cost attributes, recording usage before the span ends (OpenTelemetry discards a late attribute write silently) and never recording prompt text or tool output bodies.
- **Sandboxed tools** with symlink-resolution-before-containment-check, plus caps of 256 KB per `Read`, 200 matches per `Grep`, and 500 entries per `LS`, each announced in the tool result itself.
- **383 offline tests**, including an integration test that starts the real sidecar `serve()` on a temporary Unix socket and pushes a 100,000-Chinese-character prompt through a full agent loop. Each core invariant has been verified to fail when its guard is individually reverted.
- **Known gaps:** the live Anthropic API is unverified in this repository's sandbox (only an injected fake client is exercised), MCP is not implemented, and process-group `TERM`→`KILL` cleanup is not verified on real Linux here. See `components/northstar-agent-runtime/README.md`.

## Run Contract foundation

- **Versioned Run Request:** strict schema, bounded IDs and prompt, timeout limits, task-kind allowlist, and requested-capability syntax.
- **Versioned Run Receipt:** explicit statuses and postcondition verdicts (`verified`, `failed`, `unknown`).
- **Authenticated Run Binding:** expiring HMAC-SHA256 binding for `run_id`, `actor_id`, and `workspace_id`; host-key possession is kept separate from authorization.
- **Strict Sidecar adapter:** only `request_id`, `prompt`, and `timeout_ms` cross the legacy Sidecar boundary; unknown fields and unverified bindings are rejected.

The contract is a local foundation, not a production authorization or workspace broker. Native Linux deployment, caller identity, per-run workspace creation, and policy grants remain separate host-level responsibilities.

## Fixes since the initial component

- **`CODEX_HOME` is no longer double-nested under systemd.** The unit set `CODEX_HOME=/var/lib/northstar-codex/codex-home` while the sidecar appended a second `/codex-home`, so Codex looked for credentials in a directory the host never populated. `CODEX_HOME` is now passed to the child verbatim, and the workspace default is decoupled from it so run inputs and credentials never share a directory. Tests assert the unit's `Environment=` lines against `service.service_config()`.
- **A maximum-length prompt is no longer rejected by framing.** The socket reader capped input at 200,000 bytes while the validator capped the prompt at 100,000 characters, so a 100,000-character CJK prompt (300,054 bytes raw, 600,182 bytes as `\uXXXX` escapes) came back as `invalid or oversized request`. The wire cap is now derived from the prompt cap and covers both serialisations.
- **`serve()` enforces the socket path contract.** `service.validate_socket_path` was previously asserted only in tests; the listener now refuses to bind any path it rejects, and does so before creating a socket file.
- **`install.sh` produces a startable service.** It now requires root, creates the `northstar-codex` system account and the `/var/lib/northstar-codex` state directories, normalises `PATH` so the sbin account tools are found, warns when `codex` is absent, and is idempotent. Both lifecycle scripts are now mode `0755` so the documented `sudo ./install.sh` works from a fresh clone.

## Host-side local candidates

- **Host authorization and workspace candidate:** `components/northstar-host/`
  adds explicit actor-to-capability default-deny policy grants and
  host-derived opaque `0700` workspace allocation. It re-verifies the Run
  Binding and grant at allocation time and never executes commands.
- **Durable Run vertical slice:** `components/northstar-durable-run/` adds a
  local candidate for canonical task/run/step/event identity, append-only
  replayable history, checkpoints, leases, per-call action gates, independent
  postcondition verification, minimal trace metrics, and a deterministic
  10-fixture task-level evaluation harness. Its local suite proves component
  and fixture behavior only; it is not a production scheduler, sandbox, or
  deployment.

These candidates are local-only and have not been deployed to 103, 104, a
dormitory host, or production OpenBot. They are not a complete workspace
broker, sandbox, identity system, or production safety proof. Native Linux
concurrency, filesystem race, lifecycle, and deployment validation remain
outstanding.

- **Agent interoperability candidate:** `components/northstar-agent-interop/`
  adds a backend-neutral signed attestation, narrowed handoff grant, context
  envelope, typed adapter receipt boundary, and a local-only
  `orchestrator → Claude Code → Codex → Hermes` canary. The canary uses fake
  executors only and does not connect real vendor backends.
- **CLI process adapter candidate:** the interop component includes a bounded,
  no-shell process adapter and disabled-by-default specifications for Codex,
  Claude Code, and Cursor. No vendor CLI is installed or authenticated here.

## Scope of this release

- restricted Unix-socket transport;
- bounded request validation;
- read-only, ephemeral Codex execution;
- structured errors and redaction;
- process-group timeout cleanup;
- systemd hardening template;
- deterministic Python tests.

## Explicit non-goals

This is not yet a complete multi-agent operating system, hosted service, or
endorsement of the upstream OpenBot project. Runtime identity binding, per-run
workspace authorization, durable execution integration, native Linux E2E, and
production deployment integration remain host-level responsibilities or future
work.

See [README.md](README.md) for installation and security boundaries.
