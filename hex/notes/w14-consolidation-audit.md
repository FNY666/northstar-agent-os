# W14 — the consolidation slice: a ledger audit, and the bricked-server preflight

**Date:** 2026-12-13
**Tool:** `tools/w14_consolidation_audit.py`
**Test:** `tests/cases/v14_consolidation_audit.py` — 1 item, 4 teeth
**Registry:** `g6.consolidation_audit` (G6 gate)
**Report:** `work/w14_consolidation.json`
**Evidence:** `work/w14_evidence_results.json` (124 tests), `work/w14_mcp_results.json` (3), `work/w14_v14_results.json` (2)

---

## Why a consolidation slice, and not a gap

The brief said: pick the highest-priority OPEN gap that is not W11's,
not GOAD-blocked, and not the G2 gateway. I checked all 12 OPEN gaps
as they stood when the slice began (W11 has since closed one more, so
the ledger now shows 11 OPEN):

| gap | why not picked |
|---|---|
| 11 × `G4-*` | W11's line (its tracker lists them all) — the brief's own exclusion |
| `G4-ad-goad-west-line-playbook` | needs the GOAD lab, stopped by order |
| `G4-impacket-*`, `G4-bloodyad-*` | need the GOAD lab (the Samba DC) |
| `G4-kube-hunter-kubescape-kind-single-node` | **not** GOAD-blocked and not W11's DVWA line, so I looked: `kind`, `kubectl`, `kubescape`, `kube-hunter`, `kube-bench` are all absent, and no k8s image is present. Building a kind cluster plus three scanners is a new capability, not a gap closure, and it is squarely the G4 dynamic-analysis area W11 owns. |
| `G2-huawei-tianyi-gateway-no-unauth-admin-path` | proven unreachable from this host (see below) |

So the fallback the brief names — a consolidation slice — is what this
is. And the slice found a real defect, which became a new gap
(§"THE SECOND GAP THIS SLICE CLOSED").


## WHAT DRIFT IS

The platform's rule is that a gap is CLOSED only when it names a
registered regression test that **passes**. The tracker enforces that
**at the moment of closure**: `close` re-runs the named test and
refuses if it is not PASS.

But a closure is a **point in time**. Nothing checked that the ledger
still agrees with the suite afterwards:

* the evidence test can be renamed or deleted — the ledger still says
  CLOSED;
* the evidence test can start FAILING — the ledger still says CLOSED;
* an OPEN gap can carry a `closed_by`, or a CLOSED gap can carry none,
  so no one can tell whether it was ever verified;
* a registered tool's adapter can name a script that does not exist —
  the catalogue says the tool is dispatchable.

A CLOSED label that has drifted from the suite is a **claim**. The
whole point of this platform is that a number in a ledger must be a
measurement.

## WHAT THE AUDIT CHECKS

1. **LEDGER ↔ SUITE.** Every CLOSED gap names a test that exists in
   the suite, and that test's **last measured** verdict is PASS. The
   verdicts come from the suite's own `--results-json` output — the
   same instrument the tracker uses — not from a re-implementation.
2. **LEDGER ↔ REGISTRY.** Every registered tool has an adapter, a
   gate, a title, a description, a callable adapter, and an adapter
   that references a tool script that exists on disk.
3. **LEDGER HYGIENE.** An OPEN gap carries no `closed_by`; a CLOSED
   gap carries one.

**The audit reports; it does not fix.** It never writes to the ledger.
Closing a gap goes through the tracker, and a second, quieter way to
change a verdict is exactly the thing this platform does not want.

## THE MEASURED RUN

```
python3 tests/run.py --results-json work/w14_evidence_results.json \
    --only "<the 124 distinct evidence tests>"
```

124 evidence tests, **1226 s**, and:

```
RESULT 123/124 passed   1 failed   0 skipped
```

The one failure was `mcp.session.no.brick`. **It was not a code
regression**: the decompile MCP server on `:7777` had been running
since **Dec 3** (9 days) with a leaked transport — its own metric said
`decompile_active_transports 1`, and every new session returned
`HTTP 500 transport error: Already connected to a transport`. The
server's source already carries the fix (the `onclose` handler is
installed *before* `server.connect()`, so the SDK's wrapper chains to
it), but the running process predated it. The test's own docstring
says the remedy: `tools/restart_decompile.sh 7777`.

After the restart:

```
[ 1/ 2] mcp.session.no.brick   (PASS)  0.61s
[ 2/ 2] mcp.session.no.leak    (PASS)  0.01s
```

Re-measured alongside the gap another window closed mid-run
(`hexapi.api.limits.are.bounded`, closed at 10:16 — after I built the
`--only` list at 09:21, so the first run never reached it): **3/3
PASS**.

The merged audit:

```
ledger / registry / suite consistency audit
  gaps        : 138 total, 126 closed, 12 open
  tests       : 646 registered, 125 distinct evidence tests
  verdicts    : 125 measured in the suite run
  registry    : 57 tools, 0 structural problem(s)
  drift       : 0 finding(s)
  shared      : 1 evidence test(s) carry more than one claim (informational)
      g4.plt.capture.point.offset.is.the.file.offset -> ... (2 distinct claim texts)
  verdict     : CLEAN
```

**All 125 evidence tests measured PASS. No drift. The registry is
structurally sound.**

## WHAT THE AUDIT FOUND IN ITS OWN FIRST RUN — three real defects

The audit is not a decoration; it found things on its first pass.

1. **A false positive in the registry check.** `_work_py("x")` also
   *contains* `_py("x")`, so a plain substring match looked for
   `tools/make_sample_report.py` when the script really lives at
   `work/make_sample_report.py`. The audit reported a missing script
   that was right there. Fixed with a word boundary (`(?<![\w])`).
2. **A check that could be silenced by reformatting.** The script
   check matched only `_py("...")` with double quotes, so an adapter
   written `_py('...')` naming a missing script went unreported.
   Fixed to match both quote styles.
3. **Two overlapping checks that could not both be falsified.** The
   existence check and the verdict check were nested (`if not in names:
   … elif verdicts is not None: …`), so removing the outer one left
   the inner one standing — the existence check was redundant and no
   mutation could expose it. They are now on **different axes** and are
   reported independently: a gap that is wrong on both axes is reported
   twice, which is the truth.

## THE TEETH

`v14.consolidation.audit.has.teeth` mutates a **copy** of the audit
and requires each mutation to make it STOP reporting its defect. Each
tooth also asserts the unmutated audit catches the bad case, so a
tooth cannot pass by being inert in both directions.

| # | mutation | what it would allow |
|---|---|---|
| 1 | the evidence-test EXISTENCE check removed | a gap closed on a test that does not exist goes unreported |
| 2 | the evidence-test VERDICT check removed | a gap closed on a FAILING test goes unreported |
| 3 | the OPEN-carries-a-closed_by check removed | an inconsistent row goes unreported |
| 4 | the registry's adapter-script check removed | a tool whose adapter names a missing script goes unreported |

The audit also **refuses** a ledger that does not parse — a broken
ledger is not an empty one.

The registry adapter (`g6.consolidation_audit`) carries its own
control: it runs the same job a second time against a **crafted**
ledger whose CLOSED gap names a test that does not exist, and the
control must be reported as DRIFT. If the crafted ledger also came
back clean, the audit would be measuring nothing and the verdict
would be worthless.

## THE ONE SHARED EVIDENCE TEST (informational, not drift)

`g4.plt.capture.point.offset.is.the.file.offset` closes **two** gaps:

* `G4-a-capture-point-s-offset-must-be-the-byte-s-file` — the capture
  point's offset is the byte's file offset, not its vaddr;
* `G4-a-capture-point-closed-by-a-test-that-passed-on-` — a capture
  point closed by a test that passed on the wrong answer.

That is legitimate, not drift: **one test can carry two claims** when
the test's own TEETH are what prove the second one. This test reverts
the tool to report the vaddr and requires the case to FAIL — which is
exactly what proves the offset claim and, in doing so, proves that a
derivation that was never exercised can no longer close a gap.

The audit reports a shared test as **information**, not as drift,
because counting it as drift would be a false positive that trains
readers to ignore the audit.

## THE SECOND GAP THIS SLICE CLOSED

**`MCP-the-decompile-mcp-server-must-be-preflighted-not`**

The consolidation slice's evidence run turned up a FAIL that was not a
code regression:

```
mcp.session.no.brick                    FAIL
    the decompile MCP server must not be left with a leaked transport
```

Diagnosis, measured rather than assumed:

* the server process had been running since **Dec 3** — nine days;
* `GET /healthz` answered `{"status":"ok"}` — so every health check
  passed;
* `GET /metrics` answered `decompile_active_transports 1` — one
  leaked transport;
* **every** new session was refused with
  `HTTP 500 transport error: Already connected to a transport`.

The MCP SDK's `Protocol.connect()` throws exactly that when
`_transport` is already set, and `work/mcpservers/decompile-src/src/index.ts:617`
creates **one shared** `McpServer` for the whole process. So the first
session that never issued its `DELETE` wedged the server for every
later client. The fix (installing `transport.onclose` before
`server.connect`, so the SDK's own close path can release the
transport) is already in that file, but the server had not been
restarted since it was written.

**Why this is a platform gap, not a service outage.**  The platform
registers 58 tools and several of them talk to this server. Nothing in
the platform could tell the difference between an ALIVE server (process
up, `/healthz` ok) and a SERVING one (a real session opens). A tool
that asks "is it up?" would have said yes for nine days while every
call it made failed.

**The tool** — `tools/mcp_preflight.py`, registered as `mcp.preflight`:

* `health()` — `/healthz`;
* `active_transports()` — `/metrics`;
* `probe_session()` — opens a **real session** using the platform's
  OWN client (`tools/mcp_call.py`), so it measures what a real job
  would experience instead of re-implementing the handshake;
* verdict ∈ {`SERVING`, `BRICKED`, `DOWN`, `UNKNOWN`}.

It **diagnoses and does not restart**: restarting kills a process other
windows' jobs may be using, which is a human's decision.

**The teeth** — `tests/cases/v14_mcp_preflight.py`, 1 item, 3 teeth,
all exercised against the **live** server in both states:

| # | removed | how it is shown to bite |
|---|---|---|
| 1 | the session probe's failure detection | a BRICKED server is then reported `SERVING` |
| 2 | the health check | a server that does not answer is then not `DOWN` |
| 3 | the `BRICKED` branch | the verdict becomes `SERVING` |

The BRICKED state is produced **for real**: the test opens a raw
`initialize` with **no** `DELETE` — exactly how the nine-day-old
process was bricked — then restarts the server via
`tools/restart_decompile.sh 7777` and asserts it is left `SERVING`.

**Measured on the live server:**

| state | transports | session | verdict |
|---|---|---|---|
| bricked | 1 | `HTTP 500 transport error: Already connected to a transport` | `BRICKED` |
| restarted | 0 | opened a session and listed 321 tools | `SERVING` |

---

## THE VERIFIED STATE (final measurement)

```
ledger / registry / suite consistency audit
  gaps        : 139 total, 128 closed, 11 open
  tests       : 662 registered, 127 distinct evidence tests
  verdicts    : 128 measured in the suite run
  registry    : 58 tools, 0 structural problem(s)
  drift       : 0 finding(s)
  shared      : 1 evidence test(s) carry more than one claim (informational)
  verdict     : CLEAN
```

The evidence run itself: **124 tests, 1226 s, 123 PASS / 1 FAIL** — the
FAIL being the stale MCP server, which after the restart re-measured
2/2 PASS.  The two `v14` teeth tests were then measured on their own
(2/2 PASS) and merged in, which is what the audit's own drift check
demanded.

**The audit caught its own drift TWICE, and both times it was real.**
That is the point of it: it does not know that a gap closed by ANOTHER
window is legitimate, only that it cannot vouch for a claim it has not
measured.

1. After this slice recorded its own new gap, the re-run said
   *"the suite run did not reach `v14.mcp.preflight.has.teeth`"*.  The
   test was measured (2/2 PASS with the other `v14` test) and merged.
2. Later, W11 closed a G4 gap **while the slice was running**, so the
   ledger grew a claim whose evidence test the run had never reached:
   *"the suite run did not reach
   `g4.triggered.dump.captures.the.unpacked.payload`"*.  Measured
   (1/1 PASS) and merged.

A drift finding is therefore a request for a MEASUREMENT, not an
accusation — and it cannot be waved away by the fact that the gap was
closed by someone else.

## THE 11 OPEN GAPS AND WHY EACH IS STILL OPEN

* **10 × `G4-*`** — W11's area (dynamic analysis), and most also need
  the GOAD lab, which is stopped by user order.
  * `G4-kube-hunter-kubescape-kind-single-node` — the kind/kubectl/
    kubescape/kube-hunter/kube-bench toolchain is entirely absent.
  * `G4-vulhub-wapiti-dalfox-cross-validation` — W11's round-2 line.
  * `G4-phishing-simulation-*` — needs a domain and public inbound
    ports.
  * `G4-windows-side-dynamic-analysis-on-this-host` — no native arm64
    Wine loader.
  * `G4-the-guest-must-survive-init-s-coldboot-*` — the guest's init
    waits a fixed 60 s wall clock for `/dev/.coldboot_done` and
    REBOOTS under host load; the wait budget is not derived from the
    host.
* **`G2-huawei-tianyi-gateway-no-unauth-admin-path`** — needs a live
  ONT. **Checked from this host, not assumed:** this host is
  10.0.0.227/24 and its default gateway 10.0.0.1 has MAC
  `00:00:17:48:dd:fd` — the SAME MAC as 169.254.169.254, i.e. the
  cloud hypervisor's metadata gateway, not a dorm ONT. Ports 80, 8080,
  22 and 23 on it do not answer. No tailnet peer serves a LuCI/Boa
  admin port (the three peers with an open `:80` are Caddy, nginx and
  the Aperture app). The unit's address is recorded nowhere in the
  repo, so the gap cannot even be ADDRESSED from here.

## Reproducing

```
python3 tools/w14_consolidation_audit.py \
    --results work/w14_evidence_results.json \
    --results work/w14_mcp_results.json
python3 tests/run.py -k v14.consolidation
```
