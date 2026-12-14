# G6 — the web coordinator

**Gap:** `G6-web-coordinator-plan-dispatch`
> Web coordinator: keeps the target model, dispatches experts by
> endpoint, collects structured results; plans and schedules only, never
> fires payloads itself

**Status:** CLOSED — verified by `g6.web.coordinator.keeps.the.target.model`
(and the other three `g6.web.coordinator.*` items, plus the API item
`hexapi.g6.web.coordinator.runs`).

## What it is

- `tools/g6_web_coordinator.py` — the coordinator (importable and CLI).
- `tests/cases/g6_web_coordinator.py` — four items.
- `hexapi/registry.py` — `g6.web_coordinator`, the API surface (23 tools
  now).
- `tests/cases/hex_api.py` — `hexapi.g6.web.coordinator.runs`: the
  coordinator really runs through the API against a real HTTP target.

The gap's blocker was "needs the target-model crawler (W4) or a
hand-written endpoint list first". Neither was needed: the coordinator
**derives** the model from the target's own body, and the target is the
lab's own DVWA peer.

## The three jobs

### 1. Keep the target model

One model of the target: its pages, its forms, its parameters, their
**values**, its methods. And it is **durable** — saved and reloaded — so
a second run sees the same target the first run saw. A model rebuilt
from scratch on every run is a model whose two runs are not comparable,
and a report that cannot be compared to the previous report is a rumour.

The endpoint's **class** is *derived from its path*, not declared. A
class a human types in can drift away from the endpoint it names, and
then the dispatch sends the wrong expert.

> **MEASURED.** The model's parameters include their values, and that
> matters: DVWA's sqli page only **runs** the query when the submit
> button's name *and value* are in the query string. A model that
> records `Submit=` sends nothing, and the target then answers every id
> with an empty result — which a scanner reads as "not injectable".

### 2. Dispatch experts by endpoint

Each expert declares the endpoint **classes** it covers; each endpoint
has a class. The dispatch is a **pairing**, not a cartesian product:

```
dispatch = { (e, endpoint) : class(endpoint) ∈ capabilities(e) }
```

An endpoint that no expert covers is reported **UNCOVERED**, in the
report — not quietly dropped. A silent skip is a hidden gap in the
coverage, and a coverage report that omits the gaps is worse than no
coverage report.

### 3. Collect structured results

Every dispatched pair produces exactly one result, and every result
carries one of three verdicts:

| verdict | meaning |
|---|---|
| `CONFIRMED` | the expert checked and FOUND the condition |
| `REFUTED` | the expert checked and DID NOT find it |
| `INCONCLUSIVE` | the expert could not run: the tool is missing, the target was unreachable, the parameter was dead, or the expert raised |

The load-bearing distinction is `REFUTED` vs `INCONCLUSIVE`. An
`INCONCLUSIVE` is **not** a clean result, and the tool never lets it
become one.

## The coordinator never fires a payload

This is the gap's own wording, and it is made structural rather than
merely intended:

- **The coordinator's general client issues only GET and HEAD.** There
  is no `post` method on it. A coordinator that POSTed a form it read
  would be firing, however innocent the form looked.
- **A URL carrying a payload marker is refused** — and the refusal
  raises, so the request is **not sent**. A refusal that quietly
  downgraded to a GET would be reporting something the tool never did.
  The check sees the **percent-decoded** URL too, so `%27` is caught as
  `'` (this was a real hole: the first version only saw the raw URL).
- **An endpoint whose model carries a payload is refused** and the
  refusal is **recorded in the report**, with the marker that tripped
  it.
- **The ONE exception is the login**, and it lives in its own class
  (`_LoginClient`) so the general client's rule is not quietly widened.
  A login is a credential submission to the target's *own* login form,
  not an attempt to break something; and it is *proved* from the
  target's body (the login form must be gone **and** the logout marker
  present), not from the 302.

The payloads are the **experts'** business, and the experts are named.

## The negative must be earned

A scanner that reports "not injectable" against a page that never
exercised the parameter has measured nothing.

> **MEASURED 2026-12-12.** The first end-to-end run against the live
> DVWA reported sqlmap `REFUTED` on `/vulnerabilities/sqli/` — against
> a page that **is** injectable. The cause was the model's empty submit
> value: the query never ran.

So the sqlmap expert **proves the parameter is live** before the
scanner's word is believed: the endpoint is fetched with two different
values of the parameter, and the two bodies must **differ**. If they
are identical, the parameter reaches nothing and the result is
`INCONCLUSIVE` — with the reason — not `REFUTED`.

> **MEASURED, after the fix.** Both `/vulnerabilities/sqli/` and
> `/vulnerabilities/sqli_blind/` come back `CONFIRMED` — sqlmap reports
> the parameter is injectable, against a parameter proven live.

## The own-lab guard

The coordinator reaches a network, so "own lab only" is a structural
rule, not a promise. The target's host must resolve into the **local
space** (loopback and the RFC1918 ranges). A name that does not resolve
is **not** local — "I could not check it" is not "it is safe" — and the
guard refuses it.

The check is at the **door**: the API adapter refuses the job before it
is submitted, and the CLI refuses before it crawls. So a job can never
point the coordinator at a host outside the local space.

## The teeth

`g6.web.coordinator.has.teeth` mutates a **copy** of the tool in a temp
dir — never the shared tree — and shows each guard stops working:

| # | mutation | what the copy then does |
|---|---|---|
| 1 | the safe-method rule removed | the coordinator POSTs |
| 2 | the payload-marker rule removed | the coordinator fires a payload |
| 3 | the capability pairing removed | the sqlmap expert goes to the auth endpoint |
| 4 | the uncovered report removed | the uncovered endpoint vanishes |
| 5 | the missing-tool check removed | the missing tool is no longer named |
| 6 | the liveness proof removed | a dead parameter is no longer `INCONCLUSIVE` |

Each has a **control**: the unmutated tool refuses in all six cases. A
mutation that does not change the outcome fails the item — a guard that
cannot be shown to fail has not been shown to work.

The fixture is a **real HTTP server** on a loopback port, started by
the test, so the coordinator's own safe-request rule is exercised over
a socket rather than against a mock.

## Reproducing it

```
python3 tools/g6_web_coordinator.py --base-url http://<own-lab-peer> \
    --user admin --password password --model work/g6/web-model.json
```

Measured against the lab's own DVWA peer on an isolated network:
**16 endpoints, 18 assignments, 16/16 covered**, the two injection
endpoints `CONFIRMED` by sqlmap, and the coordinator's own requests
all GET/HEAD. Exit 0.

Against an off-site target the tool refuses and exits 2.
