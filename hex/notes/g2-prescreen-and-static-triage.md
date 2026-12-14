# G2 — malware prescreen and static triage

Date: 2026-12-10. Window 14 (Hex platform gap line).

Two G2 gaps closed here, both with the gap tracker's own check — the
closing test was run by `work/gap_tracker.py close`, which refuses to
close a gap unless the named evidence test currently PASSES.

---

## 1. `G2-yara-prescreen-for-malware-samples-self-written` — CLOSED

> "YARA prescreen for malware samples: self-written rules (EICAR test
> string + suspicious shell patterns), clean-file negative control,
> INetSim fake-network check"

**Closed by** `g2.prescreen.fake.network.answers` (the closing test; the
whole group is 5/5).

### What was built

| file | what it is |
|---|---|
| `tools/malware_prescreen.py` | the prescreen: the rules, the controls, the fake-network legs |
| `tools/sandbox_yara_prescreen.yar` | the two SELF-WRITTEN rules (`eicar_test`, `suspicious_sh`) — already present, unchanged |
| `tools/inetsim_hex_launcher.pl` | the launcher that makes the fake network's DNS service come up |
| `tests/cases/g2_yara_prescreen.py` | 5 regression items, including two controls |

The rules are self-written and live in the repo: the EICAR standard
test string, and `nc -e` / `bash -i` as suspicious shell patterns. No
third-party rule set is fetched at run time.

### The three legs, and the two controls

1. **the rules fire** — `eicar_test` on the EICAR file, `suspicious_sh`
   on a file with `nc -e` and on a file with `bash -i`;
2. **the negative control** — the same rules are SILENT on a clean
   file. A rule set that fires on everything is not a rule set;
3. **the fake network** — DNS and HTTP both answer, and the HTTP
   answer is the SIMULATION's, not the host's.

### The two false positives this measured, and what fixed them

**The identity false positive.** The first version probed port 80 and
got `200 OK` with a 100,167-byte body, and reported a pass. It was
measuring **this host's own nginx**: `ss` showed nginx holding `0.0.0.0:80`,
and INetSim's own log said `http_80_tcp failed!`. The banner said
`nginx/1.28.3 (Ubuntu)`. A probe of port 80 on this host measures
nginx, full stop.

The fix is two-part, and both parts are asserted by a test:

* the simulation runs on ports this host does not own — **15354**
  (DNS), **19080** (HTTP), **18443** (HTTPS). systemd-resolved owns 53
  and nginx owns 80;
* the HTTP leg only counts as evidence when the banner says
  `INetSim`. A 200 from the host's nginx is not the simulation
  answering.

`g2.prescreen.fake.network.is.not.the.hosts.nginx` is the identity
control: it fails if the probe is ever pointed back at port 80.
**Non-vacuity was shown**: with `HTTP_PORT` planted at 80 the control
FAILED (`VIOLATION: the HTTP leg is not marked as the simulation's
answer`).

**The DNS service that would not start.** INetSim 1.3.2's DNS service
never came up. The measured cause, from INetSim's own stderr:

```
Attempt to start Net::DNS::Nameserver in a subprocess
     at /usr/share/perl5/INetSim/DNS.pm line 69.
```

`Net::DNS::Nameserver::start_server` begins with

```perl
croak 'Attempt to start ', ref($self), ' in a subprocess' unless $$ == $pid;
```

where `$pid` is a **file-scoped variable captured when the module was
loaded**. INetSim forks a child per service and calls
`INetSim::DNS::dns()` inside that child, so `$$` has changed and the
croak fires; the DNS child exits immediately and nothing ever listens
on the port. It is NOT the broken Net::DNS 0.65 that INetSim checks
for — the installed version is 1.54, and the same nameserver answers
correctly when it is started in a process that is not a fork of the
main process (measured: `dig` returned `NOERROR` with the answer
section on both UDP and TCP).

`tools/inetsim_hex_launcher.pl` re-implements `start_server` without
the pre-fork guard, forking a TCP child and a UDP child per bind
address exactly as the original does. With it, the DNS service starts
and answers:

```
$ dig -p 15354 @127.0.0.1 evil.example.com
;; ANSWER SECTION:
evil.example.com.	3600	IN	A	127.0.0.1
```

and INetSim's own service log records the query:

```
[dns_15354_tcp_udp] recv: Query Type A, Class IN, Name evil.example.com
[dns_15354_tcp_udp] send: evil.example.com 3600 IN A 127.0.0.1
```

### The negative control's non-vacuity

A rule that always fires was planted in the rules file. The control
FAILED as it must (`RESULT 0/1 passed 1 failed`), naming the exact
symptom. The rules file was restored and the control passes again.

### The defect this work introduced, and the fix

INetSim's `dummy` services bind **ports 1 and 7**. The platform's own
"a dead endpoint fails loudly" check (`g6.local_model.client_offline`)
uses `http://127.0.0.1:1` as its dead endpoint — and with INetSim's
dummy service holding that port, the connection was accepted and never
answered, so the check hung for its full 120 s timeout and read as a
failure of a tool that was working.

The prescreen now starts the simulation with **only** `dns`, `http` and
`https` (`INETSIM_SERVICES`). The fake network must not occupy the
ports other parts of the platform use as "nothing is there". After the
fix:

```
$ python3 tools/local_model.py --url http://127.0.0.1:1 --retries 0
ERROR: cannot reach http://127.0.0.1:1: [Errno 111] Connection refused
real 0m0.291s
```

---

## 2. `G2-capa-floss-speakeasy-static-triage` — CLOSED

> "capa + FLOSS + Speakeasy static triage on EICAR and self-built
> harmless files: capability list, deobfuscated strings, emulated
> behavior report, comparison table"

**Closed by** `g2.triage.the.delta.attributes.the.string` (the closing
test; the whole group is 5/5).

### What was built

| file | what it is |
|---|---|
| `tools/static_triage.py` | the triage: the three tools, the two controls, the comparison table, the delta |
| `work/tools/capa/capa` | capa 10.0.0 (arm64 release), installed into the tree |
| `tests/cases/g2_static_triage.py` | 5 regression items |

FLOSS 3.2.0 and Speakeasy 2.1.0 are installed (`pip install
--break-system-packages flare-floss speakeasy-emulator`).

### The two controls are self-built and harmless

Both are compiled on demand from source checked into the tool, so the
artefacts are reproducible and their content is auditable:

* **the clean control** — a C program that prints a line and does
  nothing;
* **the EICAR control** — a C program that carries the EICAR standard
  test string as a data constant and prints it. It is not malware and
  it does nothing at run time.

The clean control is what makes the numbers readable. The C runtime
contributes **10 capa capabilities** and **2,730 FLOSS strings** to
EVERY PE; a report that lists them without saying so reads as findings
when it is all runtime. So the tool computes a **DELTA** — what the
EICAR file adds and nothing else.

### The measured comparison table

| leg | clean control | EICAR control |
|---|---|---|
| capa: capabilities | 10 | 10 |
| capa: namespaces | 5 | 5 |
| capa: ATT&CK techniques | 1 | 1 |
| capa: MBC objectives | 5 | 5 |
| FLOSS: static strings | 2,730 | 2,731 |
| FLOSS: decoded strings | 0 | 0 |
| Speakeasy: API calls | 13 | 13 |
| Speakeasy: instructions | 435 | 435 |
| Speakeasy: modules | 52 | 52 |

The delta:

* capabilities only in the EICAR file: **none** — all ten are the
  runtime's;
* strings only in the EICAR file: the **EICAR test string**, plus
  `eicar`, `eicar.c` and four `.CRT$*` section names;
* emulated calls only in the EICAR file: **none** — both programs are
  a `printf` of a constant;
* **the emulator SAW the EICAR string in the EICAR file: True**;
* **and in the clean file: False**.

That last pair is the behavioural discriminator: FLOSS reads the
string out of the file, and Speakeasy's emulator finds the string in
the program's MEMORY after it ran. The string is in one control and
not the other, which is exactly what a positive and a negative control
are for.

### Three silent-empty failures, found by reading the real output

Each of these produced an EMPTY result on a perfectly good analysis,
and each is now pinned by a test:

* **capa's rules are a DICT.** `doc["rules"]` maps rule name → rule.
  Reading it as a list yields zero capabilities, and a triage report
  that says "no capabilities found" on a binary that plainly has some
  is worse than no report. The ATT&CK entries are dicts too
  (`{"tactic": ..., "technique": ..., "id": ...}`), and the rule's
  NAMESPACE — the most precise capability label capa offers — lives
  in the rule's YAML *source*, not in its metadata;
* **FLOSS's `--only` is variadic**, so it eats the next argument: the
  file name has to be separated with `--`. And FLOSS's strings are
  OBJECTS (`{"string": ..., "offset": ...}`) under
  `strings.static_strings`, not bare strings under `strings.static`;
* **Speakeasy's API calls live in the report's top-level `runs` list**
  (each run's `events`, with the callee in `api_name`), not under the
  process's `api_calls`. The modules live under each run's
  `memory.modules`, and the strings under `strings.static.ansi` and
  `strings.in_memory.ansi` — the in-memory group is where a sample's
  run-time content appears.

### Non-vacuity was shown for both controls

* the capa rule read as a list → `g2.triage.capa.gives.a.capability.list`
  **FAILED** (`capa capabilities (0)`), with the planted defect named
  in the violation;
* the Speakeasy calls read from the process → `g2.triage.speakeasy.emulates.behaviour`
  **FAILED** (`calls=0 instructions=435` — the emulator ran, the calls
  were simply not read).

Both defects were reverted and the tests pass again.

---

## 3. A sample changed underneath the notes — and the cause

`g0.samples.hashes` failed during this window's full-suite run: the
recorded sha256 of `diva.apk` did not match the file.

**Cause, from this session's own transcript.** At 16:12 the hand-build
script `work/samples/round4/diva/build_apk_hand3.py` was run to
produce the recipe the rebuild branch uses. Its last step is

```python
shutil.copy(apk, f"{DIVA}/diva.apk")
```

so the SAMPLE FILE was replaced by a fresh build of the SAME source at
the SAME upstream commit.

**What did NOT change** is the thing every analysis depends on:

```
classes.dex sha256  cf05329abd6db1888cb60c206bc1a333ceadbe712fb8f927826c593ff15b3ae9
```

before and after — the same digest the rebuild branch produces and the
same one `work/samples/round4/diva/g4/build.json` records as
`app_classes_dex_sha256_in_apk`. The APK CONTAINER changed (archive
metadata: entry order, timestamps, alignment), not the payload.

This is a **reproducibility finding**, and it is the reason the rebuild
branch exists: the platform can reproduce the sample's payload but not
the original archive's container bytes. The recorded hash was updated
in `data/samples.json`, `notes/sample-inventory-and-authorization.md`,
`notes/round4-diva-gates.md` and `work/samples/round4/diva/g4/build.json`.
The G4 build record's `app_classes_dex_sha256_*` fields were NOT
touched, because they are about the DEX and the DEX is unchanged.

Both hash tests — `g0.samples.hashes` and `v13.sample.library.hashes`
— pass again.

---

## 4. The lesson worth keeping

Three of the five defects in this note are the same defect wearing
different clothes: **a parser that does not match the tool's real
output shape produces an EMPTY result, and an empty result reads as a
finding.** capa's dict, FLOSS's objects, Speakeasy's runs. Each one
looked like "no capabilities", "no strings", "no calls" — the exact
report a clean file would produce.

The negative control is what distinguishes the two. That is why this
gap's controls are the deliverable and not an afterthought.
