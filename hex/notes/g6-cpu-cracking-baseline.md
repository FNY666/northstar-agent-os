# G6 — the CPU password-cracking baseline, on own weak hashes

**Gap:** `G6-cpu-password-cracking-baseline-on-own-weak-hash`
> CPU password-cracking baseline on own weak hashes: Hashcat benchmark
> and John dictionary run with recorded results

**Status:** CLOSED — verified by `g6.crack.baseline.own.hashes` (and the
other three `g6.crack.baseline.*` items).

## What it is

- `tools/g6_cpu_cracking_baseline.py` — the baseline (importable and CLI).
- `tests/cases/g6_cpu_cracking_baseline.py` — four items.

The baseline answers two questions with two numbers each, on **hashes the
tool generated itself**: how fast is this host at cracking, and does the
local toolchain crack a known-weak hash at all.

## The gap's previous state was two different mistakes

> "Hashcat 6.2.6 has no OpenCL runtime in the sandbox and exits; John
> 1.9.0 dictionary attack on an own MD5 weak password cracked 0
> (inconclusive)"

Both halves of that sentence were wrong, in different ways.

**1. Hashcat was judged on the wrong criterion.** Hashcat was not broken.
It was measured on a host with no OpenCL runtime, and it exited before
doing any work. *A tool that exits is a TOOL STATUS, not a cracking
result*, and the two must not land in the same field. The tool now
measures the **backends** first (`hashcat -I`) and the **benchmark**
separately (`hashcat -b -m 0`), because "hashcat exited" and "hashcat
has no OpenCL device" are two facts, not one.

> **MEASURED on this host.** hashcat v7.1.2 with the PoCL OpenCL 3.0 CPU
> backend: backend `#01 / cpu--0xd0c`, device CPU, OpenCL present,
> `Speed.#01 ... 64744.2 kH/s` on one run and `82674.0 kH/s` on another
> (the host is loaded, so the number moves). The gap's "no OpenCL runtime"
> claim was stale and host-specific.

**2. John was judged on a hash type it could not load.** This John's build
compiles the dynamic formats **out**, so `raw-md5` is not a format here,
and a bare MD5 hex digest loads as **zero hashes** — which reads exactly
like a run that cracked nothing. A non-run reported as a zero crack is a
measurement of the wrong thing. The tool now **probes** which formats the
local John actually supports and says which one it used.

> **MEASURED.** `john_formats` on this host returns
> `['md5crypt', 'descrypt', 'bcrypt']` — no `raw-md5`, no `md5`.

## Four states, and they are not the same

| state | meaning |
|---|---|
| `CONFIRMED` | the tool ran, loaded the hash, and cracked it |
| `FALSIFIED` | the tool ran, loaded the hash, and cracked **nothing** — though the password IS in the wordlist |
| `UNAVAILABLE` | the tool is not installed, **or** the run loaded no hash (a **non-run**) |
| `INCONCLUSIVE` | the baseline as a whole: an `UNAVAILABLE` leg, or only one of the two legs cracked |

The load-bearing distinction is between the last two rows of the table
above: a **non-run** is not a **zero result**. The tool refuses to report
a crack it did not earn, and refuses to report a zero it did not measure.

The baseline is `CONFIRMED` only when **both** legs cracked. One leg is
not a baseline.

## The potfile is disabled, because a cached answer is not a measurement

> **MEASURED 2026-12-11.** The first run of this tool inherited a potfile
> entry for its own hash from an **earlier manual run**. hashcat said "All
> hashes found as potfile entries", did no work, and the tool read that as
> "cracked nothing" — a false negative produced by a **cached** answer.

So the run passes `--potfile-disable`. The answer must be earned by the
run that reports it.

## The hashes are own, and the guard is load-bearing

Every hash the tool cracks, it generated itself, from a password **it
chose**, for a wordlist **it wrote** — and the target password is *in*
that wordlist, so a working toolchain must crack it. The report says so
in its `note` field.

This is enforced, not merely documented:

```python
def assert_own_password(password):
    if password not in WORDLIST:
        raise BaselineError("the password is not one this tool chose: the "
                            "baseline runs on OWN weak hashes only")
```

`make_own_hash` calls it, so a caller cannot hand the tool a foreign
credential to hash. The teeth test removes this guard in a **copy** of
the tool and shows the copy will hash a password it never chose; the
unmutated tool refuses. No third-party credential is touched anywhere in
this gap.

## The teeth

`g6.crack.baseline.has.teeth` mutates a **copy** of the tool in a temp
dir — never the shared tree — and shows each guard stops working:

| # | mutation | what the copy then does |
|---|---|---|
| 1 | the cracked-detection removed | a run that cracked nothing is reported as a crack |
| 2 | the loaded-detection removed | a run that loaded no hash is reported as a **zero crack** |
| 3 | the own-password guard removed | the tool hashes a password it did not choose |
| 4 | the format probe removed | a format this build does not have is claimed |

Each has a **control**: the unmutated tool refuses in all four cases. A
mutation that does not change the outcome fails the item — a guard that
cannot be shown to fail has not been shown to work.

## Reproducing it

```
python3 tools/g6_cpu_cracking_baseline.py --outdir work/g6/crack
```

Measured verdict on this host: **`CONFIRMED`** — hashcat and john both
cracked the own hash with the own wordlist; `exit=0`.

The tool exits non-zero for anything that is not `CONFIRMED`, so it can
be used as a gate rather than a report.
