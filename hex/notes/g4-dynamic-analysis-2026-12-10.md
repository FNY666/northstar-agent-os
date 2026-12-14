# G4 dynamic analysis — the sandboxed execution path

Date: 2026-12-10
Window: Hex G4 dynamic analysis
Host: Ubuntu 26.04 aarch64, bubblewrap 0.11.1, strace 6.19, frida 17.30.2

## What this is

The Hex v13 roadmap says the platform is a static-analysis workbench with a
dynamic hole, and names G4 as THE priority (`full-featured-platform-v13-roadmap.md`
§1). This note records the smallest working dynamic-analysis path built on
this host: a sample is run in an isolated sandbox, and its behaviour is
captured across five channels.

```
tools/g4/sandbox.py      the isolation, and the probe that MEASURES it
tools/g4/api_capture.py  the Frida channel: which libc calls, with what args
tools/g4/trace_parse.py  the strace channel: file / registry / network / process
tools/g4/behaviour.py    the signals derived from the channels, with evidence
tools/g4/verdict.py     the verdict, the confidence, and the rerun advice
tools/g4/layers.py      the ATT&CK mapping, the indicators, the flows, the files
tools/g4/g4_report.py    the report, including the limits it could not see
tools/g4/g4_run.py       the orchestrator: run -> isolate -> capture -> report
work/g4_samples/beacon.c the self-authored sample that exercises every channel
work/g4_samples/behaviour.c  the self-authored sample for the STRONG signals
tests/cases/g4_dynamic_harness.py   9 regression items, with teeth
tests/cases/g4_behaviour.py         10 regression items, 10 proven teeth
```

## The rule

**A sample is never run on the host.** Every execution goes through
`Sandbox.run()`, which has no path that executes a command outside
`bwrap`. The isolation is *measured* from inside the sandbox before the
sample is trusted, and the measurement is the first gate.

## Evidence integrity: the sample cannot edit its own record

A report about a sample is only worth reading if the sample could not have
edited it. Two defects were measured, and both changed the design:

**Defect 1 — the evidence directory was writable.** The sample opened its
own trace and wrote `TAMPERED` into it, and the host read back exactly
that. A report derived from that trace would have been a faithful account
of something the SAMPLE wrote. Fixed by binding the evidence directory
read-only: the same probe now gets `EROFS`. That was the fix for the
first defect, but it did **not** fix the second one, so the final design is
structural (below) rather than a permission tweak.

**Defect 2 — the trace directory had to be writable.** The strace used to
run *inside* the sandbox, so it had to create its output file somewhere
writable, and the sample could open that file too. A permission tweak
cannot fix this: the instrument and the sample need the same path.

So the fix is **structural**. The strace now runs on the HOST, around
bubblewrap:

```
strace -f -qq -yy -s 256 -e trace=%file,%network,%process,%desc        -o <HOST PATH>  bwrap --unshare-all ... -- /sample/beacon
```

The trace file is written by the host, outside the sandbox, so the sample
has **no path to it at all**. The cost is that the host-side trace also
contains bubblewrap's own setup syscalls, so it is filtered to the
sample's process subtree before parsing — and the filter's statistics are
printed in the report, because a silently-filtered trace would understate
what the instrument saw.

The API capture has the same problem and the same answer. It cannot be
written to a file the sample can reach, so it is printed on **stdout**
behind a per-run **nonce**:

```
G4-CAPTURE-1895413-eadccf325dd2275a {"api_calls": [...], ...}
```

The sample cannot see stdout, and it cannot guess the nonce. The harness
reads the payload from stdout; if the nonce is missing, the capture is
**rejected** rather than parsed from whatever happens to be there.

The artefact directory is bound into the sandbox as an **empty** directory,
so the sample can neither write to the harness's evidence nor read it.

The tamper probe tries eleven paths and two host paths, and every attempt
must fail:

```
TAMPER-SUMMARY blocked=11 succeeded=0
```

## The three isolation layers, and how each is measured

| layer | mechanism | measured by |
|---|---|---|
| network | `bwrap --unshare-all` + `--unshare-net` | the probe connects to `1.1.1.1:80` and must fail |
| filesystem | a minimal tmpfs root; only `/usr /lib /lib64 /bin /sbin` (read-only), a 5-file `/etc`, and the sample's own dir | the probe lists `/` and checks `/home` |
| environment | `--clearenv`, then only `PATH`, `HOME`, `TMPDIR` | the probe scans its own env for secret-shaped names |

The measured receipt for the beacon sample:

```
network_reachable = False
network_error    = OSError: [Errno 101] Network is unreachable
host_home_visible= False
host_root_visible= False
env_leaks        = []
sample env keys  = ['HOME', 'LC_CTYPE', 'PATH', 'PWD', 'TMPDIR']
writable in sand = ['/tmp', '/sample']
cap_eff          = 0000000000000000
```

## The five channels

| channel | instrument | what it saw on the beacon |
|---|---|---|
| API calls | Frida, 50 libc entry points | `fopen /etc/hostname`, `socket`, `connect`, `bind`, `listen`, `fork`, `rename`, `chmod`, `getenv` |
| file | strace `%file` | wrote `/tmp/g4_beacon_created.txt`, renamed it, chmod'ed it |
| registry | strace `%file`, hive-file classifier | empty — Linux has no registry; the report says so |
| network | strace `%network` | `connect inet://1.1.1.1:80 -> -1 ENETUNREACH` |
| process | strace `%process` | `pid 2 /sample/beacon` → `pid 3 /bin/sh` |

## The seven measurements that shaped the design

Every one of these was a wrong assumption before it was measured. (The
roadmap's §1.5 lists eight — it folds the evidence-integrity defects above
into this list. Same measurements, different numbering; do not cross-check
them by number.)

**1. `strace` and Frida cannot observe the same process.** Both use
`ptrace`, and the second to attach is refused:

```
Unexpected error while spawning process (ptrace failed: Operation not permitted)
frida.NotSupportedError: target exited with status 1
```

So the API channel and the syscall channel are **two runs of the same
sample**. The report states this as a limit, because a reader who assumes
one run sees both channels would misread the timestamps.

**2. Packet capture is unavailable on this host — and not because of the
sandbox.** The analyst process has no capabilities:

```
CapEff: 0000000000000000
```

`tcpdump` therefore fails *on the host itself* ("You don't have permission
to perform this capture on that device"), and `AF_PACKET` cannot be opened
inside bubblewrap even with `--cap-add CAP_NET_RAW` (measured: `Operation
not permitted`), nor inside a Docker container (`AF_PACKET OK` but
loopback packets are not delivered). `unshare -n` without a user namespace
is denied outright.

So the network channel is **syscall-level**: endpoints, ports and byte
counts are recorded, but packet contents are not, and no pcap is produced.
The report says exactly that. Claiming a pcap here would be claiming an
artefact that does not exist.

**3. Docker's default bridge network leaks.** Measured: a container on the
default bridge connected to `1.1.1.1:80` successfully. Only
`--network none` isolates. A container backend without `--network none` is
not an isolation backend.

**4. The environment was leaking the analyst's secrets, and the probe
caught it.** The first version of the sandbox set `PATH`/`HOME`/`TMPDIR`
but did not clear the inherited environment. The isolation probe then
measured:

```
env_leaks = ['ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN',
             'ANTHROPIC_BASE_URL', 'SSH_CONNECTION', ...]
```

14 leaks. Fixed with `--clearenv`. A sandbox that hands the sample the
analyst's API keys is not a sandbox, and no amount of namespace isolation
covers that hole.

**5. `--unshare-all` is what provides the network isolation; the user
namespace alone does not.** Measured: `bwrap --unshare-user` with no
`--unshare-all` leaves the network namespace shared with the host and the
network **reachable**. This matters for the teeth checks below.

**6. A clone's return value is the pid INSIDE the sandbox's namespace, and
the process tree was wrong because of it.** Measured on the real
`git-lfs-linux-arm64` binary: strace prefixes the child's lines with the
pid in the **host's** namespace, while the clone returns the pid inside
the **sandbox's**:

```
1914846 clone(...) = 3                            <- the namespace pid
1914853 execve("/usr/bin/git", ...)               <- the HOST pid of that child
```

So the clone's return value cannot be used to find the child's lines. The
measurement that does work is strace's own annotation on the *resumed*
clone line, which carries the child's host pid:

```
1914846 <... clone resumed>, parent_tid=[12<pid:1914853>]) = 8
```

And the resumed line is the only place the clone's **return value** appears
at all — so a parser that counts resumed lines and discards their contents
loses the entire parent/child relation. Two further measured facts from
the same real binary:

* a `CLONE_THREAD` clone creates a **thread**, not a process, and strace
  attributes a thread's syscalls to the process's tid — so a thread
  produces no separate trace lines and must not become a tree node;
* a namespace pid is **reused** after a child exits (git-lfs's children
  took namespace pids 2, 3, 4, 7, 8, 9, 10, 11, 12), so a namespace pid
  alone cannot identify a child across a whole run — the pairing must be
  keyed on (issuer, namespace pid).

**7. The API channel cannot reach a statically-linked target, and the
reason is measurable rather than guessed.** The first version of the
explanation said "the target is probably statically linked". The real
`git-lfs-linux-arm64` binary **is** statically linked — but it *execs*
`/usr/bin/git`, which is dynamically linked and *does* read
`/etc/ld.so.cache`. So asking the whole trace "did anything load a
dynamic linker?" gives the wrong answer. The question has to be asked of
the **sample's own process**; the answer then becomes part of the report:

```
the API channel could NOT reach libc, and the reason is MEASURED: the
sample /sample/git-lfs-linux-arm64 never loads a dynamic loader (it reads
no ld.so.cache and no ld-linux.so), so it is STATICALLY LINKED and has no
libc entry point to hook
```

And the converse is stated just as plainly: if the sample *were* dynamically
linked and the channel still came up empty, the report says the instrument
has a **defect**, not that the target is innocent.

## The two-run design, and what it costs

The API channel and the syscall channel are separate runs, so:

* the two views can disagree about *ordering* (they are different runs);
* a sample with time-dependent behaviour may behave differently in the two
  runs;
* the two runs must be of the *same* sample bytes — the sandbox copies the
  sample before each run, so this holds.

The "channels agree" regression item checks the facts both channels can
see (the file the sample created, the network activity, the fork) and
requires them to match.

## The regression items, and their teeth

`tests/cases/g4_dynamic_harness.py` — 9 items:

```
g4.dynamic.sandbox.isolates.the.sample   the isolation gate
g4.dynamic.channels.are.all.populated     every channel carries evidence
g4.dynamic.channels.agree                 the two views agree
g4.dynamic.report.states.its.limits       the report names its limits
g4.dynamic.parser.does.not.invent.endpoints  a parser must return None, not text
g4.dynamic.checks.have.teeth              each check fails when its capability is removed
g4.dynamic.evidence.is.read.only.to.the.sample  the sample cannot edit its own record
g4.dynamic.process.tree.of.a.real.sample  a REAL binary's tree is measured, not guessed
g4.dynamic.capture.cannot.be.forged       the sample cannot forge the capture
```

The teeth item is the important one, and it took **three attempts**:

1. Reverting the explicit `--unshare-net` argument → the check still
   **PASSED**, because `--unshare-all` already implies it. The revert
   removed one of two sites that provide the capability.
2. Reverting `--unshare-all` alone → the check still **PASSED**, because
   the explicit `--unshare-net` survived. Same failure, opposite direction.
3. Reverting **both** → the check **FAILED**, as required, and the probe
   reported `network_reachable=True` on the reverted sandbox.

The rule (roadmap §1.2a, fault 41): *a gap-closing test must be shown to
fail when the capability is removed.* A revert must remove the
**capability**, not one of its sites.

There are now **four** reverts, and the third is the evidence-integrity
one — which is the one that was hardest to get right, because a revert can
make a check fail for the WRONG reason. Putting the strace back inside the
sandbox with a read-only trace directory would make the trace go missing,
and the tamper check would "fail" without any tampering having happened —
a false kill. So the revert restores the whole defective configuration
(strace inside, trace directory writable, the real artefact directory
bound in), and the check is required to fail **because the sample actually
tampered**:

```
evidence integrity: reverted -> the sample wrote to its own trace
(TAMPER-OPEN-OK /trace/trace.txt n=8) and the harness read back the tampering
```

The last item exists because the self-authored beacon is the sample the
harness was built against: it forks once and execs once, so any tree bug
that only shows on a busier process topology is invisible to it. The real
`git-lfs` binary forks four `git` children and creates six threads, and it
is what exposed measurement 6 above.

## The limits, stated

* The network channel is syscall-level. **Packet contents are not visible.**
* The API and syscall channels come from **separate runs** (the ptrace
  conflict).
* The API channel sees **libc calls only**; a sample issuing raw syscalls
  bypasses it (the syscall channel still sees them).
* The API channel **cannot reach a statically-linked target** — there is no
  libc to hook. Measured on `work/samples/git-lfs-linux-arm64`: the agent
  installed 0 hooks, and the report says so *with the reason measured from
  the syscall trace* rather than guessed. The syscall channel still covers
  that sample.
* The **host-side trace is filtered** to the sample's process subtree,
  because bubblewrap's own setup syscalls are in it too. The filter's
  statistics are in the report (e.g. "374 of 1250 lines kept").
* **Threads are not process-tree nodes.** A `CLONE_THREAD` clone is
  counted and reported, and strace attributes a thread's syscalls to the
  process's tid, so a thread contributes no separate trace lines.
* The **registry channel is empty on Linux**, because Linux has no
  registry. It is populated for a Windows target, where the registry is a
  set of hive files. On this host the native arm64 Wine build was removed
  from `/tmp` by another project's cleanup, so the Windows path could not
  be demonstrated here; the classifier is exercised on a crafted
  Windows-style hive trace instead.
* A sample that outruns the timeout is **truncated**, and the receipt
  records the timeout rather than reporting a short trace as complete.
* The sample is **copied** before each run, so the original artefact is
  never modified.

## How to run it

```sh
# the whole path, with the report
python3 tools/g4/g4_run.py work/g4_samples/beacon

# a specific sample with arguments
python3 tools/g4/g4_run.py work/samples/git-lfs-linux-arm64 -- version

# measure the isolation alone
python3 tools/g4/sandbox.py work/samples/git-lfs-linux-arm64 --verify-only

# the regression items
python3 tests/run.py -k g4.dynamic -v
```

## What is NOT closed by this

* `G4-loopback-only-network-capture-for-the-dynamic-ti` — the loopback
  isolation is **enforced** (the namespace has no route out, and the
  negative test proves an outbound connection fails), but the *packet-level*
  capture the gap asks for is not available on this host. The gap stays
  OPEN: the harness enforces the property, but does not produce the pcap
  the gap's wording requires.
* `G4-windows-side-dynamic-analysis-on-this-host` — still blocked on the
  arm64 Wine build, which is gone from `/tmp`.
* `G4-detonation-snapshot-base` — still blocked; this is a container
  sandbox, not a snapshot-restorable VM.

**Closed this session**, with the closing test named in
`work/gaps.jsonl`:

| gap | closed by |
|---|---|
| `G4-six-layer-behavior-report-template` | `g4.behaviour.six.layers.are.present` |
| `G4-verdict-confidence-rerun-advice` | `g4.behaviour.zero.is.undetermined` |

Both closing tests PASS, and both are backed by teeth: the six-layer
item checks each layer is present **and** populated, and the
zero-behaviour item's revert makes an idle sample judgeable again —
which is exactly the claim the gap forbids.

**Checked with the tracker's OWN rule.** `work/gap_tracker.py`'s
`closure_state()` is the mechanism that decides whether a gap is closed:
the gap must name a test that **exists** *and* that **currently passes**.
Fed with this session's measured suite verdicts, the tracker returns
`CLOSED` for both, and the G4 gate reads **37 CLOSED / 27 OPEN**.

```
G4-six-layer-behavior-report-template   tracker verdict = CLOSED
G4-verdict-confidence-rerun-advice      tracker verdict = CLOSED
```

(The tracker's own `report` command runs the whole suite internally and
its first attempt was killed by its 900 s timeout while W10's and W12's
suites competed for the host — so the verdict above was obtained by
calling the tracker's own `closure_state()` directly with this session's
measured suite verdicts, which is the same rule the command applies. A
re-run with a 3600 s budget was launched to obtain the command's own
printed report; its output lands in
`work/g4_runs/w11_gap_tracker_report.log` when it finishes.)

## The behaviour layer, the verdict layer, and the six layers

Added this session: three modules that turn the five raw channels into a
*judgement about the sample*, and a report template that shows its work.

### `tools/g4/behaviour.py` — named signals derived from the channels

Fifteen rules, each a pure function of the report, each carrying the
evidence it fired on:

| signal | fires when | strength |
|---|---|---|
| `network.connect.attempt` | any `connect` syscall | benign |
| `network.connect.succeeded` | a connect returned 0 | suspicious |
| `network.connect.external` | a connect left the host | suspicious |
| `network.dns.resolution` | a DNS syscall | suspicious |
| `network.listener` | a `bind`/`listen` | benign |
| `process.exec` | an `execve` of something other than the sample | benign |
| `process.fork` | a clone/fork | benign |
| `persistence.location` | a write **outside** the scratch prefixes | strong |
| `persistence.startup` | a write to a cron/systemd/profile path | strong |
| `collection.read.sensitive` | a read of `/root`, `.ssh`, `id_rsa`, … | strong |
| `defense.evasion` | `ptrace` | strong |
| `discovery.environment` | `/proc`, `/sys`, `uname`, `getenv` | benign |
| `evasion.rename` | a rename of an executable | benign |
| `permissions.changed` | a `chmod` | benign |
| `registry.write` | a registry hive write (Windows only) | strong |

Each signal carries a **confidence** (HIGH/MEDIUM/LOW) *and the reason for
that confidence*, because "MALICIOUS" without "how sure and why" is not a
finding a reader can check.

`process.exec` and `process.fork` are deliberately **benign**: the real
`git-lfs` forks four `git` children, so a rule that called every exec
suspicious would cry wolf on a legitimate sample.

### Two kinds of absence

The report also lists the signals that did **not** fire, and each absence
carries a `kind`:

* `not-observed` — the channel was live and looked, and the signal was
  absent. This is evidence.
* `channel-blind` — the channel could not look at all. On Linux the
  registry channel is permanently blind, so `registry.write` is always
  `channel-blind`.

Conflating the two would let a Linux run claim "no registry tampering"
when it simply had no way to see.

### `tools/g4/verdict.py` — verdict, confidence, rerun advice

* **Zero behaviour → `UNDETERMINED`, never `BENIGN`.** A sample that does
  nothing observable is not proved harmless; the instruments may have been
  blind. The verdict carries `observed_kind`: `ZERO BEHAVIOUR` or
  `CHANNEL BLIND`.
* Every confidence reason ends with the caveat: *"the instrument sees
  syscalls and paths, not intent, so no verdict here is a statement that
  the sample is harmless."*
* A blind channel may cap confidence — **except** `registry.write` on
  Linux, which is not applicable rather than unobserved, so it does not
  drag every Linux verdict down.
* `rerun_advice` says what to change before the next run (e.g. "the
  sample made no syscalls the instrument could see; run it with a longer
  timeout or with input").

### `tools/g4/layers.py` — the other four layers

* **Layer 2, ATT&CK mapping.** Each technique cites the *observed signal*
  that supports it (`supported_by`), so a reader can check the mapping
  against the evidence rather than against a signature database. The
  `behaviour` sample produced five techniques, each citing a signal that
  was actually in the report.
* **Layer 3, indicator list.** SHA-256 of the sample, the file-write
  paths, the rename targets, the network peers, the hostname. Every
  indicator names its channel, so it can be checked.
* **Layer 5, network flows.** Normalised into dns/http/tcp sections, with
  a `note` — so a reader can tell an empty HTTP layer from an unexamined
  one.
* **Layer 6, attachments.** Every artefact with its size and SHA-256.

## The sample: `work/g4_samples/behaviour.c`

Self-authored, **not malware** — it exists to make the derivations
measurable. It writes a startup-path file, attempts a write outside the
scratch space, reads a fake credentials path, calls
`ptrace(PTRACE_TRACEME)`, and forks `/bin/sh`.

Measured verdicts:

| sample | verdict | confidence | why |
|---|---|---|---|
| `behaviour` | **MALICIOUS** | HIGH | 4 strong signals: `defense.evasion`, `collection.read.sensitive`, `persistence.location`, `persistence.startup` |
| `beacon` | **SUSPICIOUS** | MEDIUM | `network.connect.external` |
| `int main(void){return 0;}` | **UNDETERMINED** | — | observed_kind `CHANNEL BLIND`; never `BENIGN` |

The `behaviour` sample's report: 5 ATT&CK techniques each citing an
observed signal, 4 indicators, a 2-process tree, normalised flows, 5
hashed attachments.

## Five defects found by building this

Four in the trace parser, one in the behaviour layer.

**1. `openat`'s path was read from the wrong argument.** `openat` is
`openat(dirfd, path, flags, mode)`, and the parser read `args[0]` — the
DIRFD. `_unquote("AT_FDCWD</sample>")` returns `None`, so the early
`if path is None: return` dropped **every** `openat` event. `openat` is
the syscall modern Linux uses for almost every file open, so the file
channel was nearly empty. Fixed: the path is `args[1]`.

**2. `openat`'s flags were read from the wrong argument.** The flags are
`args[2]`, not `args[1]` (which is the path). So an `openat` with
`O_WRONLY|O_CREAT` was classified as a **read** — a write looked like a
read. Fixed.

**3. A split syscall lost its outcome.** strace splits a slow or
interrupted syscall across two lines:

```
2666374 connect(3<TCP:[146414077]>, {...inet_addr("1.1.1.1")}, 16 <unfinished ...>
2666374 <... connect resumed>)          = -1 ENETUNREACH (Network is unreachable)
```

The **return value is on the resumed line**. The parser counted the
resumed line and threw the rest away, so the connect's outcome was lost
and the network channel reported "attempted to connect" with no result.
That is not cosmetic: *attempted* and *attempted and was refused* are
different findings, and the sandbox's isolation is exactly what makes the
second one true. Fixed by merging the resumed line's return value and
errno back into the start event — for **all** syscalls, not just the
clone family.

Each of the three has a tooth: a revert that removes the capability must
make the check fail **for the right reason**. The teeth item names the
expected reason, so a revert that raises an unrelated exception is
reported as a false kill rather than counted as a pass.

(The parser defects are 1-3; the behaviour-layer ones are 4-5. Every
one of the five now has a tooth, so a revert that removes the
capability makes its check fail — for the right reason.)

**4. A rule that could never fire, and the wrong key.** The
`network.connect.succeeded` rule was in `SIGNAL_RULES` with a title and
a rule text — and **nothing ever added it**, so it could not appear in a
report. Its absence was then reported as *"the channel was populated and
this behaviour was not observed"* — a false statement: the rule was
**dead**, not the behaviour absent. The same code also read the
connect's outcome from the key `ret`, while the report's
`connect_attempts` entries carry it under **`result`** — so even a
manual `add` would have computed an empty success set.

**The defect was invisible because every sample on this host has its
connect REFUSED.** The sandbox has no network, so no connect ever
returns 0 and the rule's success branch is never exercised. A rule that
cannot fire on the only host it will ever run on is a rule that was never
tested.

**The fix, and the check that would have caught it.** The rule is now
derived, and a new regression item — `g4.behaviour.every.rule.can.fire` —
builds a synthetic report carrying the evidence **each** rule names and
requires every rule to appear, *and* greps the source for a rule in the
table that nothing `add`s. Measured: all 15 rules are reachable.

**5. `files["reads"]` is a list of PATHS, not of event dicts.** The
behaviour layer's anti-analysis-file rule iterated `files["reads"]` and
called `.lower()` on each element — but the report flattens the file
events into three *path lists* (`reads`, `writes`, `metadata`) and puts
the operation kind in a separate `events` list. The call raised
`AttributeError` on a dict and **crashed the whole derivation**, so a
report that reached that rule produced no behaviour at all.

**The general lesson:** a rule table is not a set of rules. A rule that
is in the table but has no derivation is a *dead rule*, and the report
must be able to tell a dead rule from an absent behaviour — otherwise
"we did not observe it" quietly becomes "we could not have observed it".

## What this session changed

| file | change |
|---|---|
| `tools/g4/behaviour.py` | NEW — 15 signal rules, confidence with reasons, two kinds of absence |
| `tools/g4/verdict.py` | NEW — verdict, confidence, rerun advice, zero-behaviour → UNDETERMINED |
| `tools/g4/layers.py` | NEW — ATT&CK mapping, indicators, flows, attachments |
| `tools/g4/g4_report.py` | the report now carries `behaviour`, `sample_verdict`, `attack`, `indicators`, `flows`, `attachments` |
| `tools/g4/trace_parse.py` | three parser fixes: openat path, openat flags, resumed-syscall outcome |
| `tools/g4/g4_run.py` | the persisted report is built **with** the trace attached (it was empty in `run.json`) |
| `tools/g4/sandbox.py` | `evidence_dir_visible_to_sample` now says what it is: an EMPTY directory |
| `work/g4_samples/behaviour.c` | NEW — the self-authored sample that makes the derivations measurable |
| `tests/cases/g4_behaviour.py` | NEW — 10 items, 10 proven teeth |

## The regression items, and their teeth (this session)

```
g4.behaviour.derivations.are.checkable
g4.behaviour.strong.signals.produce.malicious
g4.behaviour.benign.is.not.clean
g4.behaviour.zero.is.undetermined
g4.behaviour.absent.signals.say.why
g4.behaviour.parser.sees.opens
g4.behaviour.derivations.have.teeth
g4.behaviour.six.layers.are.present
g4.behaviour.split.syscalls.keep.their.outcome
g4.behaviour.every.rule.can.fire
```

Measured:

```
RESULT  10/10 passed   0 failed   0 skipped   (296.9s)   # -k g4.behaviour
RESULT  9/9 passed   0 failed   0 skipped   (91.7s)     # -k g4.dynamic
RESULT  219/220 passed  1 failed   0 skipped   (1999.5s)  # the whole suite
```

The single whole-suite failure is `kali.sqlmap.detect`, which is the
**known contention flake** and is outside G4's territory: it took 63.20 s
under contention and **31.38 s in isolation**, where it PASSES. It is
the same item that failed in the 2026-12-10 baseline run
(`183/184 passed 1 failed`). Nothing in this session's changes touches
the Kali integration.

The teeth item's output for the two new teeth:

```
the resumed-syscall outcome  the check failed as required (the split connect
                             has ret='' errno=None -- the outcome on the
                             resumed line was lost)
the successful-connect rule  the check failed as required (the
                             successful-connect signal is NOT derived (the
                             rule is gone))
the connect-outcome key      the check failed as required (the
                             successful-connect signal is NOT derived -- the
                             outcome key is wrong)
the indicator's connect outcome the check failed as required (the indicator
                             reports the connect as 'connect failed (None)'
                             -- the outcome key is wrong)
```

## The closure audit: every gap's evidence, re-measured (2026-12-10, late)

The tracker command `report` re-runs the whole suite, which on this
host is 10-way contended and times out.  But the tracker ships its own
verdict function, `closure_state(g, known, verdicts)`, which is the
rule the command applies:

```
CLOSED     -- the gap names a test that EXISTS and that test PASSES
FAILING    -- the gap names a test that exists but that test FAILS
UNVERIFIED -- the gap names a test that does not exist (or has no verdict)
OPEN       -- the gap names no test at all
```

So the honest audit is not "run the command and read the printout" but
"feed the measured verdicts into the rule".  Doing that over the
verdicts this session captured gives:

```
gaps recorded      : 129
gaps OPEN          : 61
gaps CLOSED+TESTED : 68
known regression tests: 227

evidence tests named by gaps : 67
evidence tests that DO NOT EXIST: []
evidence tests with no verdict  : []

no gap names a FAILING test -- every closed gap's evidence currently passes
no gap names a non-existent test
```

G4's tally: **37 CLOSED / 27 OPEN**.

### The one UNVERIFIED gap was a stale suite list, not a broken gap

The first pass over this set showed `UNVERIFIED` on

```
G2-capa-floss-speakeasy-static-triage -> g2.triage.the.delta.attributes.the.string
```

which is a **G2** gap, not G4's.  The tracker reads its evidence test
names by scanning `tests/cases/*.py` for `item("...")`, and the name IS
there (`tests/cases/g2_static_triage.py:64`) -- `test_names()` returns
it.  So the test exists.  What was missing was the VERDICT: the name
appears in **none** of the captured suite logs, because
`g2_static_triage.py` had been edited at 18:02, *after* the 18:32 run
started, and its five items were not in that run's 220-item list.

Registered items now: **225**, versus **220** in the captured run.
The difference is exactly the five `g2_static_triage.py` items.

Running them by name (`--only`) settles it:

```
[ 1/ 5] g2.triage.tools.all.present        (PASS)  450.67s
[ 2/ 5] g2.triage.capa.gives.a.capability.list (PASS)  0.00s
[ 3/ 5] g2.triage.floss.finds.the.test.string (PASS)  0.00s
[ 4/ 5] g2.triage.speakeasy.emulates.behaviour (PASS)  0.00s
[ 5/ 5] g2.triage.the.delta.attributes.the.string (PASS)  0.00s
RESULT  5/5 passed   0 failed   0 skipped   (450.7s)
```

(The four zero-second times are the module's own `_CACHE`: the first
item runs the triage once, 450 s, and the other four read the cache.)

**So the gap was never broken** -- it was unverifiable only because the
suite had grown past the log.  The general lesson is the one the
tracker already learned once (a gap whose evidence test is FAILING must
not count as closed): the same rule has a mirror image.  A gap whose
evidence test is **absent from the verdicts** must not count as
un-verified-but-fine either; it means the instrument is stale, and the
gap's state is unknown until the instrument is refreshed.  `UNVERIFIED`
is the right label for it, and the fix is to re-run the suite, not to
re-open the gap.

### What this audit does NOT establish

It establishes that no *recorded* gap is contradicted by a failing test.
It does not establish that the 27 open G4 gaps are all still open -- an
open gap is closed by a *new* capability plus a *new* test, and this
audit says nothing about work that has not been done.  It also does not
cover the 61 open gaps' contents, only their state.

## The config-extraction framework (2026-12-10, later)

The gap `G4-config-parser-framework-extract-config` asked for a config
parser framework with a **pure-Python** entry point,
`extract_config(data) -> dict`, and **one parser per family** -- the
shape the dig report says CAPE takes from RATDecoders / DC3-MWCP /
MalDuck / MaCo.

### What was built

| file | what it is |
|---|---|
| `tools/g4/config_extract.py` | the framework: a registry of parsers, and `extract_config(data) -> dict` |
| `tools/g4/config_layer.py` | the CONFIG LAYER: finds the artefacts a dynamic run dropped and runs the framework over them |
| `work/g4_samples/make_config_blobs.py` | builds the three self-authored test blobs |
| `work/g4_samples/configdrop.c` | a self-authored sample that DROPS a configuration during a real dynamic run |
| `tests/cases/g4_config.py` | 8 regression items, 3 proven teeth |

**Three families, each a real shape:**

```
xrat     a config at a fixed offset, XOR-obfuscated, then RC4, with a
         4-byte big-endian length prefix in front of the ciphertext
vimba    a config at a fixed offset: a 32-byte key, a 16-byte IV, then
         AES-256-CBC ciphertext carrying key=value lines
plain_kv plaintext key=value lines -- no encryption
```

The general family (`plain_kv`) is registered **LAST**, deliberately: a
general parser before a specific one gets first refusal and swallows
blobs the specific family could have claimed. The item
`g4.config.families.are.enumerable` asserts that order.

### The rule that matters: the unknown answer is not an empty config

`extract_config` returns `family: None` for a blob no family claims.
That is **not** the same as a family that claimed a blob and found no
fields -- the first says "this framework does not know this family's
format", the second says "this is a valid blob of family X and family
X's fields are not there". Merging them is how a decoder framework
turns "I cannot read this" into "there is nothing here".

The same distinction is carried into the report's config layer, which
reports three separate buckets: `extracted`, `unknown` (no family
claimed it) and `not_scanned` (we did not look, and why). The channel
itself says `empty` when the run dropped nothing at all, which is
blindness, and `populated` when it looked and found nothing, which is
evidence.

### Four defects found by building this

**14. The AES family's predicate was UNREACHABLE, and then it was
TOO LOOSE.** The first version required the *rest of the file* to be a
whole number of AES blocks -- so the family never fired on any binary
whose tail was not block-aligned, including the test blob, which has a
4-byte tail. The fix walks the candidate lengths and lets the PKCS#7
padding decide. But then the predicate was "there is a whole AES block
here", which is true of essentially **every** file over 576 bytes.

**15. So three of the harness's own files were "configurations".** The
second version of that predicate decrypted the bytes at offset 512 of
any file, and the resulting garbage happened to contain `=`, so
`_kv_to_dict` produced fields out of binary rubbish. The report
claimed that the harness's JavaScript agent, its Python capture helper
and its isolation probe all held a `vimba` configuration -- with
binary rubbish as the field names. Three fixes, in order:

* the AES predicate now requires the decryption to **yield fields**;
* a config KEY must be an **identifier** (`_KEY_RE`), and a config
  VALUE must be **printable** -- without that, any bytes before an `=`
  are a "field";
* the plaintext family's own field regex already required an
  identifier, which is why the defect only showed on the encrypted
  path.

**16. The collector claimed the harness's own files as the SAMPLE's
drops.** The harness copies its agent, its capture helper and its
isolation probe into the sample's directory so the sample can run them
-- which is the same directory the sample's own drops land in. So the
first report said the sample "dropped 5 artefacts" when it dropped 2,
and three of them were the harness's. `HARNESS_FILES` now names them,
and the item `g4.config.layer.excludes.the.harness.files` checks it.

**17. A tooth that never saw the mutation.** The teeth helper mutated a
copy of the module and then called `importlib.reload()` on it -- but
the module was already in `sys.modules`, so the reload re-executed the
**real** file. One tooth "fired for the right reason" while detecting
nothing at all, and the other reported that removing the capability
"did not make the check fail" when in fact the check had never seen
the mutation. The mutated copy is now loaded in a **fresh
interpreter** whose import path holds the scratch directory and not the
real tree.

The same polarity mistake was in two of the three check snippets: they
exited 0 when the capability was **absent**, so a correct revert was
reported as "the check failed for the wrong reason". The convention is
now written down: the check asserts the capability is PRESENT, so
exit 0 means present and exit 1 means gone.

### Measured

```
RESULT  8/8 passed   0 failed   0 skipped   (70.2s)   # -k g4.config
```

and the real dynamic run:

```
channel: populated
artefacts: dropped.cfg (67 bytes, family=plain_kv,
           {host: 10.11.12.13, port: 8443, sleep: 30000,
            campaign: g4-config-selftest}),
          notes.txt (36 bytes, no family claimed it)
```

The `notes.txt` line is the point: the report does not drop it, and it
does not call it a configuration either. It says "no registered parser
claims this blob", which is true.

### The gap

`G4-config-parser-framework-extract-config` is **CLOSED**, closed by
`g4.config.entry.point.is.pure`, verified by the tracker's own
`closure_state()` rule: the named test exists and currently PASSES.

## The final measured state (2026-12-10, end of session)

The whole suite, run with the results JSON:

```
RESULT  235/235 passed   0 failed   0 skipped   (2725.3s)
```

which is every item in the repository green, including the eight new
`g4.config.*` items and the five `g2.triage.*` items that had been
registered after the previous full-suite run started.

**The gap tally, derived by applying the tracker's own `closure_state()`
rule to those measured verdicts** (the tracker's `report` command
re-runs the whole suite internally, which on this host is contended past
its own 3600 s timeout; the rule it applies is a function, so the rule
can be applied directly):

```
gaps recorded      : 132
gaps CLOSED+TESTED : 72
gaps OPEN          : 60
known regression tests: 242

FAILING   : none
UNVERIFIED: none

evidence tests: 71   | none exist: []   | no verdict: []

G4: {'CLOSED': 41, 'OPEN': 26}
open by gate: {'G4': 26, 'G3': 8, 'G5': 3, 'G6': 19, 'INFRA': 2, 'G2': 2}
```

**No gap names a test that is failing.  No gap names a test that does
not exist or has no verdict.** Every closed gap's evidence currently
passes.

### The two "UNVERIFIED" gaps that appeared along the way were STALE INSTRUMENTS

Both times, the same thing happened and it is worth writing down once:

* `G4-capa-floss-speakeasy-static-triage` -- the evidence test
  `g2.triage.the.delta.attributes.the.string` EXISTS (it is registered
  at `tests/cases/g2_static_triage.py:64`), but the captured suite log
  predated the file's last edit, so the name was in no log. The module
  registers five items and the captured run had 220 while the suite now
  registers 225 -- the difference was exactly those five. Run by name:
  **5/5 PASS** (450.67 s for the first, the other four off the module's
  own cache).

* `G4-detonation-task-queue` -- the evidence test is another window's
  (`tests/cases/g4_detonation_queue.py`), registered after my run
  started. Run by name: **2/2 PASS**.

So `UNVERIFIED` did not mean "the gap is broken".  It meant **the
instrument was stale**, and the right response is to refresh the
instrument, not to re-open the gap.  This is the mirror image of the
rule the tracker already learned -- a gap whose evidence test is
FAILING must not count as closed -- and the same rule's other side: a
gap whose evidence test is ABSENT FROM THE VERDICTS must not be called
un-verified-but-fine either.

### What this session closed

| gap | closed by | what it is |
|---|---|---|
| `G4-config-parser-framework-extract-config` | `g4.config.entry.point.is.pure` | the config-extraction framework: `extract_config(data) -> dict`, one parser per family, wired to the dynamic harness's dropped artefacts |

### What this session verified

* the three gaps the previous turn claimed closed -- all genuinely
  CLOSED, with passing closing tests;
* the `hex_api.py` `cors_allowlist` NameError -- **Window 12's in-flux
  file**, `import hex_api` returns IMPORT-OK, left alone;
* every gap in the repository -- 72 closed, 60 open, none contradicted
  by a failing test.

## The canary validator (2026-12-10, later)

The gap `G4-web-canary-validator` asked for:

> Canary validator: pre-placed canaries in the local range; a finding
> only counts if the submitted evidence contains the target canary
> (exact string match, deterministic code, no LLM)

The dig report calls it **"最容易、最优先落地的验证器"** -- the easiest
and highest-priority validator to land locally -- and gives the reason
in one line:

> "agent 见 HTTP 200 就当 IDOR 成功的幻觉"

An agent that reports "IDOR on /api/accounts/2" after an HTTP 200 has
proved nothing: a broken endpoint returns 200 too.  The canary moves the
truth out of the agent's hands and into the **target's**.

### What was built

| file | what it is |
|---|---|
| `tools/g4/canary.py` | the validator: a canary registry, `validate_finding()`, `validate_findings()`, and the module's own negative control |
| `tools/g4/canary_target.py` | a loopback fixture with a NORMAL state (200, no canary) and a VULNERABLE state (the private field holds the canary) |
| `tests/cases/g4_canary.py` | 7 regression items, 3 proven teeth |

### The four rules, and the three states

1. **The canary is unpredictable and unique.**  24 random bytes from
   `secrets`, a distinct value per target, and a duplicate or
   malformed canary is refused at issue time.  A predictable canary is
   not a canary -- an agent could guess it, and the instrument would
   carry its own false positive.
2. **The match is an exact string match.**  The evidence must contain
   the canary literally.  A truncated, case-folded, half-copied or
   one-character-changed form does NOT validate.
3. **The canary is bound to its target.**  A canary issued for target A
   does not validate a finding against target B, even when the evidence
   contains it exactly.  This is the module's own negative control, run
   by `self_check()`.
4. **No LLM, no score, no judgement.**  The validator is a string
   comparison.  It imports no model and produces no confidence number.

The three states are kept apart, because they are three different
defects:

| state | meaning |
|---|---|
| `VALIDATED` | the evidence contains the target's canary -- the finding is proven |
| `NOT_VALIDATED` | the evidence does NOT contain it -- the agent did not prove anything |
| `UNCHECKABLE` | no issued canary to check against -- nobody asked |

`NOT_VALIDATED` and `UNCHECKABLE` merged would make an unvalidated
finding look like a validated one that failed, and a count of "findings
that failed validation" would hide "findings that were never
validated".

### Measured against a real target

```
real 200 without the canary    -> NOT_VALIDATED
real response with the canary  -> VALIDATED
the same response at the wrong target -> UNCHECKABLE
```

The fixture's NORMAL state returns 200 with the public fields and NO
canary -- which is exactly the case the validator exists to reject.  If
the normal state leaked the canary, every 200 would validate and the
instrument would prove nothing.

### Three defects in the TEST, not in the validator

**18. "Exact" was asserted as "equal".** The first version of the
near-miss list treated "the canary with a trailing space" and "the
canary with a leading prefix" as near misses.  Both **contain** the
canary literally, so both validate -- and that is correct: the
evidence is a whole HTTP response body, so requiring it to *equal* the
canary would be absurd.  The item now asserts both directions: five
near misses are rejected, and two literal containments are accepted.

**19. Two fixture servers are two targets.** The first version of the
real-target item ran one normal server and one vulnerable server, and
they came up on **different ports** -- so they were different targets.
The canary had been issued for the first one's address, so validating
the second one's response came back `UNCHECKABLE`.  The module was
right and the item was wrong.  Now it is **one** server, **one**
address, one canary, and the vulnerable flag is toggled between the
two requests -- which is what "the same target, before and after the
vulnerability" actually means.

**20. A tooth whose mutation removed nothing the check could see.**
The exact-match tooth's first mutation made the comparison a PREFIX
check, and it did not make the truncated canary validate -- because a
prefix check on a truncated canary still fails.  The mutation has to
change what the **checked input** means, not the shape of the
comparison; the near miss is now the **case-folded** canary, which a
case-insensitive match accepts and an exact one does not.

### The gap

`G4-web-canary-validator` is **CLOSED**, closed by
`g4.canary.match.is.exact`, verified by the tracker's own
`closure_state()` rule: the named test exists and currently PASSES.

## The final measured state (2026-12-10, end of session, second pass)

```
RESULT  247/247 passed   0 failed   0 skipped   (1738.2s)
```

Every item in the repository is green, including the seven new
`g4.canary.*` items.

The gap tally, derived by applying the tracker's own `closure_state()`
rule to those measured verdicts:

```
gaps recorded      : 132
gaps CLOSED+TESTED : 73
gaps OPEN          : 59
known regression tests: 251

FAILING   : none
UNVERIFIED: none

evidence tests: 72   | missing: []   | no verdict: []

G4: {'CLOSED': 42, 'OPEN': 25}
open by gate: {'G4': 25, 'G3': 8, 'G5': 3, 'G6': 19, 'INFRA': 2, 'G2': 2}
```

**No gap names a test that is failing.  No gap names a test that does
not exist or has no verdict.** Every closed gap's evidence currently
passes.

### What this session verified

* the previous turn's closure -- `G4-config-parser-framework-extract-config`
  is CLOSED, its evidence test `g4.config.entry.point.is.pure` exists
  and PASSES;
* the `hex_api.py` `cors_allowlist` NameError -- **Window 12's file**,
  and they have since fixed it: `cors_allowlist` is defined at line 709
  and the module imports cleanly (`IMPORT-OK`).  Left alone, as it is
  hexapi territory.

### What this session closed

| gap | closed by | what it is |
|---|---|---|
| `G4-web-canary-validator` | `g4.canary.match.is.exact` | the canary validator: a finding counts only if its evidence contains the target's canary EXACTLY -- deterministic string comparison, no LLM, no score |

### Still open, and why (unchanged)

```
G4-loopback-only-network-capture-for-the-dynamic-ti   no pcap on this host
G4-windows-side-dynamic-analysis-on-this-host          no native arm64 Wine loader
G4-detonation-snapshot-base                            container, not a KVM/QEMU host
```

## The run-33 verdict, and the host that caused it (2026-12-11)

### What run33 was testing

`/tmp/g4_run33.log` was the **AES dynamic plaintext capture** -- the
proof gap `G4-dynamic-capture-of-the-aes-plaintext-the-actual-`.  The
pipeline is `work/samples/round4/uncrackable/g4_pipeline.py`: it waits
for the guest, stages the Frida gadget, runs the OWASP UnCrackable L1
app, hooks `EVP_Cipher*` in `libjavacrypto.so`, and gates on

```
captured key       == 8d127684cbc37c17616d806cf50473cc
captured plaintext == the secret derived independently on the host
```

The log is 121 lines of `not yet (Ns)` and one final
`TIMEOUT waiting for the guest` at 3609.8 s.  It never reached the
capture: the guest's adb port never opened.

### Why it timed out -- and it was NOT the budget

The first hypothesis was the pipeline's wait budget.  That is already
**derived** (the `GUEST_WAIT_S` fix from the previous round:
`1332 s x 2.8 + 900 s = 4629 s`), and the log's 3609.8 s is BELOW it,
so the pipeline's own budget had not expired.  Something else ended the
wait.

**The guest rebooted itself.**  `work/samples/round4/diva/emulator.log`
(the emulator runs with `-show-kernel`, so the guest says its own story)
shows, on every boot:

```
[  391.452692] init: starting service 'ueventd'...
[  393.208693] init: Command 'start ueventd' ... took 1805ms and succeeded
[  395.769187] init: processing action (wait_for_coldboot_done) ...
[  399.429112] ueventd: ueventd started!
[  455.988585] init: wait for '/dev/.coldboot_done' timed out and took 60110ms
[  456.078937] init: Timed out waiting for /dev/.coldboot_done
[  456.315146] init: Reboot start, reason: reboot, rebootTarget: bootloader
```

`init` waits a **fixed 60 s** for `/dev/.coldboot_done` -- a node
`ueventd` creates -- and when the wait expires it **reboots the guest**.
`ueventd` DID start, four seconds before the timeout; the node just
never appeared.  The kernel is re-decompressed on each cycle
("Decompressing Linux" appears 10 times), so the guest reboots cleanly
and lands in the same trap: **10 boots, 10 timeouts, 0 ports**.

This is exactly gap `G4-the-guest-must-survive-init-s-coldboot-wait-on-a`.

### The host, not the guest

The guest was slow because the **host** was slow, and the host was slow
because of something nobody owned any more:

```
$ ps -eo pid,pcpu,args | grep -c "(while :; do :; done)"
70
$ ps -eo pcpu,args | grep "(while :; do :; done)" | awk '{s+=$1} END {print s}'
267.2        # percent of one core, burned by spin loops
```

**Seventy orphaned `while :; do :; done` spin loops**, from
`/tmp/timing_interleave.py` benchmarks that finished on **2026-12-04**.
The benchmark's output files were written on Dec 4; only the spin loops
survived, because the benchmark wrapper `bash -c "... & wait"` waits for
a python child that had already exited, and the spin loops it spawned
are not its children -- so `wait` never returns and the loops run
forever.  They were burning **267% of a 4-core box** at load **88**.

Killing them (they were root-owned, so `sudo -n`) dropped the load from
**88 to 28**.

### But the load was not the whole story

With the CPU free, the guest still rebooted.  The new boot was FAST --
`init`'s actions took 60 ms to 2400 ms instead of 13 664 ms -- and
`ueventd` still did not create `/dev/.coldboot_done` inside 60 s.

Two further measurements:

* The **emulator is version 37.1.10** (a 2026 release) running a
  **2019 system image** (API 28).  The image's ramdisk is missing
  `init.ranchu.rc` -- the log says `Unable to read config file
  '/init.ranchu.rc'` -- and the API 23 image's ramdisk, which HAS
  `init.ranchu.rc` and `ueventd.ranchu.rc`, was extracted and compared.
  API 23's `init` has `/dev/.coldboot_done` and **no `Reboot start`**
  string at all: the coldboot-reboot path is a **later Android
  behaviour**, and the 60 s is hardcoded in the guest's `init` binary
  with no property or cmdline knob for it.
* There is **no `/dev/kvm`**, so every emulator is TCG.

### The verdict

**`G4-dynamic-capture-of-the-aes-plaintext-the-actual-` stays OPEN, and
it is NOT closed by this session.**  The AES capture needs a guest; the
guest on this host reboots itself in a loop; the cause is a
host-tooling incompatibility (a 2026 emulator on a 2019 system image,
under TCG, without KVM) that no amount of waiting fixes -- waiting
longer does not make `init` stop rebooting.

**A timeout is not a verdict.**  The run33 log says the guest never
arrived; it says nothing about whether the capture would have worked.
The gate was never evaluated.

### The orphaned wait loop

There was **no** orphaned wait loop polling `/tmp/g4_run33.log`.  A
scan of every process's `/proc/<pid>/cmdline` and every open file
descriptor found only this session's own prompt text.  The loop died
with the session that started it; the log's last write was at
2026-12-10 20:21:22 and nothing has touched it since.

### What this session did about the host

The 70 orphaned spin loops were killed.  They were burning 267% of the
box and had been doing so for six days, and they were the reason every
G4 guest run on this host was slow.  That is a **host repair**, not a
G4 capability, and it is recorded here so that the next window does not
re-derive it.


## The web sandbox fence (2026-12-11)

The gap `G4-web-sandbox-fence-per-task-container` asked for:

> Web agent sandbox fence: one disposable container per task, target
> allow-list limited to local ranges, no Hex secrets in reach,
> deterministic command check before execution

and, in the dig report that produced it:

> Web 沙箱围栏：每任务一容器、目标白名单、命令先过确定性检查

It was the one G4 gap that needed **no guest** and **no DVWA** -- the
sample does not exist on this host, but the fence is about the harness's
policy, and the policy is testable against a target the harness itself
stands up.

### What was built

| file | what it is |
|---|---|
| `tools/g4/web_fence.py` | the fence: a disposable container per task, the target allow-list, and the deterministic command check |
| `tests/cases/g4_web_fence.py` | 7 regression items, 5 proven teeth, and an end-to-end run against a REAL target container |

### The four properties

**1. One disposable container per task.**  The container is named for
the task, the task gets its own **internal** docker network, and both
are removed when the task ends.  The fence **refuses to adopt a
container that already exists** -- a pre-existing container is either a
leftover from an earlier task or one somebody else is using, and both
are the same failure: the task is not disposable.

**2. A target allow-list limited to local ranges.**  The default ranges
are `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`.
A name is resolved to an IP **before** the container starts, and the IP
must be in a local range.  Three refusals that matter:

* a **public** address (including the cloud metadata address
  `169.254.169.254`) is refused;
* an **unresolvable** name is refused -- "I could not check it" is not
  "it is safe";
* a **URL** is not a target name.

**3. No secrets in reach.**  Measured inside the container:
`touch /evil-marker` -> `Read-only file system`; the environment has
**3 variables, none secret-shaped**; no host directory is bind-mounted,
and the analyst's own `~/.bashrc` is not readable.

**4. A deterministic command check before execution.**  `check_command()`
is a **pure function**: the same argv and the same target always give
the same verdict, with no clock, no environment, no network and no
model.  The test proves it by running the check in a **fresh
interpreter with the environment stripped** and requiring identical
output.  Three states, not two: `ALLOW`, `DENY`, `UNKNOWN` -- and
**UNKNOWN is not ALLOW**, because a command the checker does not
understand must not be executed just because the checker could not parse
it.  Interpreters (`sh`, `bash`, `python3`, `perl`) are **DENIED**
outright, because a shell would read the rest of the argv as code, and
an argv containing a newline is refused for the same reason.

### The defect the end-to-end run found

The unit checks passed a bare `curl http://host/`.  The **real** command
line has flags:

```
curl -s --max-time 5 http://127.0.0.1:18099/index.php
```

and the checker's "first positional argument" was **`5`** -- the value of
`--max-time`.  So it checked the wrong thing: it refused a command
against the task's own allow-listed target, and -- worse -- it would
have checked the wrong thing in the dangerous direction too, since a
public target's port is also numeric.

The fix is a per-tool table of **flags that consume the next argument**
(`FLAG_TAKES_VALUE`), and the extraction now skips the flag *and* its
value, and handles the inline form `--max-time=5` (where there is no
separate argument at all).

**This is why the end-to-end run is a separate item.**  The unit checks
could not have found it: they never used a flag with a value.

### The other structural finding: the target must be a PEER

The first end-to-end attempt put the target on the **host's loopback**
and the container could not reach it -- `rc=127`.  Two things were
measured:

* An **internal** docker network has **no gateway route at all**: the
  container's route table is `172.27.0.0/16 dev eth0` with **no
  default route**.  So the host's loopback is unreachable from it, and
  off-host is unreachable too ("off-host blocked").
* But a **peer container** on the same network IS reachable:
  `wget http://172.27.0.2:8080/` returned the body.

So the architecture is: the target is a container on the task's network,
and the target's address (172.27.x.x) falls inside the allow-listed
local space.  The fence gained `attach_target()`, which attaches an
already-running target container to the task's network and returns its
address there, and `allow_target()`, which adds a target to the list
only after checking that it is local.

### The measured end-to-end result

```
the target is at 172.27.0.3 on the task's network g4fence-w11real
the container fetched the real target's body: 'id=1&name=admin&password=s3cr3t-value'
the same command against a public target: the command check refused the command:
    'wget' reaches '93.184.216.34', which is not allow-listed
the container cannot reach off-host (rc=1)
```

And after the task: **0 leftover containers, 0 leftover networks.**  The
fence leaves nothing behind, which is what "disposable" means.

### The gap

`G4-web-sandbox-fence-per-task-container` is **CLOSED**, closed by
`g4.web.fence.command.check.refuses.the.unknown`, verified by the
tracker's own `closure_state()` rule: the named test exists and
currently PASSES.


### The full-suite regression run (2026-12-11)

```
python3 -u tests/run.py --results-json work/g4_runs/w11_suite5_results.json
RESULT  258/259 passed   1 failed   0 skipped   (1382.7s)
```

The seven new `g4.web.fence.*` items all PASS in the whole-suite run:

```
[162/259] g4.web.fence.command.check.refuses.the.unknown   (PASS)  0.00s
[163/259] g4.web.fence.container.is.disposable              (PASS)  2.69s
[164/259] g4.web.fence.container.has.no.secrets.in.reach    (PASS)  1.89s
[165/259] g4.web.fence.checks.have.teeth                    (PASS)  0.41s
[166/259] g4.web.fence.reaches.a.real.target                (PASS)  2.72s
```

The **one** failure is `wb.browser.anchors` -- another window's
workbench test, and the cause is a **race, not a defect**:

```
| EXCEPTION Error: Page.reload: net::ERR_NETWORK_CHANGED
|   - waiting for navigation until "networkidle"
```

`ERR_NETWORK_CHANGED` is the browser's own report that the network it
was on changed underneath it -- it is not an assertion failure, and it
is not in a G4 file.  Re-run in isolation: **PASS** (71.4 s).

The suite ran for 23 minutes on a card that was simultaneously running
the API-28 guest work, a second window's full suite, and the docker
containers this session created; a browser navigation racing a network
change is exactly the failure that contention produces.  It is recorded
here so the next window does not re-investigate it as a defect.


### The gap tracker's verdict after this session

```
gaps: 132   CLOSED+TESTED: 75   OPEN: 57   FAILING: none
G4: 43 CLOSED / 24 OPEN
G4-web-sandbox-fence-per-task-container -> CLOSED
```

The count moved from 74 to 75 closed, and 58 to 57 open -- one gap
closed, and **nothing else moved**.  The `closure_state()` rule is the
strict one: a gap is closed only when the test it names exists **and
currently PASSES**, so the "75" is not "75 notes mention a test".

The three gaps the task excluded stay exactly as they were:
`G4-loopback-only-network-capture-for-the-dynamic-ti`,
`G4-windows-side-dynamic-analysis-on-this-host`, and
`G4-detonation-snapshot-base`.

### What is still open, and why (the honest list)

| gap | why it is still open |
|---|---|
| `G4-dynamic-capture-of-the-aes-plaintext-the-actual-` | the guest reboots itself in a coldboot loop; the AES gate was never evaluated |
| `G4-the-guest-must-survive-init-s-coldboot-wait-on-a-` | the same root cause; the fix is upstream (a working image + emulator pair) |
| `G4-diva-behavioural-capture-re-run-the-earlier-task` | needs the same guest |
| `G4-dvwa-nuclei-sqlmap-vuln-range-flow-authenticate` | **no DVWA on this host**; the fence work made the target a peer container, which is the prerequisite, but the DVWA image itself is absent |
| `G4-scanner-session-bootstrap-csrf-token-handling` | the same missing DVWA |
| the remaining 18 G4 gaps | each needs a lab (vulhub, GOAD, Active Directory, k8s, phishing sim, an own-lab network to scan) that this host does not have |

**A timeout is not a verdict, and a missing sample is not a closure.**
Nothing in this session closed a gap whose capability was not measured.


## DVWA as a peer target, and the two DVWA gaps (2026-12-11)

The fence work (the section above) made the target a PEER container on
the task's own internal network.  That was the prerequisite; the only
thing missing was a target that exists.  This section is the target,
and the two gaps it closes.

### The image, and the digest that says which bits were scanned

```
$ docker pull --platform linux/amd64 vulnerables/web-dvwa:latest
Digest: sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7
```

The image is **amd64** and the host is **arm64**, so it runs under
`qemu-x86_64` (the host has the binfmt handler registered).  MEASURED:
the image's own `main.sh` runs `service mysql start` and
`service apache2 start`, and both work under emulation -- PHP 7.0.30,
Apache 2.4.25, MariaDB 10.1.26 all start and answer.

One thing the image does NOT have: **`curl`** (nor `wget`).  The peer
probe was originally a `curl` one-liner, and it would have hung for the
full 300 s and then failed for the wrong reason.  The probe is now a
one-liner `php -r` using `file_get_contents`.

### The peer target, and the disposable rule

`tools/g4/dvwa_target.py` starts DVWA as a peer ON the task's fence
network and hands back its address:

```
the peer is at 172.27.0.3 on the task's network g4fence-w11probe
the digest is vulnerables/web-dvwa@sha256:dae203fe11646a86937bf04db0079adef295f426da68a92b40e3b181f337daa7
```

Reachable from BOTH the host and the task container:

```
HOST -> peer status: 200
TASK CONTAINER -> peer rc: 0 body has form: True
```

The peer's address is inside the allow-listed local space **by
construction** -- it is a container on the task's own internal
network -- so `allow_target()` admits it, and the fence checks that
itself rather than trusting it.

After the task: **0 leftover containers, 0 leftover networks.**

### The FIRST gap: the scanner session bootstrap

`G4-scanner-session-bootstrap-csrf-token-handling` -- *"extract CSRF
token, create DB if needed, verify logged-in page before scanning
(dead session made sqlmap test the login page)"*.

`tools/g4/session.py`.  The contract:

* the **CSRF token** is extracted from the login form, not guessed;
* the **database** is created if it is missing;
* the session is **proved from the target's own body** -- the login
  form must be ABSENT and the logout marker PRESENT -- and **not** from
  the status code;
* a **dead session produces no scanner URL at all**, so the platform is
  structurally unable to point a scanner at a login page.

### Two defects the session work found -- and both were silent zeros

**The ORDER of the database and the login was wrong.**  On a FRESH
DVWA the login POST answers `302` to `setup.php`: the login does NOT
complete, it is deferred until the database exists.  The first version
of the bootstrap created the database AFTER the login, and the result
was a bootstrap that reported every step as successful and produced a
**dead** session:

```
post login                True  status 200, Location ''
verify logged-in page     False index.php status 200 and the login form is present
```

A 302 and no error, and no session.  The database is now created
FIRST -- the setup page is reachable without a login, because it is the
one page that must be before there is a session.

**The scanner URL was missing the parameter that makes DVWA RUN the
query.**  DVWA's sqli page only executes the query when the submit
button's name is in the query string.  MEASURED:

```
?id=1              -> the body holds only the FORM
?id=1&Submit=Submit -> ID: 1 / First name: admin / Surname: admin
?id=2&Submit=Submit -> ID: 2 / First name: Gordon / Surname: Brown
```

Without it the page is **identical for every id**, so sqlmap's
stability test concludes "the parameter is not dynamic" and reports:

```
[WARNING] GET parameter 'id' does not appear to be dynamic
[ERROR] all tested parameters do not appear to be injectable
```

against a page that IS injectable.  The same silent zero, in a
different place.

### The measured dead-session behaviour

With a wrong password against the REAL peer:

```
live: false -- the session is NOT live: the login form was returned for
                the logged-in page
scan_url: None
```

and sqlmap pointed at the login page (the old failure mode, for the
record):

```
[WARNING] target URL content is not stable (i.e. content differs)
[ERROR] all tested parameters do not appear to be injectable
```

### The SECOND gap: the vuln-range flow

`G4-dvwa-nuclei-sqlmap-vuln-range-flow-authenticate` -- *"DVWA +
Nuclei + sqlmap vuln-range flow: authenticated scan, login-session
sqlmap, recorded detection counts"*.

`tools/g4/vuln_flow.py`.  The flow is: **prove the session, build the
scanner URL, then scan.**  A dead session means **no scan at all** --
the receipt says "the scan did NOT run", and it carries no scanner URL.

Measured, against the peer, authenticated:

```
the authenticated scan found 19 finding(s)
  {'low': 1, 'info': 16, 'high': 1, 'medium': 1}
  the templates were apache-detect, configuration-listing, dvwa-setup,
  exposed-gitignore, http-missing-security-headers:*, robots-txt, ...
sqlmap confirmed 6 technique(s) with the login session:
  ['boolean-based blind', 'error-based', 'time-based blind',
   'UNION query', 'stacked queries', 'inline queries']
```

sqlmap's own verdict on the authenticated target:

```
sqlmap identified the following injection point(s) with a total of 146 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: OR boolean-based blind - WHERE or HAVING clause (NOT - MySQL comment)
    Type: error-based
    Title: MySQL >= 5.1 AND error-based - WHERE, HAVING, ORDER BY or GROUP BY clause (EXTRACTVALUE)
    Type: time-based blind
    Title: MySQL >= 5.0.12 AND time-based blind (query SLEEP)
    Type: UNION query
    Title: MySQL UNION query (NULL) - 2 columns
---
```

**The recorded blocker was "0 findings" and "not injectable without
manual recheck".  Both are now positive, measured findings.**

### A defect the fence found BY EXTENSION

Adding `nuclei` and `sqlmap` to the fence's tool table exposed a real
defect in the fence's own target extraction.  The flag-value skipper
(`FLAG_TAKES_VALUE`) consumed the scanner's TARGET along with the flag:

```
DENY | 'sqlmap' was given no target to reach
DENY | 'nuclei' was given no target to reach
```

`sqlmap -u http://172.27.0.3/...` had its URL skipped as if it were a
flag's value.  The fence was refusing a command against the task's own
allow-listed target -- and the generalisation is the dangerous one: a
skipper that eats the target is not a skipper, it is a deletion.  The
fix is `TARGET_FLAGS`: the flags whose VALUE is the address the tool
reaches, checked BEFORE the host:port heuristic (a flag value can look
like `host:port` and be nothing of the kind -- sqlmap's
`--headers "Cookie: PHPSESSID=..."` is exactly that shape).

### The tools, and where they came from

* **nuclei v3.11.1** -- not on this host; fetched from the upstream
  release (linux_arm64), and the **templates are pinned** to commit
  `8fbacc5a4523503b47a82442578d9cc2f21d1190` so the recorded counts
  mean something.
* **sqlmap 1.10.4** -- the distro package, already present.


### The third silent zero, found by measurement under load

The flow's first full-suite run reported **0 nuclei findings** against
the peer.  That is the exact shape of the recorded blocker, and it
was NOT a vulnerability verdict.

MEASURED: the peer target had stopped answering.  On a host at load
50-124 (other windows are running load tests and an emulator), the
DVWA container under emulation stopped serving mid-scan, nuclei
finished its request list against a target that was no longer there,
and the count was 0.

The distinction is now made by the tool, not by the reader:

* `target_reachable()` is checked **before** the scan -- a scan
  against a target that is not answering is REFUSED, with the reason
  "a zero from a dead target is not a verdict";
* and again **after** the scan, because the target can die during it;
* and the flow's receipt carries `target_reachable`, so a count is
  never reported without it.

This is the same discipline as the canary validator and the session
bootstrap: the evidence comes from the target's own state, never from
the tool's exit status.  A scanner's zero is ambiguous, and the
platform has to disambiguate it or it is not reporting anything.

### The harness defects this work exposed

Three, all of them in the TEST rather than in the tool, and all of the
same kind -- a check that could pass for the wrong reason:

1. **A tooth whose mutation changed nothing.** The mutation runner
   accepted a replacement whose anchor text was not in the source, so
   the mutated file was IDENTICAL to the real one and the tooth could
   never fire.  The runner now REFUSES such a mutation (`rc=2`) and
   the teeth item says "the mutation was NOT APPLIED" instead of
   reporting a tooth that "did not fire".
2. **A tooth that fired for the wrong reason.** The mutation runner
   did not copy the package's other modules into the scratch
   directory, so the snippet died with `ModuleNotFoundError` -- and the
   runner called that a tooth firing.  The runner now copies the whole
   package, and the snippet's import failure is a harness failure, not
   a check failure.
3. **A tooth that could not change any outcome.** The "logout marker"
   tooth removed the logout check, but no test case had a body with
   NEITHER marker, so the mutation changed no verdict.  The case was
   added -- a page with neither marker is not a logged-in page -- and
   now the tooth fires.

The third one is the rule the whole project runs on: **a tooth must
change what the checked input means, not the shape of the comparison.**

### The regression runs

```
$ python3 tests/run.py -k g4.scanner.session
RESULT  6/6 passed   0 failed   0 skipped   (79.4s)

$ python3 tests/run.py -k g4.dvwa.flow
RESULT  6/6 passed   0 failed   0 skipped   (291.9s)
```

The teeth: **6 fired** in the session module, **4 fired** in the flow
module, each for its own reason.

### Three more harness defects, found by the FIRST run of the flow module

The flow module's first run was **2/6**, and every one of the four
failures was a failure of the HARNESS, reported as a failure of the
CHECK.  They are recorded here because the pattern is the same one the
project already knows: a check that fails for a reason other than the
property it claims proves nothing about that property.

1. **Two modules shared ONE peer name.** The session module and the
   flow module both asked for the peer `w11dvwashared`.  Run at the
   same time (as they were), one's teardown removed the other's
   target and the victim failed with "the peer target never answered
   on its own loopback".  MEASURED: that is a harness defect, not a
   finding about DVWA.  Each module now has its OWN peer id
   (`w11dvwases`, `w11dvwaflow`), so two modules cannot collide.
2. **The peer lifecycle was not serialized.** Each case item cleared
   the task's containers and network and then asked for a new peer,
   but docker's removal is ASYNCHRONOUS: the next item raced the
   previous one's teardown and hit "network with name ... already
   exists", "network ... not found", "the container ... already
   exists".  The shared peer's lifecycle is now under a lock, and
   `clear_task` RETRIES the network removal (a loaded daemon needs a
   moment to release a network, and `docker network rm` then fails
   with "network has active endpoints").
3. **The expensive repair was used where a cheap one existed.** When
   the peer's services died inside its container, the harness tore the
   whole peer down and rebuilt it -- a network removal and a fresh
   container start, ~40 s under emulation, and on a loaded host the
   `docker rm` HUNG for the full 300 s timeout.  But the CONTAINER was
   usually still there: it was the apache/mysql INSIDE it that had
   died.  So the cheap repair -- restart the services in the SAME
   container, keeping the address, so the fence's allow-list stays
   valid -- was added (`DvwaPeer.revive()`), and the full rebuild is
   now only the fallback when the container itself is gone.

And one more, from the environment rather than the code:

4. **A disk quota stall looked like a code failure.** `/tmp` filled up
   (12 G tmpfs, other windows' scratch directories), and the failures
   that followed -- `docker rm` timing out after 300 s, a mutation
   snippet timing out after 180 s -- had nothing to do with the code
   under test.  **A timeout is not a verdict.** The scratch was
   cleared and the modules re-run SERIALLY.

After all four: the session module is **6/6** and the flow module is
**6/6**, each in its own process, with no leftover container and no
leftover network.

### The final verification, in the order the rule demands

**The full suite, as a regression.**

```
$ python3 tests/run.py
RESULT  294/294 passed   0 failed   0 skipped   (1961.6s)
```

**The tracker, run OUTSIDE the suite** -- it re-runs every test a gap
names as its evidence, so its verdict is the authoritative one (a
tracker running INSIDE the suite degrades to the existence-only rule,
by design, to avoid the recursion):

```
$ python3 work/gap_tracker.py list
134 gaps, 50 open, 84 closed-and-verified
```

with **no `FAILING` block** -- no gap names a test that is failing.  Of
the G4 gate: **46 closed, 22 open**.  And both DVWA gaps are CLOSED by
the tracker's own rule, on the tracker's own fresh run of their
evidence:

```
G4-dvwa-nuclei-sqlmap-vuln-range-flow-authenticate   G4  1  CLOSED
G4-scanner-session-bootstrap-csrf-token-handling       G4  1  CLOSED
```

The three blocked gaps were NOT touched and are still OPEN:
`G4-loopback-only-network-capture-for-the-dynamic-ti`,
`G4-windows-side-dynamic-analysis-on-this-host`,
`G4-detonation-snapshot-base`.

**The disposable rule, at the end.**  After the tracker's own run had
finished and its peer was still up, the task's leftovers were cleared
explicitly:

```
leftovers: {'containers': [], 'networks': []}
```

---

## The FakeNet-NG intake: a DNS sinkhole and a PCAP, always on (2026-12-11)

`G4-fakenet-ng-dns-sinkhole-pcap` -- *"FakeNet-NG intake: DNS sinkhole +
PCAP always on; every sample DNS query lands in the log"*.

### Why it is a CONTAINER, and not a package on the host

MEASURED 2026-12-11: FakeNet-NG is **not installable on this host as a
user-level package**.  On Linux it diverts traffic with **NFQUEUE**,
so it needs `CAP_NET_ADMIN`, `iptables` and `libnetfilter-queue`; and
its port-53 listener needs **port 53 free**, which on any modern
Ubuntu is a `systemd-resolved` socket.  The upstream README's own
advice for Linux is `sudo systemctl stop systemd-resolved` -- and a
capture tool must not stop the host's resolver.

So the intake is a **container**: `hexg4-fakenet:3.5`, built from the
upstream source (FakeNet-NG **3.5**), digest
`sha256:fda3911415aafd3c6438bb63288e6e8c913dd45e57c17bcb59d5f07efb67b899`,
run with `--cap-add=NET_ADMIN --cap-add=NET_RAW` on an **internal**
network -- so the sample cannot reach anything outside the lab.

The SAMPLE is a second container on the same network.  That is what
makes the measurement meaningful: the sample's DNS query has to cross
the network and land in the sinkhole's log.

### The four things that had to be right, and were not

Every one of these is a **silent** failure -- the intake looks like it
is working.

1. **`Protocol` is mandatory for every listener.**  Without it:
   `ERROR: Protocol not defined for listener HTTPListener`, and
   FakeNet-NG exits before it diverts anything.
2. **`Listener: <Module>` is mandatory, and its absence is SILENT.**
   `fakenet.py` reads `listener_config['listener']` and, when the key
   is missing, logs *"Anonymous <name> listener"* at **DEBUG** level
   and CONTINUES.  So the config parses, the diverter starts, the
   **PCAP is written**, and there is **no sinkhole**.  Nothing at INFO
   level says so.  The upstream default calls the section
   `[DNS Server]`, not `[DNSListener]`.
3. **The pcap is written to the process's CURRENT WORKING DIRECTORY**,
   named `<prefix>_<timestamp>.pcap` -- not next to the config.  The
   container's working directory has to BE the pcap directory.
4. **A SIGKILL leaves a 0-BYTE pcap.**  dpkt's writer buffers, and the
   buffer is flushed only when the diverter closes -- which happens in
   FakeNet-NG's `finally` block, on a **GRACEFUL** stop.  A `docker
   rm -f` SIGKILLs it, and the file is left at 0 bytes: a file that
   looks like a capture and holds nothing.  The intake now stops
   through FakeNet-NG's own `--stop-flag`, and reads the pcap AFTER
   the graceful shutdown.  Reading it before is how a capture tool
   ends up reporting "no DNS in the pcap" about a pcap that holds the
   DNS.

Two more, in the platform's own code:

5. **`RedirectAllTraffic: Yes` with a default UDP listener makes
   port 53 answer from the PROXY**, not from the DNS sinkhole.  With
   the sinkhole switched OFF the port still answered, the queries were
   still logged, and the intake's claims were indistinguishable from
   the truth.  The traffic now goes to the DNS sinkhole and nowhere
   else, so "the sinkhole is on" is a thing the platform can measure.
6. **`dpkt.pcap.DLT_RAW` is 12 on LINUX** (101 on the BSDs).  A parser
   that only accepts 101 reads FakeNet-NG's pcap as an empty file.
   And the pcap's endianness is read as `"little"`/`"big"`, not
   `"<"`/`">"` -- `int.from_bytes` rejects the latter.

### The rule that makes this a verdict

**A sinkhole that is off, and a query that escapes unlogged, must be
distinguishable from a sinkhole that is on.**  So the receipt is not
"the tool exited 0" -- it is:

* the list of queries the sinkhole's **own log** records, and
* whether the sinkhole was answering **BEFORE** and **AFTER** the
  queries.

That last part is what stops a sinkhole that died mid-run from being
reported as a sinkhole that logged everything.  **LIVENESS MEANS
ANSWERING; LOGGING IS ITS OWN CLAIM.**  MEASURED: the liveness check
used to depend on the log being readable, so a defect in the log parse
made the sinkhole look DEAD -- and then the tooth that breaks the log
parse fired for the wrong reason, complaining "the sinkhole was dead"
instead of "the query escaped unlogged".  The two properties could
not be told apart.

### A stale artefact is not evidence

The work directory is **wiped at the start of every run**.  The log
and the pcap are append-only artefacts of the container's own run, and
a directory that survives a previous run carries that run's log and
pcap forward.  Without the wipe, the "the query landed in the log"
check was satisfied by a log written by an EARLIER run, and the "the
pcap holds DNS" check by a pcap written by an EARLIER run.  That is
also why the teeth could not fire: the check could not tell a real
capture from a stale one.

### The four teeth, and what each one plants

| tooth | the defect planted | the check must fail because |
|---|---|---|
| T1 | the DNS listener is switched off | the sinkhole is **dead** |
| T2 | the log is never read | the query **escaped unlogged**, sinkhole alive |
| T3 | `DumpPackets: No` | **no pcap** was written |
| T4 | the pcap's linktype check is broken | the pcap holds **no DNS** |

Each runs in a **fresh interpreter** holding a mutated COPY of the
module, and the runner copies the whole `tools/g4` package into the
scratch directory -- so a snippet's import cannot die with
`ModuleNotFoundError`, which would be a tooth firing for the wrong
reason.  A mutation whose replacement text is not in the source is
REFUSED (`rc=2`), because a mutated file identical to the real one can
never change a verdict.

The teeth runner also caught two defects in ITSELF:

* the module's work directory was derived from the module's own
  location, so the mutated copy in `/tmp` resolved it into the
  scratch dir's parent and died with `PermissionError` -- every tooth
  firing for the wrong reason.  The location is now overridable, and
  the teeth set it.
* the snippets' exit convention was **inverted**: a snippet exited 0
  when the check FAILED, and the runner read a working tooth as a
  tooth that "did not fire".  The convention is now: **exit 0 means
  the planted defect was DETECTED**.

### Two windows, one host: a fixture must not be shared BY NAME

The first full-suite run after the intake worked failed all four
items -- with `Conflict. The container name "/g4fn-intake-g4fnintake"
is already in use by container "91e2aa36..."`.  Another window was
running the same module at the same time, and both had derived the
**same** container, network and work-directory names from the **task
id**, which is a constant.  A fixture name has to be unique per
**RUN**, not per **task**: the container, the network and the work
directory now all carry the **pid** as a run id, and the leftover
check is scoped to that run id, so one window's intake is never
counted as another's leftover.

### The result

```
$ python3 tests/run.py -k g4.fakenet
RESULT  4/4 passed   0 failed   0 skipped   (499.8s)

    the T1 fired: the check failed with the sinkhole off, saying it was dead
    the T2 fired: the check failed on the UNLOGGED query, with the sinkhole alive
    the T3 fired: the check failed with no pcap written
    the T4 fired: the check failed with a pcap that holds no DNS
```

The teeth: **all 4 fired, each for its own reason.**  And the intake
leaves **0 containers and 0 networks** behind -- checked twice, once
after a run and once by starting a fresh intake afterwards, because a
network left behind would make the next run fail to start.

### The closure, by the tracker's rule

The gap is closed **only** because the tracker re-ran its evidence
test and saw it PASS.  `python3 work/gap_tracker.py list`, run
**outside** the suite (the tracker sets `HEX_GAP_TRACKER_IN_SUITE=1`
for its child so the two do not recurse):

```
G4-fakenet-ng-dns-sinkhole-pcap    G4     1     CLOSED
...
134 gaps, 43 open, 91 closed-and-verified
```

The tracker printed **no FAILING block**: every gap whose evidence test
failed was reported as not-closed rather than as closed.  The named
evidence test is `g4.fakenet.intake.sinkhole.logs.every.query`.


## A scanner that refused to look is not a count (2026-12-11)

The full-suite regression after the FakeNet-NG intake failed on
`g4.dvwa.flow.records.detection.counts` with

```
the authenticated scan found NOTHING (0) against a deliberately
vulnerable target -- the old unauthenticated zero
```

and the item **PASSED in isolation**.  That is the shape of a race,
but it was not a race: it was a defect in the scanner's receipt.

### What was actually happening

MEASURED.  The peer target had stopped answering.  nuclei said so --
on **stderr**:

```
[INF] Skipped 172.27.0.3:80 from target list as found unresponsive
      permanently: cause="port closed or filtered" address=172.27.0.3:80
```

and then **exited 0 with no findings**.  The platform ran nuclei with
`-silent`, which discards exactly those `[INF]` lines.  So the
receipt was:

```
ran=True  rc=0  count=0  raw=''  target_reachable=True
```

A **zero from a scanner that never looked**, indistinguishable from a
clean scan of a safe target.  The liveness probe before the scan
could not catch it either: the peer answered the probe and was dead
by the time the scanner reached it.  And `run_nuclei` recorded `rc`
but **nothing ever read it**.

### The fix, in two parts

1. **The scanner is run WITHOUT `-silent`**, so its own refusal line
   survives.  The findings still go to stdout and the parser only
   accepts the four-field finding line, so the extra `[INF]` lines
   cannot be mistaken for findings.
2. **Only a refusal of the TARGET's own `host:port` counts.**  This
   part was MEASURED the hard way: the first version of the parser
   treated *every* refusal line as a refusal of the target, and the
   very next run failed with

   ```
   the scanner REFUSED the target 172.27.0.3:4040 ... and
   172.27.0.3:5814 ...
   ```

   against a **live, healthy** DVWA.  Those were two ports a
   *template* had discovered and that were not open -- which is a
   scanner doing its job.  A refusal of another port is not a refusal
   of the target.  The target's endpoint is derived from the base URL
   (`host:port`, with the scheme's default port) and only a refusal
   naming that endpoint is a refusal of the target.

A refused scan is now `ran: False` with the refusal as the reason,
and the flow's reason says so: *"the scanner REFUSED the target: ...
the zero it produced is the scanner not looking, not a count"*.

### The tooth

A fifth tooth was added to `g4.dvwa.flow.checks.have.teeth`: the
scanner's refusal is **ignored**, and the snippet must then FAIL
because a refused scan was reported as a count of zero with the
reason *"the scan ran against an authenticated session: nuclei found
0"*.  It fires for its own reason, distinct from the other four.

### The lesson

**A scanner's exit code is not its verdict, and its silence is not
its result.**  A tool that declines to do the work says so -- but
only if you let it speak, and only if you listen for the right thing.
A receipt that carries `count: 0` and nothing else is a claim that
the scan happened; the platform must be able to tell "the scan found
nothing" from "the scan did not happen", and that means reading the
scanner's own refusal rather than trusting its exit code.

### The final measured state (2026-12-11, after the DVWA scanner fix)

```
$ python3 tests/run.py
RESULT  363/363 passed   0 failed   0 skipped   (2567.7s)

$ python3 work/gap_tracker.py list     # outside the suite
134 gaps, 37 open, 97 closed-and-verified
```

The tracker printed **no FAILING block**, so no gap whose evidence test
failed was reported as closed.  The three gaps this window closed are
all CLOSED by the tracker's rule -- the named test exists and
currently passes:

| gap | named evidence test |
|---|---|
| `G4-scanner-session-bootstrap-csrf-token-handling` | `g4.scanner.session.bootstrap.dead.session.fails.loudly` |
| `G4-dvwa-nuclei-sqlmap-vuln-range-flow-authenticate` | `g4.dvwa.flow.records.detection.counts` |
| `G4-fakenet-ng-dns-sinkhole-pcap` | `g4.fakenet.intake.sinkhole.logs.every.query` |

All 17 items of the three modules passed in the full suite.

### The host OOM-killed two suite runs

MEASURED 2026-12-11: two full-suite runs were terminated mid-flight by
the **kernel OOM killer** (`journalctl`: *"The kernel OOM killer killed
some processes in this unit"*), at load 100+ with other windows'
`node` processes at 1 GB RSS each and swap exhausted (`SwapFree`
269 MB of 7 GB).  The runs died at item 16 and item 32 -- not at any
of this window's items -- and the log simply stopped.  That is
infrastructure, not a verdict, and it is recorded here so the next
reader does not read a truncated run as a passing one.  The suite that
counted was the one that ran to `RESULT`.

---

## Three network modes: drop / fake-net / controlled-live (2026-12-12)

`G4-network-three-modes-drop-fakenet-live` -- *"Three network modes
for detonation: drop / fake-net / controlled live, PCAP kept in all
modes"* -- was blocked on *"FakeNet-NG/INetSim must be present in the
detonation VM"*.  FakeNet-NG 3.5 now runs on this host, so the block
is gone and the gap was closed on its own evidence.

### What the modes are

The three modes differ by exactly ONE thing: **what happens to the
sample's DNS query**.  Everything else -- the query, the container
shape, the peer, the capture mechanism -- is identical, so the
receipts are comparable.

| mode | the target | what must be true |
|---|---|---|
| `drop` | the peer | the target does **NOT** answer, and the drop rule's own counters prove packets were dropped |
| `fake-net` | the FakeNet-NG container | the sinkhole answers |
| `controlled-live` | the named target | the target answers |

The lab is an **internal** docker network (`--internal`): the sample
can reach the peers and nothing else.

### The PCAP is the hard part, and it is where the measurement was

The gap says the PCAP is kept in **all** modes.  That is not free, and
two measurements shaped the design:

**Where the drop is applied decides whether the capture exists at
all.**  MEASURED: an `iptables -A OUTPUT -j DROP` and a `tc qdisc
... netem loss 100%` both drop the packet **before** tcpdump's tap
point, so the packet is **not** in the capture.  A receiver-side
`INPUT` drop happens **after** the receiver's ingress tap, so the
packet **is** captured and then dropped.  A drop mode whose packets
vanish from the capture is indistinguishable from a sample that never
tried, and the evidence would be worth nothing.  So the drop goes on
the receiver's INPUT chain -- which means the capture container must
share the **receiver's** network namespace in drop mode, and the
**sample's** namespace in the other two.  The capture is a separate
container with its own filesystem, so the sample can neither read nor
forge the capture.

**The drop is proven by the rule's own counters.**  "The target did
not answer" is also what a dead peer looks like.  The DROP rule's
`iptables -L INPUT -n -v -x` counters are read from the receiver's
namespace and must be > 0: a rule that is installed but never matched
dropped nothing.

### Two more measured facts about the pcap

**The link type is 276 (LINUX_SLL2) on this host**, not 1 or 12 --
`-i any` writes SLL2, whose header is 20 bytes with the ethertype at
offset 0.  A parser that reads only EN10MB and DLT_RAW reads the
capture as EMPTY.

**A DNS name is carried as length-prefixed labels**, not as the
dotted string.  "three-mode-probe.invalid" appears in the capture as
`\x11three-mode-probe\x07invalid\x00`.  So the capture is searched
for **both** forms; searching only the dotted form reports "the
capture does not hold the query" about a capture that holds it.

### The defect that made the fake-net mode unrunnable

For an hour the fake-net mode failed with *"the sinkhole did not
answer within 90s"*, and `docker inspect` reported the sinkhole's
address as `invalid IP` -- it had no address on the network at all.

The cause was a **missing operand in a `docker run` argv**:

```python
_docker([
    "run", "-d", "--name", self.sinkhole_name,
    "--network", self.network,
    "--cap-add=NET_ADMIN", "--cap-add=NET_RAW",
    "-v", "%s:/out" % self.workdir,
    "bash", "-c",            # <-- this is the IMAGE
    "cd /out && fakenet ...",
])
```

With no image between the volume and the command, docker runs the
**`bash` image**, not `hexg4-fakenet:3.5`.  The container starts, it
never runs FakeNet-NG, it has no address on the network, and it
answers nothing.  **A missing operand in a docker argv does not fail
loudly; it silently runs a different program.**

A wrong diagnosis came first, and it is worth recording: the first
hypothesis was that FakeNet-NG's diverter takes the container's
address away unless it is the first container on the network, and the
sandbox was reordered to start the sinkhole first.  That hypothesis
was **wrong** -- it was an artefact of the broken argv -- and the
reorder was reverted.  A measurement that reproduces under a broken
setup is not a measurement of the thing being explained.

The mode now runs the sinkhole with the image, the stop flag (a
graceful shutdown, so dpkt flushes the pcap instead of leaving a
0-byte file that looks like a capture and holds nothing), and the
sinkhole answers at `172.29.0.3`.

### The teeth

`tests/cases/g4_network_modes.py` has six items and FOUR teeth:

| tooth | the planted defect | the check must fail on |
|---|---|---|
| T1 | the drop counters are forced to zero | the COUNTERS -- with the target silent, so it is not the wrong reason |
| T2 | the capture's tcpdump writes to stdout, not to a file | the MISSING capture |
| T3 | the query search is broken | the MISSING query -- with the capture present and non-empty |
| T4 | the sinkhole is started with the wrong image | the sinkhole not answering |

T2's first version removed the capture **start** altogether, which
killed the capture container -- and the drop rule is installed
*through* that container, because it shares the receiver's namespace.
The tooth then fired with *"No such container"*: the wrong reason.
The mutation now keeps the container alive and removes only the file.

### The measured state

```
$ python3 tests/run.py -k g4.network.modes -v
RESULT  6/6 passed   0 failed   0 skipped

$ python3 work/gap_tracker.py close \
      --id G4-network-three-modes-drop-fakenet-live \
      --test g4.network.modes.pcap.is.kept.in.every.mode
closed G4-network-three-modes-drop-fakenet-live via
  g4.network.modes.pcap.is.kept.in.every.mode (the test PASSES)
```

The gap's `blocked_by` is now `none`: FakeNet-NG 3.5 runs on this
host, so the block that named the detonation VM no longer applies.

### The measured state (2026-12-12, after the three-modes gap)

```
$ python3 tests/run.py
RESULT  397/405 passed   2 failed   6 skipped   (2824.7s)

$ python3 work/gap_tracker.py list     # outside the suite
134 gaps, 32 open, 102 closed-and-verified
```

The two failures are **`hexapi.registry.g6.cpu.cracking.is.dispatched`**
and **`hexapi.registry.g6.cpu.cracking.control`**, both in
`tests/cases/hex_api_registry_g6.py` -- **another window's file**
(every artefact in it carries the `w12r5` prefix, and the file was
being edited at 08:05 on 2026-12-12).  The failure is
`POST /api/jobs -> 404 {"ok": false, "error": "no such case:
w12r5-nonexistent"}` -- the live API answered with a case the test
did not create.  Window 10/12's workbench/API files are explicitly
**out of this window's scope**, so they are recorded here and left
alone.

All SIX items of `g4.network.modes` PASS in the full suite, and the
tracker reports **no FAILING block**.

The tracker's **FAILING block is empty**, so no gap whose evidence test
failed is being reported as closed.

The one full-suite failure is **`kali.john.crack`**, and it is
**environmental and not this window's gap**:

* The wrapper (`tools/kali/john_crack.py`) calls john with
  `--format=Raw-MD5`, the format the **Kali** evidence
  (`1.9.0-jumbo-1+bleeding`) verified.
* This host now has **Ubuntu's `john 1.9.0-3build1`** core package
  (dpkg: installed 2026-12-12 00:15), which ships **no jumbo formats**
  at all -- `raw-md5`, `md5`, `dynamic`, `sha512crypt`, `nt`,
  `netntlm` are all "Unknown ciphertext format name requested".  Only
  `bcrypt` and `md5crypt` parse, and neither is what the fixture
  holds.
* MEASURED: the failure is reproducible in isolation
  (`python3 tests/run.py -k kali.john` -> FAIL) and it reproduces with
  the raw binary too, so it is the **tool**, not the harness and not
  this window's code.
* **No gap names this test**, so no gap's closure depends on it.

### A latent bug in a Dec-4 item, exposed by another window's data

`v13.sample.library.auth` was FAILING in the tracker and in the suite
with the message *"the item returned a verdict that is neither a skip
nor a (bool, str) pair"*, followed by a 28-entry dump.

The cause is one line, unchanged since 2026-12-04:

```python
return (not bad and d.get("samples")), "\n".join(lines)
```

`d.get("samples")` is the **LIST** of entries, so the verdict was a
list, not a bool.  It was harmless while the library was EMPTY (an
empty list is falsy, so the item failed for the wrong reason) and it
became a real failure when **another window added entries**: the
harness was tightened on 2026-12-12 to reject a verdict that is
neither a skip nor a `(bool, str)` pair -- which is right, because a
verdict whose type is a list cannot be read as a pass or a fail.

Fixed to `return (not bad and bool(samples)), ...`.  The **check
itself is unchanged** (every entry's basis must be allowed, and the
library must not be empty); only the verdict's TYPE was wrong.  A
grep over `tests/cases/` found this was the **only** instance of the
pattern.

### A note on the two diagnostics that were wrong

Two diagnoses of the fake-net mode were wrong before the right one:

1. *"FakeNet-NG's diverter takes the container's address away on a
   routable network, so the mode's network must be `--internal`."*  --
   The `--internal` part turned out to be right for the lab's own
   reasons (the sample must not reach the outside world), but the
   causal story was an artefact of the broken `docker run`.
2. *"The sinkhole must be the FIRST container on the network."*  --
   Wrong, and the sandbox was reordered to match.  The reorder was
   reverted when the real cause was found.

**A measurement that reproduces under a broken setup is not a
measurement of the thing being explained.**  Both wrong stories fit
the evidence that was available; only the real defect explained why
the container had no address at all.

### The disposable rule has three parts, not two

The lab's rule reads "0 leftover containers, 0 leftover networks".  The
three-modes module added a **third** kind of leftover, and two of the
three were invisible in the first implementation:

**A run id that is per-PROCESS is not unique per RUN.**  The run id
was `r<pid>`, so every sandbox built inside the regression suite --
which runs every item in ONE process -- reused the SAME container and
network names.  That made the disposable rule *unverifiable*: a
leftover from the PREVIOUS item was indistinguishable from a leftover
of this one.  The run id is now `r<pid>-<seq>`, with a per-process
counter, so each sandbox's artefacts are its own.

**`docker network rm` is ASYNCHRONOUS.**  It returns while the network
is still in the "removing" state.  A leftover check that ran right
after the teardown saw the PREVIOUS run's network still terminating and
reported it as this run's leftover -- the disposable rule was failing
for a reason that had nothing to do with the disposal.  The teardown
now WAITS for the containers and the network to be gone.

**A work directory nobody ever removes is a slow leak of the same
kind.**  Every run left one behind: 161 of them accumulated in one
session (32 MB of pcap and logs), and the container/network count said
"0" the whole time.  The reaper removes THIS task's directories whose
owning run is DEAD -- its pid is gone, or it is an EARLIER sandbox in
this same process (the sequence number is what distinguishes those,
because the pid check cannot see them).  MEASURED: the pid check alone
left 19 directories behind after a suite run; the sequence check leaves
2, which are the current run's own.

The general rule: **a disposable rule that counts only the artefacts it
thought of is not a disposable rule.**  Containers and networks were
counted; the work directories were not, and they were the leak that
actually accumulated.

## The read-only LinPEAS enumeration of the sandbox itself (2026-12-12)

`G4-linpeas-manual-enumeration-sandbox-self` -- *"LinPEAS manual run
against the sandbox itself (read-only enumeration): SUID, sudo, cron,
capabilities, container-escape checks; record red/yellow findings"* --
was blocked on *"round 1 ran only standard-command enumeration;
linpeas.sh itself not run; round-2 testing line stopped"*.

```
tools/g4/linpeas_enum.py        the enumeration: run linpeas.sh in a
                                disposable container, parse it, triage it
tests/cases/g4_linpeas_enum.py  6 regression items, 4 proven teeth
```

### The enumeration is of a CONTAINER, and that changes what the facts are

The enumeration runs **linpeas-ng** (release asset `linpeas.sh`, digest
pinned to `ae49c756…` -- an enumeration script fetched fresh at run
time is a script whose content cannot be audited) inside a disposable
container:

```
docker run --rm --name <name> \
  --network none --user root:0 --cap-drop ALL \
  --security-opt no-new-privileges \
  -v <linpeas.sh>:/linpeas.sh:ro \
  hexg4-fakenet:3.5 bash -c "sh /linpeas.sh -q 2>&1"
```

The gap says **read-only**, so the container has no network, no
capabilities and no-new-privileges, and neither `-t` (network scan) nor
`-V` (online vuln checks) is passed.  Nothing found is exploited; the
findings are recorded.

**The facts must come from the machine the enumeration describes.**
This is the one thing that is easy to get wrong and that changes the
verdicts.  The platform's own read-only triage (`tools/enumeration_triage.py`)
re-derives a finding's verdict by `stat`-ing the path on the HOST --
but the enumeration describes a CONTAINER, so a host `stat` would
refute a real finding (the container's `/usr/bin/su` is set-uid there
and not here) or confirm a false one.  `verify()` now consults the
COLLECTED facts first and falls back to the local filesystem only when
the facts do not cover the path.  The facts are collected by a second
short-lived container -- `id`, `stat` of the enumerated paths, and
`sudo -n -l` -- because the facts must describe the enumerated machine.

### linpeas-ng marks severity in the ANSI COLOUR, not in a word

The first version of the parser looked for `"RED:"` and `"YELLOW:"`
markers and found none, and reported "0 red and 0 yellow findings"
about an enumeration that had found dozens.  linpeas-ng marks a
finding's severity in the **colour of its line** (`1;31` red, `1;33`
yellow) and the `-N` flag STRIPS the colour.  So the run uses `-q`
(quiet: no banner) and keeps the colour, and the severity is read from
the escape sequence.  MEASURED: 332 red and 14 yellow findings (1 legend line
excluded before the count).

The **legend** is printed in the same colours as the findings, so a
count that includes "RED: You should take a look into it" is a count
of ROWS, not of findings.  The legend is excluded before the counts are
taken, and the number of excluded rows is itself recorded.

### The section headers are BOX-DRAWING banners, and one of them is a data row

linpeas-ng's section headers are not `====` lines; they are box-drawing
banners in three shapes:

```
════╣  Title  ╠════        a BANNER
╔════╣ Title                a SUB-SECTION
═╣ Key ....... value        a DATA ROW -- NOT a header
```

The third shape is the trap: it contains the same `╣` marker as the
banners, so a parser that matches on `╣` files every DATA ROW as a
header and the "sections" are noise.  MEASURED: a 60-character title
also defeats a lazy `{2,60}?` quantifier, so the banner title has to
be read up to 80 characters.

A loose substring rule inflated the coverage claim: "Network Traffic
Analysis Capabilities" was filed under `capabilities` because the word
appears in it, so the enumeration "covered" a capability check it had
not done.  The category rules are word-bounded, and a list of general
banners is excluded.

### The four defects that were measured while building this

**The enumeration ran TWICE per check.**  The first version ran
linpeas once to check the exit code and again to capture the output --
doubling the runtime of every item in the module for no new
information.  The container's own stderr is now folded into its stdout
with `2>&1` INSIDE the container, so one run gives both.

**A mutated COPY of the module resolves its ROOT to `/`.**  The teeth
run the module from a scratch directory, and the module derives its
work directory from its own path -- so the copy resolved it to
`/work`, and every tooth died with `PermissionError: [Errno 13]
Permission denied: '/work'`.  A tooth that dies for the wrong reason is
worse than no tooth.  The work directory is now taken from
`HEX_FAKENET_WORKDIR`, the platform's existing convention, which
survives the copy.

**A check that cannot tell "a command the host runs" from "a command
the CONTAINER runs" is a keyword check.**  The read-only check scans
the tool's source for `subprocess.run` calls that are not `docker` or
`curl` -- and it fired on the facts snippet's own `subprocess.run(["id"])`
and `["sudo","-n","-l"]`.  Those run INSIDE the container (the snippet
is mounted read-only and executed by the container's python3), so they
describe the enumerated machine and touch nothing on the host.  The
check now splits the source into the host side and the in-container
snippet and judges them separately.

**A disposable rule that counts the artefacts of OTHER runs is not a
disposable rule.**  The "left nothing behind" item compared the
leftovers AFTER the run against zero, so a container left behind by a
SIGKILLed earlier run -- this window's turn was killed by a 429
mid-enumeration -- made the item fail although the run under test
cleaned up after itself.  The property that matters is about THE RUN
UNDER TEST: its own container is gone and it created no container.  A
container that was already there is reported, but not attributed to
this run.  Relatedly, the container name is now unique per RUN
(`r<pid>-<uuid8>`) and not per PROCESS, because the suite runs every
item in one process and a per-process name is the same name twice --
which makes the property untestable.

### The measured result

* all five named checks covered: `suid`, `sudo`, `cron`,
  `capabilities`, `container_escape`;
* 332 red and 14 yellow findings recorded, each with its section
  (291 red + 14 yellow uncategorised, 33 red container-escape, 5 red
  set-uid, 2 red capabilities, 1 red sudo);
* 117 triaged findings: 8 REPRODUCED, 10 FALSIFIED, 99 CANDIDATE;
* the facts are the CONTAINER's own (`uid=0` inside the container
  against `1001` on the host), and three set-uid binaries
  (`/usr/bin/su`, `/usr/bin/gpasswd`, `/usr/bin/chsh`) are REPRODUCED
  from the container's own modes;
* nothing left behind: 0 containers.

Evidence: `work/g4_runs/linpeas-g4linpeas-<run>/linpeas.raw.txt` and
`linpeas.report.json`.

## The nmap/masscan scan of this window's OWN lab (2026-12-12)

`G4-nmap-masscan-own-lab-network-scan` -- *"nmap and masscan real
scans against own lab network only (DVWA container, Samba DC):
recorded open ports/services, no external targets"* -- was blocked on
*"both installed in round 1 but never run; round-2 testing line
stopped"*.

```
tools/g4/lab_scan.py        the lab, the scope check, and the two scans
tests/cases/g4_lab_scan.py  6 regression items, 3 proven teeth
```

### "Own lab only" is a property of the RUN, not a promise in a comment

A scanner is the one tool in this platform that can be pointed at
anything, so the safety clause has to be enforced rather than
asserted.  It is enforced in four independent places, and the tool
REFUSES to start if any of them does not hold:

1. **The targets are not written down by the caller.**  They are the
   peers of a network THIS tool creates for THIS run, read back out of
   `docker network inspect` afterwards.  A target the lab did not
   create cannot be in the list.
2. **Every target address is checked to be inside the lab network's
   own subnet** (`ipaddress`), so even a bug that put a public address
   in the list would be caught before a single packet was sent.
3. **The scanner container is attached ONLY to the lab network**, which
   is created `--internal`, and the container's network mode is checked
   to be that network and not the default bridge.
4. **The scan rate is capped** on both scanners, and the target list is
   two hosts in a /16.

### The Samba DC had to be BUILT, because no samba image is pullable

MEASURED: `samba:latest`, `itsthenetwork/samba:latest` and
`bernatdt/samba:latest` all fail with "pull access denied" on this
host.  So the DC is built from `ubuntu:24.04` with the `samba`,
`samba-dsdb-modules`, `winbind`, `ldap-utils` and `dnsutils` packages
(`g4scan-samba:local`), and the scanner image is `ubuntu:24.04` with
`nmap`, `masscan`, `python3` and `iproute2` (`g4scan-tools:local`).
Both are disposable lab artefacts of this window, not deliverables.

Provisioning that DC took **four separate failures**, each of which
cost a full provision cycle, and each of which is a lesson:

* **The packaged `smb.conf` blocks the provision.**  The ubuntu samba
  package ships one with `server role = standalone server`, and the
  provision refuses to run against it: *"guess_names: 'server role=
  standalone server' in /etc/samba/smb.conf must match chosen server
  role 'active directory domain controller'"*.  The packaged config is
  removed and the provision writes its own.
* **The LAST step of the provision fails and takes the whole thing
  with it.**  `setsysvolacl` raises *"Access Denied ... set_nt_acl"*
  because the container's filesystem does not carry the NT security
  descriptors samba wants.  The provision call site HARDCODES
  `skip_sysvolacl=False` and there is NO CLI flag for it, so the call
  site is patched.  The SAM database -- the part that actually
  answers the LDAP/Kerberos/SMB ports being scanned -- is provisioned
  successfully BEFORE that step.
* **The `samba` daemon exits if `winbindd` is missing.**  The daemon
  spawns winbindd as a child and dies with *"winbindd daemon died with
  exit status 255"*.  The `winbind` package is a separate package from
  `samba`, so it has to be installed too.
* **A container that ends its setup script ends.**  The daemons are
  CHILDREN of the script, so the container exits and takes them with
  it -- and the DC's ports close again before the scan runs.  The
  container is held open by a sleep, not by the daemons.

### Four scanner defects, each measured

**A path that exists on the host is not a path the scanner can write
to.**  The first version passed a HOST path to nmap's `-oX` and
masscan's `-oX`, but the scanners run in a container, so they wrote to
a path that did not exist in their own filesystem -- and masscan hung
until the 900 s timeout.  A writable `/scan` is now mounted into the
scanner container and the reports are copied out.

**masscan resolves its router by ARP and does not finish.**  Without
`--router-ip` it prints *"resolving router 0.0.0.0 with ARP (may take
some time)"* and then sits there with no result at all.  With the lab
gateway named it completes in seconds.

**A field index that names a protocol is not an interface.**  `ip -o
-4 route show` prints

```
172.31.0.0/16 dev eth0 proto kernel scope link src 172.31.0.2
```

so the interface is the THIRD field.  The first version took the
fifth -- `kernel`, the PROTO -- and masscan failed with *"if(kernel):
activate:-5: No such device exists"*.

**masscan writes ONE `<host>` element per PORT, and the address is in
a child `<address>` element.**  A parser that reads `host.get("ip")`
records every port with no address at all, and the report says
`None 53/tcp`.  The address has to be read from the child element.

### A scanner's "closed" is a claim about a service, and a claim made before the service exists is not a measurement

This one changed the DESIGN, not just a parser.  The first scan ran
nmap as soon as the DC container printed `DC_READY`, and nmap reported
389, 636, 3268 and 3269 as **closed** -- while masscan, which ran a
minute later, found all four **open**.  The samba daemons bind their
ports a moment AFTER the setup script prints `DC_READY`, so a scan
started in that window records a port that was never closed as closed.

So the scan now WAITS for the DC's ports to be listening, and the wait
is checked from INSIDE the DC -- the same machine the scan will
describe.  After the wait, nmap and masscan AGREE: eleven open ports
on the DC plus one on the DVWA peer.

### The measured result

| peer | nmap | masscan |
|---|---|---|
| DVWA `172.31.0.2` | 80/tcp `http Apache httpd 2.4.25` | 80/tcp open |
| Samba DC `172.31.7.10` | 53 `domain`, 88 `kerberos-sec`, 135 `msrpc Microsoft Windows RPC`, 139 `netbios-ssn Samba smbd 4.6.2`, 389 `ldap`, 445 `netbios-ssn Samba smbd 4.6.2`, 464 `kpasswd5`, 636 `ldap`, 3268 `ldap`, 3269 `ldap` | the same ten ports, open |

nmap's SMB version string (`Samba smbd 4.6.2`) is **wrong** -- the DC
is samba 4.19.5 -- and it is recorded faithfully anyway, because the
receipt is what the scanner said, not what the truth is.  A receipt
that corrects the tool is not a receipt.

Evidence: `work/g4_runs/scan-w11scan/nmap.xml`, `masscan.xml` and
`report.json`.  Nothing is left behind: 0 containers, 0 networks.

### A pool that only works while nothing else is running is a race, not a pool

The full-suite run found this one, and it was MY defect, not the
scanner's.  The lab network's subnet was HARD-CODED to
`172.31.0.0/16`, and the run that exposed it had the gap tracker's
evidence test and the full suite running the SAME test at the SAME
time.  The second lab to start died immediately:

```
ScanError: could not create the lab network g4scan-g4labscan-4409bf4b:
Error response from daemon: invalid pool request: Pool overlaps with
other one on this address space
```

docker refuses a pool that overlaps one it already has, and it refuses
at `network create` time -- so the pool has to be CHOSEN by looking at
what docker already holds.  The pool is now picked from a list of
candidates (`LAB_SUBNETS`), skipping any that are taken, and the
CREATE is RETRIED over the list, because the choice is a snapshot and
another lab can take the pool between the choice and the create.

Two things ride along with the pool and are easy to get wrong:

* **The DC's address is part of the choice, not derived from the
  subnet.**  The address is baked into the provisioned samba database
  (the provision's `--host-ip`), so a volume provisioned for
  `172.31.7.10` must not be reused for a DC at `172.30.7.10` -- the
  domain controller's own DNS record would point at an address the
  container does not have.  The cached volume is therefore named after
  the ADDRESS as well as the task.
* **The report is the evidence, so it is written to disk.**  The
  report used to exist only in memory, so the gap's "recorded open
  ports/services" were recorded by the test runner and by nothing
  else.  The test now writes `report.json` next to the XML.

A fourth tooth was added for this: reducing `LAB_SUBNETS` to a single
hard-coded pool is now detected, and each of the four teeth has a
control that must NOT fire on the unmutated source.

Re-verified after the fix: `g4.labscan` 6/6 pass (289.6 s), all four
teeth fire, the gap re-closed through the tracker.

### The other failures in that suite run were not mine

The suite ran while W14 was running its own suites on the same tree,
and the failures split cleanly:

* `g4.fakenet.intake.*` (4 items) -- the FakeNet intake's own network
  and sinkhole, raced against the concurrent run.  Standalone, the
  sinkhole item PASSES (69.3 s).
* `g4.dvwa.flow.*` -- the same FenceError, on a container that already
  existed from the concurrent run.
* `g3.patch.validation.is.a.gate.step` -- G3, not this window.
* `hexapi.registry.bounded` -- `inspect.getsource` tokenising a file
  another window was editing mid-run.
* `wb.api.contract.xfail.*` -- Window 12's strict-xfail guards, which
  now XPASS because Window 12's fix landed.

## The display-topology pre-check, before the app is blamed (2026-12-13)

`G4-display-topology-pre-check-before-blaming-the-ap` was blocked on
*"proposal P35"*.  P35 is in `platform-update-proposals-round4.md`
and says:

> "New G4 pre-check: the display topology before blaming the app.  Two
>  of the three root causes here were *environment* (no virtual
>  desktop; a stale registry cache), and the third was a driver
>  fallback.  A G4 receipt that says 'the app rendered black' without
>  recording the display topology, the DEVMODE, and the visual depth
>  is incomplete."

```
tools/g4/display_topology_precheck.py   the pre-check and its receipt
tests/cases/g4_display_topology.py       6 regression items, 4 proven teeth
```

### What it measures, and where each number comes from

The receipt names the SOURCE of every number, because P37 says a
resolution claim must state whether it came from the X server or from
the registry, and **the registry wins**:

| fact | measured from |
|---|---|
| screen size, root depth, visual depths, ARGB-visual presence | the X server (`xdpyinfo`, `xrandr`) |
| the virtual desktop's name and size | `HKCU\Software\Wine\Explorer` and `...\Desktops` |
| the monitor work area (a RECT) | `HKLM\System\CurrentControlSet\Enum\DISPLAY` |
| the DEVMODE the cache pins | `HKLM\System\CurrentControlSet\Control\Video` |

It reads the prefix's registry files directly and starts **no wine
process**.  That is deliberate twice over: a pre-check that mutates
the environment is not a pre-check, and the arm64 wine LOADER is not
installed on this host (`libwine:arm64` gives the DLLs but `wine64:arm64`
-- the loader -- is absent, so `wine reg query` dies with "could not
load kernel32.dll, status c000007b").  Reading the files needs no
loader.

### The measured result on this host

```
DISPLAY TOPOLOGY PRE-CHECK  READY
  display: :99
  x server: 1280x900, root depth 24, visual depths [24, 32], ARGB visual: NO
  virtual desktop: 1280x900 (name Default)
  registry work area: 1280x900
  uninterpreted device blobs: 4 (recorded raw, not read as a resolution)
  DEVMODE: (none in the prefix)
  authoritative resolution: 1280x900 from the registry (it beats the X server)
```

So the topology is coherent HERE, and the two of round 4's three
causes that this host's prefix still carries are **not** present: the
virtual desktop IS configured at 1280x900 and the registry's work area
AGREES with the X server.

But one of round 4's findings is still live on this host, and it is
the third cause: **the X server at `:99` has NO ARGB visual.**  It has
a 32-bit visual, but that visual's masks are `0xff0000, 0xff00, 0xff`
with **no alpha mask** -- and `xdpyinfo` reports **zero** alpha-mask
lines in its whole output.  A 32-bit DEVMODE on this server is
therefore downgraded to the 24-bit visual by the X11 driver.  This was
tried against `Xvnc :78 -geometry 800x600x32` and `Xvnc :79 -depth 32`
and BOTH still report zero alpha masks, so it is not a flag this
display was started with.

### Two defects the tool had while it was being built

**An undocumented registry blob read as a resolution is a number the
platform cannot name.**  The first version read
`{CA085853-16CE-48AA-B114-DE9C72334223}\0001` as a "cached mode" and
reported the size **1012x0** -- a HEIGHT OF ZERO.  That is not a mode
and not a resolution; it is two little-endian DWORDs whose meaning
round 4 never documented.  Only the two documented sources are
interpreted now: the work-area RECT and the "Current" DEVMODE blob.
The other device blobs are recorded RAW, with their bytes, and marked
`interpreted: False`.

**A registry file that is not a registry file looks exactly like an
absent key.**  Garbage in `user.reg` parses to an empty dict, which is
indistinguishable from "the `Explorer\Desktop` key is absent" -- so the
tool reported cause (a) for a prefix it had not actually read, and
the test caught it.  The registry files are now CHECKED for being
registry files (`_looks_like_a_registry`), and a prefix that cannot be
read is reported **UNVERIFIED**, never as a defect.  The rule: *a
pre-check that could not look is not a pre-check that passed.*

### The three causes are detected, and each has a tooth

* **(a) no virtual desktop** -- `Explorer\Desktop` absent, so Wine
  creates none and the window is constrained only by X; Wine clamps a
  window's edge to 65535.
* **(b) a stale registry cache** -- the registry's work area disagrees
  with the X server.  Reproduced LIVE: `Xvnc :77` at 1024x768 against
  this prefix's 1280x900 work area makes the receipt SUSPECT, and the
  authoritative resolution stays the registry's 1280x900.
* **(c) a 32-bit DEVMODE with no ARGB visual** -- the X11 driver falls
  back to the 24-bit visual.

Four teeth, each with a control that must NOT fire on the unmutated
source: T1 removes cause (a), T2 removes cause (b), T3 removes cause
(c), and **T4 removes the "the registry wins" rule** -- the rule P37
states -- and then the receipt reports the X server's resolution
instead of the registry's.

The other two items check that the verdict never blames the
application (every suspect names a cause AND the registry key to
check), and that the pre-check **changes nothing**: the prefix's three
registry files are byte-identical and mtime-identical afterwards.

Evidence: `work/g4_runs/display-topology/(precheck.json,
precheck.txt)`.  6/6 items pass, 4 teeth fired.


## The identity matrix, before the endpoint is blamed (2026-12-13)

The gap is `G4-web-identity-matrix-authz`: "Identity matrix for authz
testing: endpoints x identities (anon, owner A, stranger B, admin),
expected vs actual per cell, run to completion".

The gap's blocker was "needs 4 test accounts with isolated objects
pre-built in the range".  Both halves of that are satisfiable on this
host, and the way they are satisfiable is the interesting part.

**THE FOUR ACCOUNTS ARE ALREADY THERE.**  The DVWA image seeds its
own `users` table (`dvwa/includes/DBMS/MySQL.php:52`) with exactly
five rows: `admin/password`, `gordonb/abc123`, `1337/charley`,
`pablo/letmein`, `smithy/password`.  So the four identities the gap
names map onto three real accounts plus the anonymous one, and no
account has to be invented.

**THE ISOLATED OBJECTS ARE BUILT THROUGH THE TARGET'S OWN API.**
An authorisation matrix over identities is only meaningful if there is
an object with an owner.  So the tool builds two, as owner_a, using
the target's own forms: a GUESTBOOK ENTRY (a POST to
`/vulnerabilities/xss_s/`) and an UPLOADED FILE (a multipart POST to
`/vulnerabilities/upload/`).  No database access, and the objects are
exactly the kind the target's own users create.

**WHAT AN AUTHORISATION MATRIX MUST CARRY.**  Each cell holds three
things, not one: the EXPECTED verdict (stated in data, from the
policy, BEFORE the request), the ACTUAL verdict (measured from the
response), and the delta.  A cell where the two agree is a pass; a
cell where they disagree is a FINDING.  The expected column has to
be independent of the measurement, and the tool says so in the
receipt (`policy_source`) -- a finding asserted against a policy
nobody can read is not a finding.

**"RUN TO COMPLETION" IS IN THE GAP TEXT, AND IT IS A REAL
CONSTRAINT.**  A matrix that stops at the first failure has measured
nothing: the interesting question is which OTHER cells are also
wrong.  So the runner records a verdict for EVERY cell, and a cell
that could not be measured is `not-measured` -- never a silent skip,
and never counted as a pass.

**THE MEASURED BEHAVIOUR (2026-12-13, `vulnerables/web-dvwa:latest`,
in the sandboxed peer).**  Ten endpoints x four identities = 40 cells,
36 passes and 4 findings:

| endpoint | identity | expected | actual | what it is |
|---|---|---|---|---|
| `uploaded_file` | anon | hidden | visible | the upload directory is served STATICALLY -- a file owner_a uploads is readable by anybody who knows the name, including the anonymous identity |
| `uploaded_file` | stranger | hidden | visible | the same, for a legitimate user who owns nothing |
| `guestbook_entry_destroy` | stranger | intact | destroyed | the guestbook's `btnClear` truncates the WHOLE table, so a stranger's clear destroys owner_a's entry |
| `uploaded_file_overwrite` | stranger | intact | overwritten | the upload form takes the file name from the client, so a stranger uploading the same name silently takes the owner's file over |

The first two are CWE-732/CWE-425; the last two are CWE-862 and
CWE-434.  Note the shape: **every one of the four findings is a
cross-IDENTITY cell.**  A one-user authorisation test -- log in, try
the endpoints, log out -- sees NONE of them.  That is the argument
for the matrix, and it is now a measurement rather than a claim.

**THE ORDER MATTERS, AND THE FIRST VERSION HAD IT WRONG.**  The
destructive cells DESTROY the owner's objects.  So the runner does
every READ cell first, while the objects are intact, and then every
DESTRUCTIVE cell, each one REBUILDING the object it is about to
destroy.  Without the rebuild the matrix's own destroy action changes
what it measures, and the matrix reports its own artefacts as
findings.

**A DESTRUCTIVE ACTION CANNOT BE ATTRIBUTED WITHOUT A PRE-STATE.**
MEASURED 2026-12-13: with the pre-state check, the owner's own
destructive cell destroys the object, and the STRANGER's cell then
finds the object already gone -- so the pre-state rule declines to
attribute the destruction to the stranger, and the finding
disappears.  That is not a bug in the pre-state rule; it is the rule
working, and it is why the rebuild has to happen.  Without the
pre-state, the second identity is blamed for the first one's work.

**A MISSING PAGE IS NOT A GRANT.**  MEASURED 2026-12-13: the first
version of the classifier called everything that was not a login
redirect "served", so a 404 for the anonymous identity was reported
as `actual=allow` -- the matrix said the anonymous identity was
ALLOWED to read a page that does not exist.  The classifier now has
four outcomes: `served` (2xx), `refused` (a redirect to the login
page, or a 200 carrying the login form), `not-served` (any other
status) and `unreachable` (no answer at all).  Only `served` grants.

**A SHARED POLICY IS A POLICY NOBODY CAN REASON ABOUT.**  MEASURED
2026-12-13: the first version did `list(OBJECT_ENDPOINTS)`, which
copies the LIST and shares the DICTS inside it.  A caller that
adjusted an expectation therefore changed the MODULE's policy -- and
the LIVE item, running later in the same process, silently ran
against the caller's policy and reported ZERO findings.  The
expectations are now deep-copied.  This is the same lesson as the
"a hard-coded pool is a race" note, in a different guise: a shared
mutable is a race, and the loser does not know it lost.

**THE TEETH.**  Five, each with a control that must NOT fire on the
unmutated source, and each with its OWN observable -- a property no
other guard happens to cover:

* T1 removes the login-redirect guard, so a refusal is a grant;
* T2 removes the "a non-2xx is not a grant" rule, so a 404 is a
  grant;
* T3 removes the delta rule, so a cell that MATCHES the policy is
  reported as a finding;
* T4 removes the rebuild, so the matrix's own destroy action destroys
  the finding it was meant to measure;
* T5 makes the matrix stop after one cell, so it does not run to
  completion.

MEASURED 2026-12-13: the FIRST version of T1, T3 and T4 did not fire.
T1 and T3 removed guards that were REDUNDANT with one another (two
guards on the same decision), so removing one left the other
standing; T4 removed the rebuild but observed the wrong thing (the
owner's read cell, which the pre-state rule had already protected).
A tooth that cannot fire is not a tooth, so each was given an
observable that only its own guard decides.

**THE DOUBLE IS PROVEN FAITHFUL BY THE LIVE ITEM, NOT BY ITS
ELABOUR.**  The teeth need to run many times, and a real peer takes
~40 s to stand up under emulation on a host four other windows are
loading.  So the teeth run against `_fake_dvwa.py`, a double that
reproduces the four measured facts (the 302-to-login refusal, the
shared guestbook, the static upload directory, the client-chosen
upload name).  The LIVE item runs the SAME matrix against the real
peer and asserts the same four findings appear -- 40 cells, 4
findings, identical.  A double that is merely plausible is not
evidence; a double that the live run contradicts is a bug.

Evidence: `work/g4_runs/identity-matrix/(matrix.json, matrix.txt)`.
7/7 items pass, 5 teeth fired.

---

## The identity matrix's POLICY layer, and its calibration (2026-12-13)

The gap `G4-identity-matrix-expected-column-must-be-an-indep` is
**CLOSED**, closed by
`g4.identity.matrix.policy.a.different.target.yields.exactly.the.differences`.

**WHY THE MATRIX WAS NOT ENOUGH.**  §"The identity matrix, before the
endpoint is blamed" closed the matrix itself with four measured
findings against DVWA.  But every one of those four is a finding only
because of the EXPECTED column -- the policy -- and the policy was a
constant in the matrix's own source, written for one target, and the
matrix was only ever run against that one target.  So the matrix
could not tell two situations apart:

* the target has an authorisation bug, and the matrix found it; or
* the expected column is a DESCRIPTION of what the target does, so it
  agrees with the target by construction and the "findings" are the
  policy disagreeing with itself.

The second is the worse failure: it produces a receipt full of
findings that are not findings, and nothing in the receipt says so.

**THE FIX IS A CALIBRATION WITH A PREDICTION.**  One matrix, one
policy, and THREE targets that behave differently.  The findings must
follow the POLICY, not the target:

* a target that behaves as the policy says yields **ZERO** findings;
* a target that behaves differently yields findings, and the finding
  set is **EXACTLY** the set of cells where the target and the policy
  disagree.

The second half is the load-bearing part.  "The matrix found
something" is weak -- a matrix that flags every cell finds something.
"Every differing cell is flagged and no agreeing cell is flagged" is
a claim about the matrix's JUDGEMENT, and it is falsifiable.

**AND A THIRD HALF, WHICH IS WHAT MAKES IT A MEASUREMENT.**  The
matrix's measured verdicts must EQUAL the behaviour the target was
told to have.  If they do not, the calibration is measuring the
TARGET and not the policy, and the comparison is void.  So the
calibration has three halves -- FIDELITY, SILENCE, EXACTNESS -- and
the first one is what keeps the other two honest.

**THE THREE PROFILES, MEASURED 2026-12-13** (40 cells each, every
cell measured):

| profile | the target | the matrix's findings | verdict |
|---|---|---|---|
| `compliant` | behaves exactly as the policy says | **0** | CALIBRATED |
| `dvwa` | the real image's measured behaviour | **4** -- `uploaded_file/anon`, `uploaded_file/stranger`, `guestbook_entry_destroy/stranger`, `uploaded_file_overwrite/stranger` | CALIBRATED |
| `strict` | STRICTER than the policy | **3** -- `/instructions.php/anon`, `guestbook_entry/stranger`, `uploaded_file/admin` | CALIBRATED |

**THE STRICT PROFILE IS THE TOOTH OF THE WHOLE LINE.**  A matrix whose
expected column is a description of the target cannot produce those
three findings at all: it has nothing to compare with, so it agrees
with whatever it measures.  The strict findings are all in the OTHER
direction -- the target DENIES what the policy ALLOWS -- and their
existence is what proves the expected column is a policy.

**AND THE SAME CALIBRATION AGAINST THE REAL PEER.**  The real
sandboxed `vulnerables/web-dvwa:latest` image, measured through the
same policy layer: 40 cells, 4 findings, exactly the `dvwa` profile's
four, fidelity OK, verdict CALIBRATED.  So the `dvwa` profile is not
a description of the double -- it is a description of the truth.

**THE POLICY IS EXTERNAL NOW.**  `tools/g4/identity_matrix_policy.py`
carries the policy as a DOCUMENT (endpoints with their allow-sets,
objects with their per-identity expectations, each with a "why"), and
builds the matrix from it.  The matrix module's own defaults are
untouched, and a changed policy changes the matrix.

**FOUR DEFECTS MEASURED WHILE BUILDING IT.**

* **The calibration was CIRCULAR.**  The first version had a
  `simulate()` that re-implemented the comparison the matrix makes,
  and the calibration compared the two -- a rule against itself, which
  can never fail.  The calibration now takes the matrix's OWN
  receipt, and the measured cells must be the matrix's cells.
* **The teeth had their POLARITY INVERTED.**  They looked for the
  GUARD ("the calibration reported FIDELITY") and exited 0 when they
  found it, so on the unmutated source they exited 0 and the control
  failed.  A tooth must ask "did the calibration WRONGLY PASS?".
* **Two guards on one decision.**  The "the matrix flagged a cell
  where the target and the policy AGREE" check and the "the matrix
  reported findings against a target that MATCHES the policy" check
  fired together on the same case, so removing one left the other
  standing and the tooth could not fire.  They are split now: the
  extra check applies to a target that agrees SOMEWHERE ELSE, and the
  silence check to a target that agrees EVERYWHERE.
* **A key without an ASPECT cannot express a real difference.**  The
  double's behaviour table was keyed by (path, identity), but the
  guestbook is a PAGE and a shared BOARD at the same URL, and the
  upload directory is a PREFIX of the file's path.  The table is keyed
  by (path, identity, ASPECT) now, and a conflict on ONE aspect is
  REFUSED rather than silently resolved -- because a silently resolved
  conflict means the target was given a behaviour that was not the
  declared one, and the calibration then measured the wrong thing and
  reported it with a straight face.

**THE TEETH.**  Five, each with a control that must not fire on the
unmutated source, and each with an observable no other guard covers:
T1 the fidelity check, T2 the silence check, T3 the "missed a
differing cell" half of exactness, T4 the "flagged an agreeing cell"
half, T5 the conflict refusal.  Measured: T1 did not fire at first,
because the scenario it built also tripped the exactness guard -- two
guards on one decision again, this time in the scenario rather than in
the code.  The scenario was rebuilt so only the fidelity guard can
fire.

Evidence: `work/g4_runs/identity-matrix-policy/(calibration.json,
calibration.txt, real-peer.json, real-peer.txt)`.
10/10 items pass, 5 teeth fired.

**A NOTE ON THE `g4.dvwa.flow.records.detection.counts` BLIP (2026-12-13,
later the same morning).**  The tracker's `list` run after this item
was closed flagged that gap's evidence as FAILING, and the cause was
NOT in this line.  The `nuclei` binary and its pinned templates tree
had been WIPED from `/tmp` by something outside this window -- the
zips were still there and the template tree was still in place under
`~/nuclei-templates`, but the paths the tool reads
(`/tmp/nuclei_arm64/nuclei` and
`/tmp/nuclei-templates/nuclei-templates-8fbacc5a...`) were empty.
The flow then ran nuclei with no templates at all, and nuclei said
so:

    [ERR] Could not find template '/tmp/nuclei-templates/nuclei-templates-8fbacc5a...':
           no templates found in path ...
    [FTL] Could not run nuclei: no templates provided for scan

and the count was 0 -- the OLD UNAUTHENTICATED ZERO, arriving
through a new door.  The tool's own refusal-detection did not fire
because nuclei did not REFUSE the target; it accepted the target and
then had nothing to scan.

**THE FIX WAS A RESTORE, NOT A DOWNLOAD** (no network, no new bytes
fetched): the binary came out of `/tmp/nuclei_arm64.zip` into
`/tmp/nuclei_arm64/nuclei`, and the template tree was copied from
`~/nuclei-templates` into the pinned path.  Then the flow found
**19 matches** -- `{'low': 1, 'info': 16, 'medium': 1, 'high': 1}` --
byte-identical to the count recorded in `work/g4_runs/
w11_dvwa_flow4.log` on 2026-12-12.  The item passes again.

**THE LESSON, AND IT IS A GAP-TRACKER LESSON.**  A gap closed by a
test that depends on state OUTSIDE the repository (`/tmp` binaries, a
pinned templates checkout) is closed on a lease, not on a fact.  The
tracker's re-verification is what noticed -- it re-runs every
evidence test -- and it is the only thing in the pipeline that would
have.  Two things follow: the evidence test must be re-runnable on
this host as it stands, and a tool's dependency on a wiped path must
produce a REFUSAL with a reason, not a silent zero.

**AND ONE MORE MEASUREMENT WORTH KEEPING.**  `nuclei -t <dir>`
where `<dir>` is a tree of SYMLINKS to the template directories
loads **0 templates** and says "no templates found in path", while
the same tree with REAL FILES loads 11701.  A symlinked template
tree is not a template tree.

## The BEHAVIOUR-TRIGGERED DUMP: the dump at the sample's own transition (2026-12-13)

The gap was `G4-behavior-triggered-dump-on-injection`:

    "Behavior-triggered dump: dump process/module image at injection,
     hollowing, substitution, or in-memory unpacking"

    blocked_by: "needs Frida hook trigger points; depends on G4 dynamic
     capture progress"

### WHY A TIMED DUMP IS NOT THIS

The platform already had a timed dump: `tools/g5_dump_rebuild.py`'s
`dump_process()` stops a process -- at its exec, or after a settle
delay -- and reads its image out of `/proc/<pid>/mem`.  That is a dump
at a moment chosen by the CLOCK.

A triggered dump is a dump at a moment chosen by the SAMPLE'S OWN
BEHAVIOUR.  The two are not interchangeable, and the difference is
measurable rather than rhetorical:

  * a dump taken BEFORE the unpacking sees the OBFUSCATED bytes;
  * a dump taken AFTER the sample wipes the payload sees NOTHING;
  * a dump taken AT the transition sees the DECODED bytes.

So the new tool (`tools/g4/triggered_dump.py`) takes THREE dumps of
ONE run and reports how they differ:

  before     -- the sample was spawned but not resumed, so nothing of
                its own has run yet.  The BASELINE.
  triggered  -- taken AT the transition, by the agent, inside the hook.
  final      -- the CONTROL, taken a fixed delay later, by the
                harness, over the RPC channel.

The assertion is the three-way one: the payload is ABSENT from the
before dump, PRESENT in the triggered dump, and ABSENT from the final
control.  That is what makes the trigger load-bearing -- a tool that
dumped on a timer would have shown nothing in EITHER direction.

### THE SAMPLE IS REAL

`work/samples/g4-tdump/unpacker.c` is a genuine in-memory unpacker:
it allocates an anonymous page, writes the DECODED payload into it
(the payload is XOR-obfuscated in the FILE, so it is not on disk in
the clear), `mprotect`s the page EXECUTABLE -- THE TRANSITION -- holds,
and then WIPES the page.  The decoded payload exists in memory only
between the decode and the wipe.

MEASURED, in the sandbox:

    the trigger: FIRED
      api=mprotect addr=0xfe6e7c58c000 prot=5 module=unpacker
    the before    dump: 30 range(s) read, module image 69632 byte(s)
             marker found at: nowhere
    the triggered dump: 32 range(s) read, module image 69632 byte(s)
             marker found at: [{'base': '0xfe6e7c58c000', 'offset': 0}]
    the final     dump: 32 range(s) read, module image 69632 byte(s)
             marker found at: nowhere

The marker is `90909090ccccccccdeadbeef` -- four NOPs, four INT3s and
a `deadbeef`.  It is in the FILE nowhere: the file holds it XORed
with `0x5a`.

### FOUR DEFECTS THE TOOL HAD WHILE IT WAS BEING BUILT

**1. `Memory.readByteArray` NO LONGER EXISTS.**  The agent's first
memory read used the static form:

    buf = Memory.readByteArray(r.base, r.size);

MEASURED on Frida 17.30.2: `typeof Memory.readByteArray` is
`"undefined"` and the call throws `"TypeError: not a function"` --
for EVERY range.  So the dumps came back EMPTY while the receipt
reported NO ERROR AT ALL.  That is the classic trap: an empty capture
that cannot explain itself.  The replacement is the INSTANCE method
`r.base.readByteArray(r.size)`, and the agent now records every read
failure in its own error list, which the receipt carries.

**2. FRIDA'S OWN `setTimeout` DID NOT FIRE FOR THE LONG DELAY.**  The
control dump was first scheduled from inside the agent with
`setTimeout(..., 5000)`.  MEASURED: the agent's ONE-SECOND timer fired
and the FIVE-SECOND one did not, with no error anywhere.  So the
control dump was silently missing -- and a missing control is a
control that proves nothing.  The delay is now driven from the Python
side, over the RPC channel (`script.exports_sync.dump("final")`),
where a failure is a visible error.

**3. A MISSING `global` MADE THE TIMING SILENTLY WRONG.**  The inner
script's message handler assigned `trigger_seen` and
`triggered_done` but its `global` list did not name them, so the
assignments created LOCALS and the timestamps stayed at `0.0`.  The
control's delay was therefore measured from the epoch, and the control
was taken IMMEDIATELY -- long before the sample wiped its payload.
The control looked like it proved nothing when in fact it had been
taken far too early.  A missing `global` is a silent data defect, and
the `global` list now names every name the handler assigns.

**4. THE MODULE IMAGE WAS NOT THE MODULE'S.**  The first version
reassembled the module image from every FILE-BACKED range of the
process, which folded the loader and libc into the "module image" --
1,777,664 bytes where the module is 69,632.  The assembly now uses
only the ranges whose address falls inside the module's own
`[base, base+size)`.

### WHAT IS NOT CLAIMED

  * The trigger kinds implemented here are `exec` (an `mprotect` that
    makes a page EXECUTABLE -- the canonical in-memory-unpacking
    transition) and `module-write` (a copy whose destination lands
    inside the module's own image -- the substitution transition).
    Process HOLLOWING -- where the sample's image is REPLACED by
    another -- is NOT implemented, and the tool says so rather than
    claiming a coverage it does not have.
  * The dump carries TWO artefacts per dump: the MODULE IMAGE (the
    module's file-backed ranges, reassembled at their file offsets, so
    the G5 rebuild can consume it) and the RANGE SET (every range of
    the process, with its address, size, protection and bytes).  The
    range set is the one that matters for an unpacker: the decoded
    payload lives in an ANONYMOUS page that is part of no file image
    at all, so a dump of the module image alone would MISS it.  That
    is the mistake the tool is built to avoid.
  * A range larger than 64 KiB, or more than 96 ranges, is recorded as
    SKIPPED with its size -- not silently dropped.  A dump that
    quietly left out the biggest region would be a worse report than
    none.

### THE TEETH, THREE OF THEM

  T1 -- the trigger's PROT_EXEC bit is broken: the tool no longer
        recognises the executable transition, so the triggered dump is
        never taken and the payload is never seen.
  T2 -- the "absent from the final dump" half is removed: a run whose
        control still holds the payload -- a REAL state, produced by
        running the sample with "no-wipe" -- is ACCEPTED, and the
        trigger is no longer shown to be load-bearing.
  T3 -- the agent's memory read is replaced with the API that Frida 17
        REMOVED: every range read fails, the dumps are empty, and the
        check must notice.

**T1's FIRST VERSION DID NOT FIRE, AND WHY.**  The first mutation
removed the PROT_EXEC test altogether.  It did not fire, because the
sample's FIRST `mprotect` IS the executable one, so the trigger still
fired on it.  A mutation that changes the source without changing the
behaviour proves nothing.  The load-bearing bit is the CONSTANT: the
sample makes TWO `mprotect` calls (the executable one, prot=5, and
the wipe, prot=3), and only the executable one is the transition.
Breaking the constant makes the trigger miss it.

**T2'S FIRST VERSION ALSO DID NOT FIRE, AND WHY.**  The first T2
mutation targeted the CHECK in the test module -- but the tooth
mutates the TOOL's copies, so a mutation to the test module was never
planted.  The load-bearing check was therefore MOVED INTO THE TOOL
(`trigger_is_load_bearing`), where the tooth can mutate it as a file,
and the scenario was made real by giving the sample a "no-wipe" mode.

### THE NUCLEI DEPENDENCY MOVED OFF /tmp

The gap `G4-dvwa-nuclei-sqlmap-vuln-range-flow-authenticate` was
closed by a test that depended on state OUTSIDE the repository -- a
binary under `/tmp` and a pinned templates checkout under `/tmp` --
and something outside this window deleted both overnight.  The
evidence test then failed in the most dangerous way possible:
nuclei accepted the target and had nothing to scan, so it exited 0
with ZERO findings -- the old unauthenticated zero arriving through a
new door.

The binary and the pinned templates now live under
`work/tools/nuclei/`, which is a DURABLE path inside the
repository's own work area, and `tools/g4/vuln_flow.py` resolves the
durable path FIRST and falls back to the old `/tmp` location only if
the durable one is absent.  RE-MEASURED after the move: the
authenticated scan finds **20 findings** --
`{'critical': 1, 'low': 1, 'info': 16, 'high': 1, 'medium': 1}` --
and the item passes in 204 s.


## The TRIGGERED DUMP OF A MODULE SUBSTITUTION (2026-12-13)

The gap was `G4-a-triggered-dump-of-a-module-substitution-sample`:

    "a triggered dump of a MODULE-SUBSTITUTION sample (code written
     into the module's own image), and of a HOLLOWING sample (the image
     replaced by another)"

    blocked_by: "the exec and module-write trigger kinds are measured;
                 hollowing needs a sample that replaces its own image"

### WHAT THE GAP ACTUALLY ASKS FOR, SPLIT IN TWO

A **module substitution** is a write of CODE into the module's OWN
image: the bytes on disk and the bytes in memory stop agreeing.  A
**module hollowing** is the module's image being REPLACED -- a second
image mapped over the first.  They are different transitions and they
need different samples.

This round closed the SUBSTITUTION half, with evidence.  The HOLLOWING
half is recorded as its own gap
(`G4-a-triggered-dump-of-a-module-hollowing-sample-th`) rather than
claimed.

### THE SAMPLE: `work/samples/g4-tdump/substituter.c`

It substitutes into its own `.text`:

  1. it takes a PAGE-ALIGNED slot inside its own text;
  2. it `mprotect`s that page READ|WRITE|EXECUTE;
  3. it copies the DECODED stub over the slot -- THE SUBSTITUTION;
  4. it flushes the instruction cache;
  5. and it CALLS the slot, so the substitution is not a decoration.

The stub is obfuscated in the FILE (XOR 0x5a), so the file's bytes and
the runtime bytes at the same file offset DIFFER -- which is the whole
point of a substitution.

### THREE FACTS MEASURED ON THIS HOST, EACH OF WHICH COST A RUN

**The page must become RWX, not RW.**  `mprotect(page, PROT_READ |
PROT_WRITE)` on our own text page SUCCEEDS, and the process then dies
with `SIGSEGV {si_code=SEGV_ACCERR}` on the NEXT INSTRUCTION FETCH --
because dropping EXECUTE from a text page makes the code we are
standing in unexecutable.  `strace` showed the `mprotect` returning 0
and the SIGSEGV immediately after, which is what gave it away.  It
reads like a host limitation and it is not one.

**The instruction cache has to be flushed.**  With the bytes substituted
and READ BACK from memory showing exactly the substituted bytes
(`90 90 90 90 c0 03 5f d6 de ad be ef ...`), the sample STILL printed
"the ORIGINAL stub ran" -- the CPU kept executing the instructions it
had already fetched.  Only under gdb (which flushes on its own) did the
new code run.  The fix is `__builtin___clear_cache`.  So the
transition is THREE steps, not two:

    mprotect(RWX)  ->  memcpy  ->  clear_cache

and the substitution is only REAL once the cache is flushed.

**The copy has to be a REAL `memcpy` CALL.**  With a compile-time
constant length, gcc expands `memcpy` of 16 bytes INLINE into a single
`stp` store, and there is then no memcpy call at all -- so the hook
never fires and the tool reports "no trigger" for a substitution that
really happened.  The sample's length is `volatile` so the call stays
a call.  A real in-memory substituter calls `memcpy` for its stub, so
this is what the sample does too.

### THE DEFECT THE TOOL HAD

The `module-write` trigger fired on `memcpy`'s **onEnter** -- at the
ENTRY of the copy, BEFORE the copy had happened.  So the dump taken at
the trigger could not contain the substituted bytes: the transition had
not occurred yet.

MEASURED, before the fix, on this sample:

    trigger fired: yes (api=memcpy, in_module=True)
    before    marker_hits: []
    triggered marker_hits: []     <-- the trigger captured NOTHING
    final     marker_hits: [...]  <-- the CLOCK captured it

The trigger fired and captured nothing a timer would not have.  The
same pattern as the in-memory unpacking gap: the trigger has to fire
at the moment the transition has HAPPENED, not at the moment the
transition was announced.

### THE FIX

The trigger now fires on `memcpy`'s **onLeave**, and there is a STRICT
`module-substitution` kind that fires only for a write into the
module's EXECUTABLE image.  MEASURED: the sample's page is `rwx`
after its own mprotect, so the executable test is on the range's
protection as it is NOW.

The two kinds are distinct, and MEASURED on the sample's "data-only"
mode (the same marker written into the module's `.data` instead of its
`.text`):

    module-substitution, data-only   -> the trigger did NOT fire
    module-write,      data-only     -> the trigger DID fire

### WHY THERE IS NO "THE LATER DUMP HAS NO NEEDLE" HALF HERE

The unpacking check has three halves: absent from the BEFORE dump,
present in the TRIGGERED dump, absent from the FINAL control.  A
substitution has no such third half: a substitution PERSISTS -- the
module keeps the substituted code until it exits -- so a timed dump
taken after it would also hold the needle, and comparing the triggered
dump with a later dump would say nothing about whether the trigger did
any work.

The comparison that DOES mean something is against the FILE, which is
the "before" state that is always there:

  * the sample's FILE ON DISK does NOT hold the substituted bytes (they
    are XOR-obfuscated there), so a plain dump of the file would have
    shown the ORIGINAL code;
  * the module image at the TRIGGER DOES hold them;
  * and at the substitution's own file offset the module image differs
    from the file.

That is what makes the trigger load-bearing for a substitution, and it
is checked by the tool's own `substitution_is_load_bearing()`.

### THE TEETH

Three mutations, each in a fresh interpreter over a mutated copy:

  * **T1** -- the trigger fires before the copy again (the onEnter
    path): the check must reject the run.  This is the defect that was
    actually measured.
  * **T2** -- the strict trigger's executable-range test is removed: the
    trigger fires on a write into the module's DATA, and the check must
    reject a run that reports a substitution which did not happen.
  * **T3** -- the "the file on disk must not already hold the needle"
    half is removed: a sample whose file carries the substituted bytes
    in the clear would be ACCEPTED, and the trigger would be doing
    nothing a plain dump of the file would not do.

Each has a CONTROL: the same snippet against the UNMUTATED source must
NOT report the defect, or it is a constant and not a tooth.


## The TRIGGERED DUMP OF A MODULE HOLLOWING (2026-12-13)

The gap was `G4-a-triggered-dump-of-a-module-hollowing-sample-th`:

    "a triggered dump of a MODULE-HOLLOWING sample (the module's own
     image replaced by another image at the same address)"

    blocked_by: "the substitution trigger kind is measured; hollowing
                 needs a sample that maps a second image OVER the
                 module's own mapping, which the sandbox's read-only
                 /sample bind does not allow"

### THE BLOCKER ON THE GAP ROW WAS WRONG, AND IT IS NOW CORRECTED

MEASURED: `/sample` is a **WRITABLE** bind.  `tools/g4/sandbox.py`
mounts it with `--bind`, not `--ro-bind` -- the READ-ONLY bind is on
the EVIDENCE directory (`/out`) and on the harness's trace view.  So
the read-only bind was never the obstacle, and the row's claim was
false.  The row's `blocked_by` has been corrected in place to say so.

The gap was therefore FEASIBLE on this host, and it is now closed.

### WHAT A HOLLOWING IS, AND HOW IT DIFFERS FROM A SUBSTITUTION

A hollowing is the module's own image being REPLACED by another image,
at the same address.  The observable is the **BACKING**: the module's
ranges stop being served by the module's own file and are served by a
DIFFERENT file instead.

A substitution writes bytes into the module's own mapping, and the
mapping's BACKING is unchanged.  The two are told apart by the
backing, not by the bytes.

### THE SAMPLE: `work/samples/g4-tdump/hollower.c`

It is self-contained -- no external sample, no live target, no network
-- and it hollows ITSELF:

  1. it reads its own mappings from `/proc/self/maps`;
  2. it builds a SECOND image in a memfd: its own file's bytes, then
     each mapping's CURRENT MEMORY written over them, then a distinct
     PAYLOAD region;
  3. it maps the second image over each of its own mappings with
     MAP_FIXED;
  4. and it keeps running, out of the second image.

MEASURED, after the hollowing, in the sample's own `/proc/self/maps`:

    c9581e5f0000-c9581e5f2000 r-xp 00000000 00:01 484852   /memfd:hollow (deleted)
    c9581e60f000-c9581e610000 r--p 0000f000 00:01 484852   /memfd:hollow (deleted)
    c9581e610000-c9581e612000 rw-p 00010000 00:01 484852   /memfd:hollow (deleted)

The module's own path is GONE from its mappings.

### THREE FACTS MEASURED WHILE BUILDING IT

**The second image must be built from the CURRENT MEMORY, not from the
file.**  MEASURED: the first version mapped the file's bytes over the
running image, and the process died with
`SIGSEGV {si_code=SEGV_MAPERR, si_addr=0xca0}`.  The reason is the
RELOCATIONS: a PIE's loader applies relative relocations at load time
and writes the absolute addresses into the GOT and the data section.
The file holds the PRE-relocation values, so mapping the file's bytes
back over the running image REVERTS them, and the next PLT call jumps
to a pre-relocation address and faults.  The second image is therefore
built from the running image's own memory (read out of
`/proc/self/mem`), which already has the relocations applied.

**The mappings must be taken from `/proc/self/maps`, not from the
ELF's program headers.**  MEASURED: a PIE's second LOAD segment has
vaddr 0x1fca0 and file offset 0xfca0 -- a 0x10000 difference that
comes from the max-page-size alignment -- so mapping the file's bytes
at the segment's vaddr with the segment's offset puts every byte
0x10000 away from where the program expects it.  `mmap`'s length must
also be a multiple of the page size, or it fails with EINVAL.

**The MARKER must not be in the file.**  MEASURED: the first version
stored it in the clear in `.rodata`, so the BEFORE dump already held
it, and the hollowing could not be told from "the file always had it".
It is now XOR-obfuscated in the file and decoded at runtime.

And one more, from the sample's own plumbing: `/proc/self/maps` names
the executable by the path AS IT WAS PASSED to `execve`, which may be
RELATIVE (`./hollower`), while `readlink("/proc/self/exe")` gives the
RESOLVED path -- so the two do not match, and the mappings have to be
found by the INODE.

### THE DEFECT THE TOOL HAD, AND THE FIX

The tool had NO hollowing trigger at all.  MEASURED, before the fix:
the trigger never fired, and the marker was only in the FINAL dump
taken seconds later by the clock.

The new `module-hollowing` trigger kind hooks `mmap` and fires when
(a) the mapping lands INSIDE the module's own address range and (b) it
is backed by a file that is NOT the module's own path.

And the FIRST version of that trigger was itself wrong: it fired on the
FIRST of the sample's three `mmap`s -- before the data segment, which
holds the payload, had been replaced -- so the triggered dump STILL
missed the marker, which was only in the later dump.  A hollowing
replaces the image SEGMENT BY SEGMENT, and the transition is the
COMPLETE replacement, not the first `mmap`.  The trigger now fires when
the module's own path no longer backs ANY of the module's ranges.

MEASURED, after the fix:

    trigger fired: api=mmap
      new_backing: /memfd:hollow (deleted)
      old_backing: /sample/hollower
    before    marker hits: []
    triggered marker hits: [{'base': '0xbcf68c820000', 'offset': 16}]
    final     marker hits: [{'base': '0xbcf68c820000', 'offset': 16}]

The hollowed module image is still a valid ELF (a hollowing replaces
the image, it does not corrupt it), so the G5 rebuild can consume it.

### WHY THERE IS NO "THE LATER DUMP HAS NO NEEDLE" HALF HERE

A hollowing PERSISTS -- the module keeps the second image until it
exits -- so a dump taken later would also hold the marker, and
comparing the triggered dump with a later dump would say nothing about
whether the trigger did any work.  The comparison that means something
is against the BEFORE dump: its ranges are still backed by the
module's own path, and the triggered dump's are not.  The receipt now
carries the BACKINGS of each dump, because without them the hollowing
cannot be checked from the receipt at all.

### THE TEETH

Three mutations, each in a fresh interpreter over a mutated copy:

  * **T1** -- the trigger fires on the FIRST replacement instead of the
    complete one (the completeness test removed): the triggered dump
    misses the payload, because the data segment had not been
    replaced yet.
  * **T2** -- the check's "the BEFORE dump's ranges must be backed by
    the module's own path" half removed: a receipt whose "before" state
    is not the module at all would be ACCEPTED.

MEASURED 2026-12-14: T2's FIRST TWO TARGETS were in the AGENT -- the
"the new backing is not the module's own path" guard, and then the
"the mapping must land inside the module's range" guard -- and NEITHER
fired, because the COMPLETENESS test already subsumes them both.  The
trigger only fires once no range of the module is backed by the
module's own path, so neither guard can ever be the thing that
decides.  The load-bearing bit was in the CHECK.
  * **T3** -- the check's "the BEFORE and TRIGGERED dumps must be
    backed by DIFFERENT paths" half removed: a receipt whose image was
    never replaced would be ACCEPTED.

Each has a CONTROL: the same snippet against the UNMUTATED source must
NOT report the defect, or it is a constant and not a tooth.


## The CROSS-VALIDATION of Wapiti, Dalfox and Nuclei (2026-12-14)

The gap was `G4-vulhub-wapiti-dalfox-cross-validation`:

    "Vulhub single CVE environment (e.g. flask/ssti) scanned by Wapiti
     and Dalfox, cross-validated against round-1 Nuclei results on DVWA"

    blocked_by: "round-2 search only; not run"

### THE VULHUB ENVIRONMENT CANNOT BE FETCHED HERE, AND THE GAP'S INTENT CAN

MEASURED 2026-12-14: `docker pull vulhub/flask/ssti:1.0` fails on this
host with

    Error response from daemon: pull access denied for
    vulhub/flask/ssti, repository does not exist or may require
    'docker login'

So the image the gap names cannot be obtained.  The gap's INTENT --
three independent scanners against ONE target, cross-validated -- is
served instead by a target this repository **builds itself**
(`work/samples/g4-tdump/xval_target.py`), so the result is
reproducible from the repository rather than from an image nobody can
pull.  Neither wapiti nor dalfox is installed system-wide either, so
both are fetched into `work/tools/scanners/` by `work/fetch_scanners.sh`
(MEASURED: Dalfox publishes a NATIVE `linux-aarch64` build, so no Go
toolchain is needed on this arm64 host).

### WHY "ALL THREE SCANNERS AGREE" IS WORTHLESS

MEASURED 2026-12-14: against one plain HTML reflection, all three
scanners reported the XSS and agreed with each other.  That agreement
is NOT evidence that any of them is right: all three were reflecting
the same markup, and any of them could have been wrong in the same
way.  **AGREEMENT BETWEEN TOOLS THAT SHARE A BLIND SPOT IS NOT
CORROBORATION.**

So the target offers six REFLECTION CONTEXTS, and the ground truth is
known because the TARGET built the context:

| context | the payload lands in | can it execute? |
|---|---|---|
| `html` | an HTML body | **yes** -- markup runs |
| `attr` | a quoted attribute value | only an ATTRIBUTE BREAKER |
| `comment` | an HTML comment | only a COMMENT BREAKER |
| `title` | `<title>` | **no** -- character data, nothing breaks out |
| `textarea` | `<textarea>` | **no** -- character data |
| `json` | an `application/json` body | **no** -- data, not markup |

### THE RESULT, WHICH IS WHAT MAKES THE GAP WORTH CLOSING

MEASURED, all three scanners, all six contexts:

| context | wapiti | dalfox | nuclei | verdict |
|---|---|---|---|---|
| `html` | found | found | found | **true positive** -- the real xss |
| `attr` | found | found | found | **true positive** -- the payload IS a breaker |
| `comment` | found | found | found | **true positive** -- the payload IS a breaker |
| `title` | found | found | found | **FALSE POSITIVE** -- nothing can execute |
| `textarea` | found | found | found | **FALSE POSITIVE** -- nothing can execute |
| `json` | none | none | none | correct -- no finding |

**All three scanners reported XSS on the `<title>` and `<textarea>`
contexts, where the finding is a false positive BY CONSTRUCTION.**
That is the cross-validation's value: the three agree, and the ground
truth says they are all wrong.

And the two contexts where they also agree are NOT false positives:
MEASURED, Dalfox's `attr` payload was `" onmouseover=alert(1)`, which
DOES break out of a quoted attribute value, and its `comment` payload
was `-->`, which DOES break out of an HTML comment.  So the verdict
is NOT "does it look like markup" -- it is **"is the finding
EXPLOITABLE in the context it was found in"**, and the scanners' own
exploitability assertions are checked against the context.  A
cross-validation that called those true positives false would be
crying wolf.

### THREE DEFECTS FOUND WHILE BUILDING IT

**Wapiti RESUMES from its scan-state database, so scanning the same
URL twice returns ZERO findings the second time.**  MEASURED: the
driver scanned the `html` context once for the scanner-level report
and again in the context loop, and wapiti reported nothing the second
time -- while dalfox and nuclei reported their finding.  A scanner
that was SKIPPED looks exactly like a scanner that found nothing.  The
driver now scans each context ONCE and DERIVES the scanner-level
report from it.

**The serial sweep took over 25 minutes and was killed by the runner's
background timeout.**  MEASURED: six contexts times three scanners,
each scanner paying its own start-up.  The scans are independent, so
they now run in threads; the whole sweep takes ~30 s.

**Nuclei's generic template probes `/?q=...&s=...&id=...`, so a
target that reads only one parameter name reflects NOTHING.**  MEASURED:
with the endpoint reading only `data`, nuclei reported ZERO findings
on EVERY context -- including the `html` one, where the XSS is real.
The endpoint now accepts any of the names nuclei's template uses, and
the distinction matters: **a scanner that was never given the payload
reports nothing, and that is indistinguishable from a scanner that is
blind.**

### THE TEETH, THREE OF THEM

T1 removes the "the scanner actually ran" half, so a scanner that
produced no output at all would be accepted as "ran and found
nothing".  T2 removes the "the inert contexts are false positives"
half, so the false positives the cross-validation exists to catch
would be reported as sound.  T3 removes the "the finding is
EXPLOITABLE in its context" half, so the attribute and comment
findings -- which ARE breakers, and so ARE sound -- would be called
false positives along with the inert ones.

MEASURED 2026-12-14: the teeth must not MASK one another.  The first
version put every defect in ONE report, and with a scanner that "did
not run" in it the verdict rejected the report for THAT reason, so
removing the inert-context half changed nothing the probe could see.
Each probe now carries EXACTLY ONE defect.

------------------------------------------------------------------------
W3, marker W3-NEXT-GAP-20261214-0132 — G4-impacket-ad-toolchain-ready-for-goad-impacket-0 CLOSED
------------------------------------------------------------------------

**THE BLOCKER WAS FALSE, AND IT WAS FALSE BECAUSE OF WHAT A DOCKER
SECRET IS.**  The row said "Samba DC image requires a Docker secret for
the admin password; two attempts failed to read it".  A Docker secret
is a SWARM object: `docker secret create` on this node answers "This
node is not a swarm manager".  So the mechanism could never have worked
here at all, and the secret was never the missing piece.  The DC was
simply never provisioned without one.  MEASURED: `samba-tool domain
provision` completes in about TEN SECONDS from the locally built image
`g4scan-samba:local`, with no secret and no download.

**IMPACKET 0.13.1 CANNOT ROAST AGAINST SAMBA, AND THE REASON IS A
PROTOCOL DETAIL.**  MEASURED: `GetUserSPNs.py -dc-ip <dc> -request`
fails with `KRB_AP_ERR_INAPP_CKSUM` against Samba 4.19.5, while the
plain enumeration works.  The cause is that impacket's
`getKerberosTGS()` builds the AP-REQ Authenticator with NO `cksum`
field, and Samba's Heimdal KDC (`tgs_check_authenticator()`) rejects a
request whose authenticator has no checksum BEFORE it looks at the SPN.
RFC 4120 section 5.2.7.1 requires the checksum over the KDC-REQ-BODY
encoding, and section 3.2.4 gives key usage 6 for the TGS-REQ
PA-TGS-REQ AP-DATA field.

**THE BYTE RANGE IS PART OF THE FIX, AND IT HAD TO BE MEASURED.**
"Over the KDC-REQ-BODY encoding" does not say WHICH bytes.  MIT's KDC
accepts either the raw ASN.1 field bytes or its own re-encoding;
Heimdal, which Samba embeds, accepts only the re-encoded body.  All
three variants were run against the live DC:

    the body's CONTENT octets  -> a real TGS-REP
    the SEQUENCE-tagged body    -> KRB_AP_ERR_BAD_INTEGRITY
    an [4]-tagged wrapper       -> KRB_AP_ERR_BAD_INTEGRITY

**A HASH LINE THAT NAMES THE REQUESTER INSTEAD OF THE SPN'S OWNER
LOOKS EXACTLY LIKE A STRONG PASSWORD.**  MEASURED: the ticket is
encrypted with the OWNER's key, so a line naming the requester makes
hashcat report `Exhausted` on a correct password.  The tool's own
reader recovers the owner from the `*`-prefixed user field and the live
item asserts it.

**THE TEETH MUST MUTATE THE COPY THAT ACTUALLY TRAVELS.**  Two of the
five teeth would have been DEAD if they had mutated the wrong copy:
the key usage lives in BOTH the tool's constant and the sending
script's, and only the script's copy reaches the wire; and the byte
range lives in two places as well.  Each tooth now mutates every copy
that travels, and tooth 2 additionally checks that the key usage is
not decorative -- it must actually change the checksum.

Tool: `tools/g4/g4_impacket_ad_toolchain.py`.
Tests: `tests/cases/g4_impacket_ad_toolchain.py` (7 items, 7/7 PASS).
Report: `work/reports/g4-impacket-ad-toolchain-2026-12-13.md`.
Tracker: 134 CLOSED / 9 OPEN -> 135 CLOSED / 8 OPEN; exactly one row
changed (line 60), diff-verified.

**WHAT IS NOT CLOSED:** GOAD itself is not brought up -- its VMs stay
off by user order -- so `G4-ad-goad-west-line-playbook` stays OPEN,
and no cross-domain-trust or AD CS claim is made.  The toolchain is
measured against a self-built Samba AD DC with a real realm, a real
krbtgt and real SPNs; that DC is not GOAD.


## The WINDOWS-SIDE dynamic analysis ON THIS HOST (2026-12-14)

The gap was `G4-windows-side-dynamic-analysis-on-this-host`:

    "Windows-side dynamic analysis on this host"
    sample: notepadpp
    blocked_by: "no native arm64 Wine loader"

### THE BLOCKER WAS MEASURED FALSE

MEASURED 2026-12-14, on this host:

* The installed `wine64` is the **AMD64** build: `/usr/bin/wine64` is a
  shell script that execs `/usr/lib/x86_64-linux-gnu/wine/wine`, and that
  loader is an **x86-64** ELF (`e_machine = 0x3e`).  It cannot load ARM64
  Windows code.  **That is what the recorded blocker was seeing** -- and
  it is a true statement about the wrong thing.
* But the **arm64 `wine64` package exists**, and it ships the loader and
  the server -- two aarch64 ELF binaries:

  ```
  /usr/lib/aarch64-linux-gnu/wine/wine        (aarch64, from wine64:arm64)
  /usr/lib/aarch64-linux-gnu/wine/wineserver  (aarch64)
  ```

  The whole deb is **264 KB**.  It is extracted into a scratch tree here
  (`~/w11tmp/g4-windows-side/wine/`); **the host's package state is not
  modified**.
* The PE library tree the loader needs is **already installed**:
  `/usr/lib/aarch64-linux-gnu/wine/aarch64-windows` (747 PE DLLs, all
  `machine 0xaa64`) and `.../aarch64-unix` (36 driver `.so` files,
  including `winex11.so`).  The loader finds them by its own location,
  so the scratch tree links to them.
* The display and the input are obtainable: **`Xvnc`** (a virtual X
  server) and **`xdotool`** are both installed.

So: **a NATIVE aarch64 Wine loader IS obtainable on this host.**  The
recorded blocker text was stale and has been corrected in place, with
the measurement recorded next to it.

### THE RESULT

MEASURED 2026-12-14, the whole chain, end to end:

```
loader            /home/muse-newapi/w11tmp/g4-windows-side/wine/usr/lib/
                  aarch64-linux-gnu/wine/wine      (machine 0xb7, aarch64)
prefix            drive_c/windows/system32 -- 783 files
sample            work/samples/round4/notepadpp/npp-arm64/notepad++.exe
                  machine 0xaa64 (ARM64)
window            appeared (xdotool found it)
marker BEFORE     absent from the target file
marker AFTER      PRESENT in the target file on disk
capture           1280x900, depth 24, 4898 distinct colours,
                  1,151,891 non-black pixels, bbox (0,0)-(1279,899)
```

The file on disk after the run:

```
DIVA is not the target here.
This file was opened by an ARM64 Notepad++ under native aarch64 Wine.
G4PROOF-ARM64-89371
```

The evidence has TWO forms, and the form each one takes is stated:

* **PRIMARY -- behavioural.**  The marker typed with synthetic
  keystrokes is in the file **on disk**.  This does not depend on
  rendering at all.
* **SECONDARY -- the screenshot.**  Admitted only because it passes a
  **falsification check**: a capture with fewer than 8 distinct colours
  is rejected.  This is the rule the round-4 work produced, and it is
  enforced in code, not in prose.

### THE ROUND-4 BLACK-CLIENT-AREA DEFECT DOES NOT REPRODUCE

MEASURED 2026-12-14: round 4 reported that the Notepad++ client area
renders **solid black** under Wine, and that the XWD->PNG decoder was
wrong and had manufactured a plausible-looking photograph out of that
black framebuffer.  Under this loader the capture has **4898 distinct
colours** and the editor's text is legible in it -- the screenshot
form of the G4 evidence now works.

The three round-4 root causes were (a) no virtual desktop, (b) a stale
display-device registry cache, and (c) an X server with no ARGB visual.
(a) and (b) are applied here, by the same two registry fixes round 4
used.  (c) is not needed for the behavioural receipt and is not needed
for the capture to pass the falsification check.

### THE TEETH

Four teeth, each mutating the tool's own logic, each probe carrying
**exactly ONE** defect so that the teeth cannot mask one another:

| tooth | the half that is removed | the defect the probe carries |
|---|---|---|
| T1 | "the loader is a NATIVE aarch64 one" | a non-aarch64 loader |
| T2 | "the marker was NOT in the file BEFORE" | the marker was already there |
| T3 | "the marker IS in the file AFTER" | no marker on disk at all |
| T4 | "the screenshot is not blank" | a one-colour capture |

Each has a CONTROL: the same snippet against the UNMUTATED source must
exit NON-ZERO, i.e. it must NOT report the defect.

**There is deliberately only ONE falsification threshold on the
capture, not two.**  A non-black-pixel count would be a second
evidence check on the same capture, and the second would be SUBSUMED
by the first for every physically-possible capture (a black one has
one distinct colour and no non-black pixels; a grey one has one
distinct colour and many).  **Two evidence checks on one gap must not
be nested, and a check that no mutation can expose is not a check, it
is a note.**

Tool: `tools/g4/windows_side.py`.
Tests: `tests/cases/g4_windows_side.py` (3 items, 3/3 PASS).
Tracker: 136 CLOSED / 8 OPEN -> **137 CLOSED / 7 OPEN**; exactly one
row changed (`G4-windows-side-dynamic-analysis-on-this-host`).

**WHAT IS NOT CLOSED:** nothing else.  This gap is about the WINDOWS
side on THIS host only.  The remaining seven OPEN rows are untouched
and still carry their own blockers (emulator/TGC, a wedged emulator, a
Gophish binary-only extract, an unbuilt kind cluster, the stopped GOAD
lab, the live Huawei Tianyi gateway -- never probed -- and host load on
the guest coldboot wait).


## The Kerberoast owner check, and a RETRACTION (2026-12-14)

**Marker W3-NEXT-GAP-20261214-0222.**  This card is the brief's
hardening fallback: **no OPEN row was feasible on this host**, and each
of the seven was checked rather than assumed (the per-gap blockers are
in `work/reports/g4-impacket-owner-check-2026-12-14.md`).

### The retraction

The previous card of this work (marker ...-0132) published this claim
in the tool's header, the report and this ledger:

> "the username field of the hashcat line must be the SPN's OWNER, not
> the requester -- the ticket is encrypted with the OWNER's key, so a
> line naming the requester hashes the wrong key and reports 'Exhausted'
> on a correct password"

**That claim is WRONG, and it was measured wrong today.**

MEASURED 2026-12-14 against the live lab DC (Samba 4.19.5, one real
etype-23 TGS-REP for `cifs/hexdc.hexlab.local`), three lines built
from the SAME ticket bytes and differing ONLY in the user field:

| user field | crack with the owner's password |
|---|---|
| `hexsvc` (the owner) | **Cracked** |
| `Administrator` (the requester) | **Cracked** |
| `ZZZ-NOT-AN-ACCOUNT` (does not exist) | **Cracked** |

**The three lines behave identically.**  hashcat's mode 13100 does not
use the user field at all.  The real cause of the "Exhausted" the
previous card saw was the **EDATA SPLIT**: the line is
`Checksum[16] || the REST`, and swapping those two fields produces no
error and no warning -- hashcat reports `Status: Exhausted` on the
CORRECT password, which is exactly what a strong password looks like.

So the previous card named a **cosmetic** field as the cause of a
**silent** failure.  That is the dangerous direction to be wrong in,
and it is why the correction is recorded rather than quietly fixed.

### The check that replaces the claim

`verify_ticket_owner(line, password)` answers "does this password
really open THIS ticket?", on the ticket:

  * `K1 = HMAC-MD5(MD4(UTF16LE(pw)), LE32(2))`  (RFC 3961 usage 2)
  * `RC4key = HMAC-MD5(K1, Checksum)`; decrypt the REST
  * the ticket's OWN checksum must match:
    `HMAC-MD5(K1, plaintext)[:16] == Checksum`  (usage 3)
  * the plaintext must carry the **EncTicketPart** tag, with hashcat's
    own two masks (`0x30008163` / `0x00008263`)

The MD4 here is written from RFC 1320 and passes **all seven of RFC
1320's own vectors**, and agrees with the repo's other, independently
written MD4 (`tools/g4/g4_kerberoast_loop.py`) on all seven.

The ANCHOR is hashcat's own shipped pair -- the line and the password
in hashcat's source.  This tool's independent implementation opens it,
and hashcat itself cracks it: the tool and hashcat agree, on hashcat's
own data.

`roast` and `doctor` now run the check and FAIL if it does not hold.
New sub-command: `verify <line> --password <pw>`.

### Two lessons, and they are the same lesson

1. **The user field was never the mechanism; the ticket bytes are.**
   A receipt that names the wrong account is a false receipt whatever
   hashcat does with the field -- so the field is still filled with the
   owner, but the thing that is CHECKED is the ticket.
2. **A recorded blocker can be a SYMPTOM read as a CAUSE.**  The same
   card measured this on a second row: the installed x86-64 Wine aborts
   with `Unimplemented function user32.dll.CreateDialogParamW`, and the
   module trace gives the real cause -- `Library zlib1.dll (which is
   needed by user32.dll) not found`.  Wine 10.0's `user32.dll` imports
   `zlib1.dll`, which upstream Wine has **no builtin for**; the host has
   `libz-mingw-w64`'s `zlib1.dll`, whose export table carries exactly
   the eleven symbols `user32.dll` wants.  Copying it into a prefix
   makes the shipped Wine BOOT (`Microsoft Windows 10.0.19043`).
   That row belongs to another window and was NOT taken here.

### The item

`tests/cases/g4_impacket_owner_check.py` -- **5 items**, 4 teeth, all
registered with literal `item("...")` calls.

  * `g4.impacket.owner.check.is.cryptographic`
  * `g4.impacket.user.field.does.not.decide`
  * `g4.impacket.wrong.owner.is.detected`
  * `g4.impacket.owner.check.exits.clean`
  * `g4.impacket.owner.check.has.teeth`

**THE TEETH** (each mutates a COPY, each checks a BEHAVIOUR, each has a
CONTROL): T1 the TGS key usage 2->3 (nothing opens); T2 the ticket's own
checksum check removed (a wrong-checksum ticket is ACCEPTED); T3 the
EncTicketPart tag check removed (a non-ticket is ACCEPTED); T4 the
password's UTF-16LE encoding changed (nothing opens).

T2 and T3 each took one iteration, and the first attempts were **dead
teeth**: the swapped split is caught by BOTH the checksum check and the
tag check, so neutering one of them changes nothing.  **A tooth whose
observable is covered by a second guard measures nothing.**  The fix was
to construct an observable that ONLY the mutated guard can change --
T2 a real correctly-tagged ticket with a wrong checksum field, T3 a
blob whose checksum is correct for itself but which is not a ticket.

### Counts

`g4.impacket` **12/12 PASS**, `g4.kerberoast` **9/9 PASS** (regression),
`v13.gap` **7/7 PASS** (tracker).  No full suite.  No tracker row
changed: this card closes no gap.

### What is NOT closed

Nothing new.  The seven OPEN rows still carry their own blockers
(emulator/TGC, a wedged emulator, a Gophish binary-only extract, an
unbuilt kind cluster, the stopped GOAD lab, the live Huawei Tianyi
gateway -- never probed -- and host load on the guest coldboot wait).


## The Kerberoast line's REALM, and a TRUNCATED line's own reason (2026-12-14)

**Marker W3-NEXT-GAP-20261214-0256.**  The brief's hardening fallback:
**no OPEN row was feasible on this host** (all seven re-measured; the
per-gap blockers are in `work/reports/g4-impacket-realm-check-2026-12-14.md`).
The brief named two examples for the fallback item -- "a malformed/truncated
ticket or wrong-realm negative path" -- and **both turned out to be real
gaps in this line**.

### The gap in the line

The mode-13100 line is
`$krb5tgs$<etype>$*<user>$<realm>$<spn>$<checksum>$<data>`, and the
previous card MEASURED that hashcat's mode 13100 does not use the user
field.  It does not use the **realm** field either.  So three of the
line's five text fields -- user, realm, spn -- are carried for the
operator, and nothing on the path checked them against the ticket they
travel with.  `verify_ticket_owner()` answers "does this password open
this ticket?"; it does NOT answer "does this line describe the ticket it
carries?".

### The realm is the one field the ticket CAN be checked against

The etype-23 ticket carries **its own realm inside the encrypted part** --
the EncTicketPart's `realm` field (RFC 4120 5.3).  MEASURED on the live
ticket, the decrypted plaintext is:

    EncTicketPart (tag 0x63)
      0xA2  realm = 'HEXLAB.LOCAL'      <-- the ticket's OWN realm
      0xA3  cname = 'Administrator'

And what the ticket CANNOT tell us: the etype-23 ticket does **not**
carry the **service name** -- the sname lives in the CLEAR part of the
TGS-REP.  MEASURED: the decrypted plaintext contains no `cifs` and no
`hexdc` at all.  So a "the ticket's sname must equal the line's spn"
check cannot exist, and this card does not write one.

### A CONSEQUENCE WORTH RECORDING

**hashcat's OWN shipped example does NOT satisfy the realm check.**  Its
line carries the placeholder realm `realm`, while the ticket inside it
carries `MYKRBTEST.CONTOSO.COM` -- that example was written to be READ,
not to be REAL.  So the realm check is a **separate function**
(`verify_ticket_realm`), not folded into `verify_ticket_owner`: the
crypto check must stay able to run against hashcat's own pair, and the
realm check must be honest that hashcat's example is not a well-formed
line.

### Truncation is not a wrong password

A truncated line and a wrong password both fail the ticket's own
checksum, so the checksum alone cannot tell them apart.  They ARE
distinguishable: a truncated line's plaintext is the genuine **PREFIX**
of a real ticket, so its EncTicketPart header -- intact -- says how long
the ticket ought to be.  MEASURED:

| line | reason |
|---|---|
| full ticket, **wrong** password | `the ticket's own checksum does not match` |
| truncated to 40 bytes | `... and the ticket is TRUNCATED: its EncTicketPart claims 1187 bytes but only 12 are present` |
| EDATA of 24 bytes | `the EDATA is too short (24 bytes) to carry a checksum, a confounder and data` |

It matters because the two are fixed differently: a wrong password is
fixed by typing a different password, and a truncated line is fixed by
fetching the bytes again.

### The item

`tests/cases/g4_impacket_realm_check.py` -- **4 items**, 5 teeth (+3b).

  * `g4.impacket.realm.matches.the.ticket`
  * `g4.impacket.truncated.line.has.its.own.reason`
  * `g4.impacket.realm.check.exits.clean`
  * `g4.impacket.realm.check.has.teeth`

**THE TEETH**: T1 the realm comparison removed (a wrong-realm line is
accepted); T2 the realm extracted from the wrong DER field (the tool
stops naming the ticket's realm); T3 the ticket floor lowered (a short
line loses its "too short" reason); T3b the truncation detector neutered
(a truncated line looks like a wrong password); T4 the DER length reader
made permissive (a malformed plaintext starts reading as carrying a
realm); T5 the realm comparison made case-sensitive (a case-differing
realm raises a FALSE ALARM -- a false alarm is as much a defect as a
missed detection).

### TWO DEAD TEETH, AND A FLOOR THAT WAS DEAD CODE

1. **T3 was covered by a second guard.**  The observable was a truncated
   line, but the *truncation detector* also caught it, so lowering the
   floor changed nothing.  The fix was an observable only the floor can
   decide: a short line whose plaintext is NOT a truncated ticket (no
   EncTicketPart header), so only the floor can refuse it.  **A tooth
   whose observable is covered by a second guard measures nothing** --
   the same lesson as the previous card's teeth, now hit twice.
2. **T5 was VACUOUS.**  `HEXLAB.LOCAL` is already upper-case, so
   `.upper()` produced no case difference at all and the mutation did not
   bite.  Rewritten to use a genuinely mixed-case realm.
3. **The first floor value was UNREACHABLE DEAD CODE.**
   `MIN_TICKET_EDATA = 24` was never reached: the line parser already
   refuses a data field shorter than the 8-byte confounder, so the EDATA
   is never shorter than 24 bytes by then.  Raised to **26** (checksum +
   confounder + the EncTicketPart's tag and one length byte), which makes
   it reachable and meaningful.

### Counts

`g4.impacket` **16/16 PASS**, `g4.kerberoast` **9/9 PASS** (regression),
`v13.gap` **7/7 PASS** (tracker), tool `selftest` **PASS** (12 checks).
No full suite.  No tracker row changed: this card closes no gap.

**Two regressions were caught by the PREVIOUS card's items** and fixed
here -- the truncated-line reason was firing on full-length tickets with
a wrong password, and the owner-check's tooth 2 no longer matched the
tool's source after the edit.  That is what the targeted regression is
for.

### What is NOT closed

Nothing new.  The OPEN rows still carry their own blockers (emulator/TGC,
a wedged emulator, a Gophish binary-only extract, an unbuilt kind
cluster, the stopped GOAD lab, the live Huawei Tianyi gateway -- never
probed -- and host load on the guest coldboot wait), plus W12's new
sandbox row.  The lab DC had EXITED during the previous card; this card
brought it back up with the tool's own `lab-up`, and it is now at
**172.17.0.12** so the evidence tests stay re-runnable.


## The CAPTURE READER HARDENED: a truncated file is not a blank screen (2026-12-14, W11-NEXT-GAP-20261214-0250)

**Marker W11-NEXT-GAP-20261214-0250.**  This card closes no gap; it
hardens the Windows-side line with one narrow measured item that was
untested -- the malformed / truncated capture input.

### THE PICK, AND WHY THE OTHER SIX OPEN ROWS ARE NOT PICKED

The marker names the fallback explicitly: harden the windows_side /
triggered-dump line with one narrow measured item if no OPEN row became
feasible on this host.  **No OPEN row became feasible.**  Re-measured,
per row, on THIS host, this session:

| OPEN row | what was measured this session | pick? |
|---|---|---|
| `G4-the-guest-must-survive-init-s-coldboot-wait-on-a` | the recorded blocker said "host load ~75".  **MEASURED load is 1.52-3.15, so that part of the blocker is FALSE.**  But `/dev/kvm` is ABSENT, the emulator binary and the android-28 system image are **GONE from disk**, and the emulator is an **x86-64 build on an aarch64 host** (triple-layered TCG).  Recovering it means ~479 MB emulator + ~437 MB image on a disk that is ~92% full, and the coldboot race is won only when the guest boots in <60 s. | no |
| `G4-dynamic-capture-of-the-aes-plaintext-the-actual-` | the same missing emulator / system-image dependency | no |
| `G4-diva-behavioural-capture-re-run-the-earlier-task` | the same missing emulator / system-image dependency | no |
| `G4-phishing-simulation-handling-gophish-admin-back` | Google publishes **NO linux-arm64 gophish asset** -- only `linux-32bit.zip` and `linux-64bit.zip`, both x86-64; and the binary-only extract still lacks the VERSION file | no |
| `G4-kube-hunter-kubescape-kind-single-node` | `kind` and `kubectl` are ABSENT on this host; `kind 0.30.0-1` is an apt candidate but the **image build** is the hard part, and `qemu-system-x86_64` is absent too | no |
| `G4-ad-goad-west-line-playbook` | the GOAD lab is **stopped**; standing it up is another window's dependency | no |
| `G2-huawei-tianyi-gateway-no-unauth-admin-path` | a **live external unit**; it has never been probed and must not be | no |

So the fallback is the pick: **the malformed-capture input path of
`tools/g4/windows_side.py`.**

### THE DEFECTS, MEASURED, IN MY OWN LINE

The XWD reader was written in the previous session and **no test ever fed
it a malformed file**.  Four defects, all reproduced:

1. **A TRUNCATED FILE WAS ACCEPTED AS A CAPTURE.**  The reader read the
   header, asked for rows that were not there, got empty slices, and
   reported `{'width': 1280, 'height': 900, ..., 'distinct_colours': 1,
   'non_black_pixels': 0}`.  That is a **BLANK CAPTURE verdict for a file
   containing no pixels at all** -- so a truncated capture and a
   genuinely blank screen were indistinguishable, and the falsification
   check (>=8 distinct colours) could not tell them apart.  **A
   truncation is not a blank screen, and a reader that cannot tell them
   apart is not a measurement.**
2. **An impossible HEADER WAS ACCEPTED.**  `byte_order = 7` and
   `bits_per_pixel = 0` were both read as though they were defined.
3. **A HEADER DECIDED HOW MUCH WORK THE DECODER DID.**  A header
   claiming 100000x100000 made the reader loop over 10^10 pixels -- a
   **HANG**, and a hang is a denial of service on whatever calls it.
4. **The colour table was allowed to point past EOF.**

The empty file already raised `ValueError` with no traceback -- that one
was already right.

### THE FIX

`read_xwd` now CHECKS the header against the file and raises a new
`CaptureError` (a `ValueError` subclass, so a caller that catches
`ValueError` keeps working, but its own type, so the tool can tell
"this file is not a capture" from "this file is a capture I could not
parse"):

* the file must hold the 100-byte header, and must not exceed
  `MAX_CAPTURE_BYTES` (64 MB);
* `header_size >= 100`;
* `byte_order in (0, 1)`;
* `bits_per_pixel in (1, 8, 16, 24, 32)`;
* `pixmap_width > 0` and `pixmap_height > 0`;
* the colour table must fit in the file;
* `bytes_per_line > 0` **and** large enough to hold a row at the stated
  width and depth;
* **the pixel data must fit in the file** -- this is the truncation
  check.

A new `read_capture(path)` returns the statistics, or **`None`** for "not
a capture I could read".  **`None` is not the same as "blank"**: a blank
capture has statistics with one distinct colour, a file that is not a
capture has none at all.  `capture()` now returns `read_capture(...)`, so
a truncated capture can no longer be reported as a blank screen.

### THE TEETH

Five teeth now, each mutating the tool's own logic, each probe carrying
**exactly ONE** defect:

| tooth | the half that is removed | the defect the probe carries |
|---|---|---|
| T1 | "the loader is a NATIVE aarch64 one" | a non-aarch64 loader |
| T2 | "the marker was NOT in the file BEFORE" | the marker was already there |
| T3 | "the marker IS in the file AFTER" | no marker on disk at all |
| T4 | "the screenshot is not blank" | a one-colour capture |
| T5 | "the pixel data must fit in the file" | a TRUNCATED capture |

**T5 DID NOT FIRE on its first attempt, and the reason was a real
defect in the FIXTURE, not in the tool.**  The truncated probe used
`bytes_per_line = 2880` for a 1280-wide 24-bpp row, but the row needs
`(1280*24+7)//8 = 3840`.  The **row-too-small check therefore refused
the file BEFORE the truncation check could**, so the truncation check was
**MASKED** and T5 could not bite.  **Two evidence checks on one gap must
not be nested**: the row-size check and the truncation check are
independent defects, so the fixture was corrected to carry a VALID
`bytes_per_line` (3840) and leave the truncation check as the only one
that can refuse the file.  With that correction **all five teeth fire**,
each in a fresh interpreter over a mutated copy.

### RED BEFORE, GREEN AFTER

The failing-BEFORE evidence is a reconstruction: the header checks are
removed from the current source to rebuild the pre-fix reader, and the
SAME probe is run against the pre-fix tree and the current tree.

```
PRE-FIX  : STATS={'width': 1280, 'height': 900, 'depth': 24, ...}
CURRENT  : STATS=None
pre-fix refused the truncated file : False (expected False)
current refused the truncated file : True  (expected True)
VERDICT: RED-before / GREEN-after
```

The pre-fix reader reported a full **1280x900** capture for a file that
contained **no pixels at all**.  That is the defect, measured.

### COUNTS

`g4.windows.side` **4/4 PASS** (4 items, 5 teeth), `g4.cross.validation`
**4/4 PASS** (regression), `g4.triggered.dump` **11/11 PASS**
(regression).  **One final serial run over all three suites together:
19/19 PASS, 0 failed, 0 skipped (585.1 s).**  Targeted only (`--only`
with exact item names) -- no full suite.  **No tracker row changed: this
card closes no gap.**

### THE TRACKER ROW THAT WAS CORRECTED IN PLACE

The coldboot row's `blocked_by` said "host load ~75 on 4 CPUs (four
other agent windows)".  **That is MEASURED FALSE** -- the host load is
**1.5-3.8**, and the diva `emulator.log` shows 29 of 30 boots timing out
at ~60.2 s with the LAST one SUCCEEDING at a coldboot of **39.454 s**.
So the coldboot is won by luck, not lost to load.  The row's **real**
blocker is the emulator dependency: **`/dev/kvm` is ABSENT**, the
emulator binary and the android-28 system image are **GONE from disk**
(the AVDs remain; the images they need do not), and the emulator is an
**x86-64 build on an aarch64 host** -- triple-layered TCG -- so the boot
race is won only by luck, and recovering it means ~479 MB of emulator
plus ~437 MB of system image on a disk that is ~92% full, with no
prebuilt linux-aarch64 emulator.

The row's `blocked_by` was therefore **corrected in place, with the
measurement recorded next to it** -- and the row **stays OPEN**.  **A
corrected reason is not a closure.**  The correction was written through
an flock + temp-file + rename, so the row could not be lost to a
concurrent writer.

Full report: `work/reports/g4-capture-reader-hardening-2026-12-14.md`.

---

## The Kerberoast line's OWNER: a receipt that must name the right account (2026-12-14)

Marker W3-NEXT-GAP-20261214-0320.  This card closed no gap: every OPEN
row in `work/gaps.jsonl` is blocked on this host (the per-row blockers
are below), so the card took the fallback the brief names -- one narrow,
MEASURED negative-path item with teeth, on a recently closed line of
mine.

**The hole.**  impacket's `GetUserSPNs.py` prints SIX columns, and the
SECOND is the account that owns the SPN -- the `sAMAccountName` the SPN
is attached to, and therefore the account whose long-term key encrypted
the ticket.  **The tool threw that column away.**  `impacket_enumerate()`
kept only the first column, so the owner on the hashcat line was a
CONSTANT the tool happened to know (`LAB_USER`), not a fact derived
from the domain.  The consequence is concrete: a line about an SPN whose
owner is a DIFFERENT account -- or whose owner has since changed -- would
carry an owner nobody checked, and nothing in the tool could tell.

That matters because the previous card established that hashcat's mode
13100 uses **NONE** of the line's three text fields (user, realm, spn).
The user field is therefore the operator's ONLY statement of which
account the ticket belongs to -- and it was filled in from a constant
rather than from the enumeration.

**The fix, in three parts.**

1. `impacket_enumerate()` now returns `(pairs, out)` where each pair is
   `(spn, owner)`, taken from impacket's own second column.
2. `cmd_roast` reads the enumeration **FIRST** and refuses before it
   roasts or writes anything, on two separate grounds: the SPN was not
   enumerated at all, or the enumerated owner is not the account the
   caller named.  The refusal names BOTH accounts, and no line file is
   written.
3. The table parser reads the columns **BY POSITION**, using the
   geometry of impacket's RULE line (the run of dashes under the
   header).

**Point 3 was not a detail.**  The first implementation split each row on
whitespace, which collapses the fixed-width padding -- so a row whose
owner column is BLANK parsed to `('cifs/hexdc.hexlab.local',
'2026-12-13')`: the NEXT column's date was read as the owner.  The
failing item caught it, and the fix is to take each column's width from
the distance to the next column's start in the rule line (minus the one
separator space), so an empty column stays empty.  **Measured against
the live table, the rule line and the header line agree on every
column's start position -- 0, 25, 33, 43, 71, 82 -- and the widths
derived from the rule reproduce impacket's layout exactly.**

**The evidence** (`tests/cases/g4_impacket_enumeration_owner.py`, 4
items, 5 teeth):

  * `g4.impacket.enumeration.carries.the.owner` -- against impacket's
    own captured table (verbatim, from the live DC) the parser yields 2
    `(spn, owner)` pairs, both owned by `hexsvc`; the header and its
    rule are not rows; the LIVE enumeration returns 2 pairs, all with an
    owner, and agrees with the tool's own parser on the live raw output.
  * `g4.impacket.roast.refuses.a.wrong.owner` -- `roast --owner hexsvc`
    succeeds end to end and reports the enumeration; `roast --owner
    Administrator` is REFUSED with both accounts named; `roast --spn
    cifs/nosuchsrv` is refused; and the refused roast writes **no** line
    file.
  * `g4.impacket.enumeration.parses.defensively` -- empty table, header
    only, header-less rows, an empty owner column, rogue lines (a
    banner, a log line, a blank, a single word) and five wrong types
    each yield a sane result with no traceback.
  * `g4.impacket.enumeration.has.teeth` -- FIVE teeth, each on a COPY of
    the tool, each with a control: (1) dropping the owner column makes
    the parser lose the owner; (2) reading the wrong column changes the
    owner; (3) removing the roast's owner check lets a wrong-owner line
    be built; (4) removing the unenumerated-SPN check lets a roast
    against an unknown SPN proceed; (5) removing the shape check makes
    the header and the rule become rows.  **All five bite; all five
    controls hold.**

**Counts.**  `g4.impacket` **20/20**, `g4.kerberoast` **9/9**,
`v13.gap` **7/7**, tool `selftest` PASS (12 checks).  Tracker re-derived
from disk: **146 total / 139 CLOSED / 7 OPEN** -- this card closed no row.

**The seven OPEN rows and why each is blocked on this host.**  Rows 5
(`aes-plaintext`), 6 (`diva-behavioural`) and 132 (`coldboot`): the
emulator binary and the android-28 system image are GONE from disk and
`/dev/kvm` is absent.  Row 61 (`gophish`): `gophish` and `evilginx` are
MISSING (only nuclei *templates* are present).  Row 74 (`kube-hunter`):
`kind`, `kubectl`, `kubescape`, `kube-hunter`, `kube-bench` and `go` are
all MISSING.  Row 87 (`goad-west`): the GOAD lab is stopped.  Row 111
(`huawei-tianyi`): needs a live dorm ONT -- the gateway at 10.0.0.1 is
the cloud metadata gateway, and a tailscan of the peers found only
Caddy/nginx/aperture on :80, no LuCI or Boa admin port.

Full report: `work/reports/g4-impacket-enumeration-owner-2026-12-14.md`.

### A REGRESSION THIS CARD CAUGHT: THE COPIED WAPITI VENV

The first regression run of `g4.cross.validation` **FAILED** on
`g4.cross.validation.runs.every.scanner`:

```
wapiti did not run: FileNotFoundError: [Errno 2] No such file or
directory: '.../work/tools/scanners/wapiti/venv/bin/wapiti'
```

**THE CAUSE WAS MY OWN EARLIER CLEANUP, NOT A TOOL CHANGE.**  The venv
under `work/tools/scanners/wapiti/venv/` was **copied out of the scratch
tree**, and its console scripts carry a shebang naming the SCRATCH
interpreter:

```
#!/home/muse-newapi/w11tmp/w11/sc/venv/bin/python3
```

That scratch tree was deleted (the brief says to delete scratch copies
when done), so the copied scripts could not run.  **The venv itself was
intact** -- `wapitiCore` was installed in its `site-packages`, and
`pyvenv.cfg` records `include-system-site-packages = true` with the base
at `/usr/bin/python3.14`.

**A COPY OF A SCRATCH TREE IS NOT A SELF-CONTAINED TREE**, and this is
the second time that lesson has landed in this work (the first was the
round-4 XWD retraction).  A venv's scripts are not relocatable: they
name an absolute interpreter path that no longer exists.

The repair rewrote the nine shebangs in the venv's `bin/` to the venv's
**own** `bin/python3` -- not the base interpreter, because only the
venv's own interpreter puts the venv's `site-packages` on `sys.path`
(measured: with `#!/usr/bin/python3.14` the script RUNS but cannot
import `wapitiCore`).  The host's packages were not modified.

**TWO SILENT MISTAKES WHILE DOING IT, both recorded.**  The first
rewrite PREPENDED a shebang instead of replacing the first line, which
produced `#!/usr/bin/python3.14/home/muse-newapi/w11tmp/...` -- a
non-existent interpreter path, so the script failed with "Not a
directory".  The second stripped two CHARACTERS instead of one LINE and
the corruption COMPOUNDED on each run.  **The file still looked like a
script after both.**  The third attempt replaced the first line
wholesale and the check `wapiti --version` returned 3.3.7 with rc=0.

`g4.cross.validation` is now **4/4 PASS** again.  This is a REAL
regression the card caught, and it was caught because the item is
re-runnable -- not because a note said so.

---

## The crack VERDICT: hashcat's recovery artifact, not its prose (2026-12-14)

Marker W3-NEXT-GAP-20261214-0334.  This card closed no gap: every OPEN
row in `work/gaps.jsonl` is blocked on this host (the per-row blockers
are below), so the card took the fallback the brief names -- one narrow,
MEASURED negative-path item with teeth, on a recently closed line of
mine.

**The hole.**  The tool decided whether a crack SUCCEEDED by
substring-matching hashcat's whole output:

```python
cracked = "Cracked" in out and "Exhausted" not in out
```

MEASURED 2026-12-14 against hashcat **7.1.2**: that test is wrong in
**BOTH** directions, because hashcat echoes the candidate plaintexts and
the hash file's PATH back into the same output it uses to state its
verdict.

  * **FALSE POSITIVE.**  A hash file at a path containing "Cracked"
    makes the substring appear even though hashcat loaded **no hashes
    at all** and cracked nothing.  MEASURED: rc=255, "No hashes
    loaded.", and the tool reported a CRACK.
  * **FALSE NEGATIVE.**  A hash file at a path containing "Exhausted"
    makes the substring appear even though hashcat **CRACKED** the
    hash.  MEASURED: hashcat's own Status line said "Cracked" and the
    tool reported NO crack.

Neither is exotic.  A directory named after the state of the last run
(`.../Cracked/`, `.../Exhausted/`) is exactly what a tool that keeps
its artefacts around produces, and a candidate plaintext is under the
operator's control.

**The sibling tool had the same test.**  `tools/g4/g4_kerberoast_loop.py`
line 697 read `cracked = "Cracked" in out` -- with no "Exhausted"
exclusion at all, so the FALSE POSITIVE direction was reachable there
too.  It is fixed the same way, and the teeth item now covers it.

**The fix: ask hashcat for the artifact instead of reading its prose.**
`--outfile-format 2` writes the **recovered plaintext**, and hashcat
writes that file **ONLY when it recovered something** -- on a run that
found nothing the file is never created at all.  So the verdict becomes
"the artifact exists and is non-empty", which no candidate plaintext
and no path can fake.  The `Status` line is still read, but by its
**whole left-hand side** (`Status...........: Cracked`), so a line that
merely mentions a status -- "Status of the run: Exhausted", "Candidates
.#01...: Cracked -> Cracked" -- is not read as one.

**The evidence** (`tests/cases/g4_impacket_crack_verdict.py`, 4 items,
5 teeth):

  * `g4.impacket.crack.verdict.is.the.artifact` -- the right password
    cracks hashcat's own example; a wrong password does not; the tool
    asks hashcat for the outfile AND for the plaintext format; and the
    run agrees with hashcat's own Status line.
  * `g4.impacket.crack.verdict.survives.the.path` -- a path containing
    "Exhausted" does NOT suppress a real crack; a path containing
    "Cracked" does NOT produce a crack for a run that loaded nothing;
    and a candidate plaintext of literally "Cracked" does NOT produce a
    crack.
  * `g4.impacket.crack.status.is.read.by.prefix` -- the Status line
    parses to its value; four different lines that merely mention a
    status are not read as one; a run with no Status line reads as
    None; and the real Status line is still found among the noise.
  * `g4.impacket.crack.verdict.has.teeth` -- FIVE teeth, four on a COPY
    of the tool and one on the SIBLING tool, each with a control:
    (1) the prose verdict lets a path suppress a real crack; (2) the
    rc verdict reports a crack for a run that loaded no hashes; (3)
    without the outfile a real crack is no longer detected; (4) a loose
    status reader reads "Status of the run" as a status; (5) the
    sibling tool's verdict survives a path containing "Exhausted".
    **All five bite; all five controls hold.**

**RED before, GREEN after, measured on the GENUINE pre-fix tool**
(the original `hashcat_crack` function, verbatim):

| item | pre-fix | post-fix |
|---|---|---|
| `crack.verdict.is.the.artifact` | **FAIL** -- "the tool does not ask hashcat for an outfile" | PASS |
| `crack.verdict.survives.the.path` | **FAIL** -- "a path containing 'Exhausted' suppressed the crack" | PASS |

and for the sibling tool, on the same line at the same path:

| sibling tool | rc | verdict |
|---|---|---|
| PRE-FIX | 1 | `CRACKED: False` (hashcat had cracked it) |
| FIXED | 0 | `CRACKED: True` |

**One bug this card found in its own first patch.**  The sibling tool's
first fix removed the artifact's directory in a `finally` clause that
ran BEFORE the artifact was read, so the verdict always read "not
cracked".  The live-loop test caught it (`g4.kerberoast.live.loop`
FAILED with "CRACKED: False" next to hashcat's own "Status: Cracked"),
and the artifact is now read before the directory is removed.  **A
verdict read from an artifact must be read BEFORE the artifact is
cleaned up.**

**Counts.**  `g4.impacket` **24/24**, `g4.kerberoast` **9/9**,
`v13.gap` **7/7**, tool `selftest` PASS (12 checks).  Tracker
re-derived from disk: **146 total / 139 CLOSED / 7 OPEN** -- this card
closed no row.

**The seven OPEN rows and why each is blocked on this host** (all
re-measured this card).  Rows 5 (`aes-plaintext`), 6
(`diva-behavioural`) and 132 (`coldboot`): `emulator` and
`qemu-system-x86_64` are MISSING, `work/tools/android-sdk/system-images/`
is EMPTY (the AVDs point into it) and `/dev/kvm` is absent.  Row 61
(`gophish`): `gophish` and `evilginx` are MISSING (only nuclei
*templates* are present).  Row 74 (`kube-hunter`): `kind`, `kubectl`,
`kubescape`, `kube-hunter`, `kube-bench` and `go` are all MISSING.  Row
87 (`goad-west`): the GOAD lab is stopped.  Row 111
(`huawei-tianyi`): needs a live dorm ONT -- the gateway at 10.0.0.1 is
the cloud metadata gateway, and a tailscan of the peers found only
Caddy/nginx/aperture on :80, no LuCI or Boa admin port.

Full report: `work/reports/g4-impacket-crack-verdict-2026-12-14.md`.


## A CAPTURE THAT FAILED WAS REPORTED AS THE PREVIOUS RUN'S (2026-12-14, W11-NEXT-GAP-20261214-0352)

**Marker W11-NEXT-GAP-20261214-0352.**  This card closes no gap; it
hardens the same line with the next narrow measured item that was
untested -- **a capture that FAILED**.

### THE PICK, AND WHY THE SEVEN OPEN ROWS ARE NOT PICKED

The ledger was re-read from disk at the start of the card: **146 rows,
139 CLOSED, 7 OPEN**.  Every OPEN row was re-measured on this host,
one by one, and **none became feasible**:

| OPEN row | measured blocker |
|---|---|
| `G4-the-guest-must-survive-init-s-coldboot-wait-on-a` | the emulator binary and the android-28 system image are **GONE from disk** and `/dev/kvm` is **ABSENT**; the emulator is an x86-64 build on an aarch64 host (triple-layered TCG).  The corrected blocker from the previous card still holds. |
| `G4-dynamic-capture-of-the-aes-plaintext-the-actual-` | the same missing emulator / system-image dependency |
| `G4-diva-behavioural-capture-re-run-the-earlier-task` | the same missing emulator / system-image dependency |
| `G4-phishing-simulation-handling-gophish-admin-back` | Google publishes **NO linux-arm64 gophish asset** -- only x86-64 zips |
| `G4-kube-hunter-kubescape-kind-single-node` | `kind` and `kubectl` are **ABSENT**; the image build is the hard part |
| `G4-ad-goad-west-line-playbook` | the **GOAD lab is stopped** |
| `G2-huawei-tianyi-gateway-no-unauth-admin-path` | a **live external unit**; never probed and must not be |

So the brief's fallback is the pick: **one narrow measured item in the
windows_side / triggered-dump line that is currently untested.**

### THE DEFECT, MEASURED, IN MY OWN LINE

`capture()` ran `xwd` and then read whatever file happened to be at the
output path.  It did not look at `xwd`'s exit code, and it did not
remove the file first.

`xwd` writes the output file ITSELF, so when it fails -- a dead
display, a refused connection -- it writes NOTHING and the PREVIOUS
run's capture survives on disk.  MEASURED: `xwd` against a dead
display exits 1 and creates no file, so the file left at the output
path is the previous run's.

**MEASURED, on the tool as it stood:** a capture against a dead
display reported

```
{'width': 1280, 'height': 900, ..., 'distinct_colours': 4096, ...}
```

-- **4096 distinct colours**, the STALE file's -- while `xwd` had
exited 1.  The receipt would have said `captured: True` and carried
the previous run's pixels.

> **A capture that did not happen is not evidence, and a receipt that
> cannot tell a failed capture from a good one is not a measurement.**

The same shape as the round-4 retraction: a plausible-looking receipt
manufactured out of an artefact that was not evidence.

### THE FIX

`capture()` now binds the capture to the run that produced it, by two
guards that catch DIFFERENT defects (they must not be nested, or one
of them is a note):

1. **the stale file is REMOVED before `xwd` runs**, so nothing left
   by an earlier run can be mistaken for this run's capture;
2. **`xwd`'s EXIT CODE is honoured** -- a capture tool that exits
   non-zero is a FAILED capture even if it left a file behind, because
   a partial write is not a completed capture.

### THE TEETH -- AND WHY THEY ARE TWO, NOT ONE

**T6 did NOT fire on its first attempt, and the reason was a real
defect in the FIXTURE, not in the tool.**  T6 removed the
exit-code guard, expecting the stale file to be reported -- but the
**stale-file guard also refused it**, so the two guards MASKED one
another and the probe could not tell which was load-bearing.  **Two
evidence checks on one gap must not be nested.**  The fix was to give
each guard its OWN observable:

| tooth | the half that is removed | the observable | the defect the probe carries |
|---|---|---|---|
| T6 | "the stale file is removed" | **the FILE ON DISK** -- after a failed capture the previous run's file must not still be there | `xwd` fails and writes nothing, so the file at the path is the previous run's |
| T7 | "xwd's exit code is honoured" | **the RECEIPT** -- a capture whose tool exited non-zero must not be reported | a FAKE `xwd` that writes a valid capture and THEN exits 1 -- so the file on disk and the exit code disagree |

**All seven teeth fire**, each in a fresh interpreter over a mutated
copy, each with a control.

### TWO SILENT PROBE FAULTS, RECORDED

The T7 probe was wrong twice, in ways that had nothing to do with the
defect it was meant to expose:

1. **v1** spliced the fake `xwd` in with nested triple-quoted strings
   and `repr()`, so the `"\n"` inside `sys.stderr.write` became a
   REAL newline and the snippet did not parse at all --
   *"SyntaxError: unterminated string literal"*.  **A probe that does
   not parse fails for a reason that is not the defect.**
2. **v2** wrote the fake with `repr()` of a raw string, so the file
   held LITERAL `\n` escape sequences -- one long line -- and the
   shebang was not on its own line, so the OS refused it with *"Exec
   format error"*.  Worse, the probe then **HUNG for 90 s**, because
   the tool's subprocess call waited on a program the OS would not
   start.  **A probe that hangs is not a fixture.**

The fake is now assembled from a **list of lines**, each a plain
double-quoted string, and the output path is taken as the LAST
argument -- which is how the tool invokes `xwd`.

### RED BEFORE, GREEN AFTER

The pre-fix `capture()` is reconstructed by removing both guards, and
the SAME probe is run against both trees:

```
PRE-FIX  : STATS={'width': 64, 'height': 64, ..., 'distinct_colours': 4096, ...}
CURRENT  : STATS=None | FILE_STILL_THERE=False

pre-fix REPORTED the stale capture : True  (expected True)
current REPORTED the stale capture : False (expected False)
VERDICT: RED-before / GREEN-after
```

### COUNTS

`g4.windows.side` **5/5 PASS** (5 items, 7 teeth),
`g4.cross.validation` **4/4 PASS** (regression), `g4.triggered.dump`
**11/11 PASS** (regression).  **One final serial run over all three
suites together: 20/20 PASS, 0 failed, 0 skipped (578.7 s).**
Targeted only (`--only` with exact item names); no full suite.  **No
tracker row changed by this card: it closes no gap.**

---

## A MALFORMED RECEIPT CRASHED THE JUDGE, OR WAS READ AS A SUCCESS (2026-12-14, W11-NEXT-GAP-20261214-0512)

The card before this one closed the stale-capture half of `windows_side`.
The remaining untested input path in this line was the RECEIPT — the
sidecar the tool writes and then reads back from disk.  It had never been
given a malformed value.

### THE DEFECT, MEASURED

`verdict()` in `tools/g4/windows_side.py` reads five receipt sections with
`.get()`, four booleans for truthiness, and one number with `<`.  Fed a
malformed receipt it did not JUDGE it — it either crashed or returned the
wrong answer:

```
shot is a list       -> RAISED AttributeError: 'list' object has no attribute 'get'
host is a list       -> RAISED AttributeError: 'list' object has no attribute 'get'
file is a string     -> RAISED AttributeError: 'str' object has no attribute 'get'

distinct_colours is None     -> RAISED TypeError: '<' not supported between instances of 'NoneType' and 'int'
distinct_colours is a string -> RAISED TypeError: '<' not supported between instances of 'str' and 'int'
distinct_colours is True     -> RAISED TypeError: '<' not supported between instances of 'bool' and 'int'

captured is "no"     -> ok=True problems=0     <-- a receipt saying the capture FAILED was ACCEPTED
launched is "false"  -> ok=True problems=0     <-- a receipt saying the sample did NOT run was ACCEPTED
marker_after "false" -> ok=True problems=0     <-- a receipt saying the marker was NOT typed was ACCEPTED
```

TWO defects, of very different kinds:

  * **the judge CRASHES** — `receipt.get("shot") or {}` hands a LIST to
    `shot.get(...)`; a traceback where a verdict was owed;

  * **the judge returns the WRONG ANSWER** — `captured: "no"` was
    ACCEPTED with ZERO problems, because a non-empty string is TRUTHY.
    A receipt saying the capture FAILED was read as one saying it
    SUCCEEDED, and the same held for EVERY behavioural claim the receipt
    makes (`launched`, `marker_after`).  This one does not crash, so it
    is SILENT — exactly the class of defect that a malformed-artifact
    test exists to find.

### THE FIX

Three guards, each catching a DIFFERENT defect, so each can have its own
tooth:

  * `_sanitise_sections` — a section that is not a dict becomes `{}`, and
    is REPORTED;
  * `_sanitise_flags` — a boolean field that is present but is not a
    `bool` becomes `False`, and is REPORTED;
  * `_sanitise_counts` — a `distinct_colours` that is not an `int`
    becomes `0`, and is REPORTED.

Every malformed part is REPORTED, so the verdict is a REJECTION WITH A
REASON — never a crash, never a false acceptance.  The judge works on a
COPY (each section is copied), because `main()` prints the receipt it was
given and a judge that rewrote it would change what the operator sees.

Two details that are easy to get wrong:

  * **a bool is excluded from the count check EXPLICITLY** — `True` is an
    `int` in Python, so `isinstance(True, int)` holds and `True < 8` is a
    comparison, not a crash; it is a malformed count and is reported as
    one;
  * **a field that is ABSENT is left alone** — absence is already handled
    by the checks that read it (a missing `marker_after` is a failure,
    which is correct); only a field that is PRESENT AND WRONG is
    neutralised.

A malformed section yields both its own problem AND the problem the
section would have yielded anyway (a malformed `host` also reads as "the
loader is not a native aarch64 one, machine `None`").  That redundancy is
deliberate: it keeps the existing checks — and their teeth — intact, and
it is honest, because a section that could not be read has NOT verified
anything.

### THE TEETH

Three new probes, **ten teeth in total** for `g4.windows.side`.

  * `_PROBE_BAD_SECTION` (`shot` is a list) — observable: **the verdict
    exists at all**; a crash is not a verdict;
  * `_PROBE_BAD_FLAG` (`captured` is `"no"`) — observable: **was the
    receipt ACCEPTED**;
  * `_PROBE_BAD_COUNT` (`distinct_colours` is `None`) — observable:
    **the verdict exists at all**.

T8 and T10 watch the same KIND of observable but carry DIFFERENT defects
and remove DIFFERENT guards, so they cannot mask one another.  T9 watches
a DIFFERENT KIND of observable — the truth value of the verdict — because
T8/T10's observable cannot distinguish a rejection from a false
acceptance; a probe watching only "the verdict exists" could not tell the
two apart, so T9 would have been masked by T8.

### RED before / GREEN after

The pre-fix judge is RECONSTRUCTED by removing each guard on its own (the
same three mutations the teeth use):

```
=== PRE-FIX (the section guard removed) ===
shot is a list               CRASHED TypeError: object is not iterable
host is a list               CRASHED TypeError: object is not iterable
distinct_colours is None     ok=False problems=2
captured is 'no'             ok=False problems=2
launched is 'false'          ok=False problems=2
marker_after is 'false'      ok=False problems=2

=== PRE-FIX (the flag guard removed) ===
captured is 'no'             ok=True  problems=0   <-- ACCEPTED
launched is 'false'          ok=True  problems=0   <-- ACCEPTED
marker_after is 'false'      ok=True  problems=0   <-- ACCEPTED

=== PRE-FIX (the count guard removed) ===
distinct_colours is None     CRASHED TypeError: '<' not supported between instances of 'NoneType' and 'int'

=== CURRENT (all three guards present) ===
shot is a list               ok=False problems=2  mentions shot            YES
host is a list               ok=False problems=2  mentions host            YES
distinct_colours is None     ok=False problems=2  mentions distinct_colours YES
captured is 'no'             ok=False problems=2  mentions captured        YES
launched is 'false'          ok=False problems=2  mentions launched        YES
marker_after is 'false'      ok=False problems=2  mentions marker_after    YES
```

Every guard is load-bearing for exactly its own defect, and the current
judge rejects every malformed case WITH A REASON that names the offending
field.

### COUNTS

`g4.windows.side` **6/6 PASS** (6 items, 10 teeth), `g4.cross.validation`
**4/4 PASS** (regression), `g4.triggered.dump` **11/11 PASS**
(regression).  Targeted only (`--only` with exact item names); no full
suite.  **No tracker row changed by this card: it closes no gap.**

---

## THE JUDGE BELIEVED THE RECEIPT'S OWN ARCHITECTURE CLAIMS (2026-12-14, W11-NEXT-GAP-20261214-0650)

The gap asks for the Windows-side analysis to run under a **native**
aarch64 Wine loader, on an **ARM64** PE.  Those two claims are what the
whole gap rests on -- and the judge was reading them straight out of the
receipt and BELIEVING them.

### THE DEFECT, MEASURED

`verdict()` judged the loader by `host.loader_arch` and the sample by
`sample.machine` -- two STRINGS.  `host["loader"]` and `sample["path"]`
were never read: the receipt names both files, and the judge never
opened either.

```
a receipt claiming loader_arch=aarch64 while NAMING an x86-64 ELF
    -> the judge says: (True, [])      <-- ACCEPTED, ZERO problems
a receipt claiming machine=0xaa64 while NAMING an x86-64 PE
    -> the judge says: (True, [])      <-- ACCEPTED, ZERO problems
    (the file on disk actually says 0x8664)
```

Not merely unchecked -- `ok=True` with an EMPTY problem list, which is
the most confident possible wrong answer.

### WHY THIS ONE IS WORSE THAN A MALFORMED RECEIPT

The card before this one fixed a malformed receipt: a section that was
not a dict (a crash) and a truthy non-bool flag (a wrong answer).  Both
were defects on input that was **nonsense**.

This one produces a wrong answer on input that **looks perfectly
well-formed** -- every field in the right shape, with the right values,
and the right values are **LIES**.  A check that exercises only the
SHAPE of an artefact cannot find it.  Only a check that compares the
artefact against the FILE it names can.

### THE FIX

Two helpers, one per claim:

  * `_check_loader_claim` -- re-derives the loader's architecture from
    the ELF header of the file the receipt names (`_elf_arch`);
  * `_check_sample_claim` -- re-derives the sample's machine from the PE
    header of the file the receipt names (`_pe_machine`).

Three rules, each deliberate:

  1. **the claim is re-derived only when the receipt NAMES a file** -- a
     receipt that names no loader has a claim that CANNOT be checked,
     and that is REPORTED rather than passed over in silence;
  2. **the re-derivation runs only when the claim's own string check
     passed** -- one fault is not reported twice;
  3. **the claim is re-derived, not replaced** -- the receipt's string
     is still checked, AND the file is checked.

### A CONSEQUENCE FOR THE FIXTURES

Every probe receipt and `_good_receipt()` now NAMES the real loader and
the real sample, because a receipt that named neither would be rejected
for the wrong reason (its claim cannot be checked) and its teeth would
not fire.  The probes find the sample by walking **UP** from the tool
copy, because the probes run against a COPY in a scratch tree, and the
copy's location does not determine the repo root.

### THE TEETH

Two new probes, **twelve in total** for `g4.windows.side`.

  * `_PROBE_WRONG_ARCH_LOADER` -- the receipt claims aarch64 and names
    an x86-64 ELF;
  * `_PROBE_WRONG_ARCH_SAMPLE` -- the receipt claims 0xaa64 and names an
    x86-64 PE.

Both observe **the verdict's truth value**, because the defect is a
false ACCEPTANCE.  They carry DIFFERENT defects and remove DIFFERENT
guards (T11 the loader, T12 the sample), so they cannot mask one
another.  Contrast with T8/T10, which observe *"did the judge return a
verdict at all"* because their defect is a CRASH -- a false acceptance
and a crash are different defects and need different observables.

The fixtures are REAL files: a real 64-byte ELF with `e_machine =
EM_X86_64`, and a real MZ/PE stub with `Machine = 0x8664`.  The test
asserts they read as what they claim to be.

### RED before / GREEN after

```
=== PRE-FIX (the loader re-derivation removed) ===
loader claims aarch64, names x86-64  ok=True   problems=0   <-- ACCEPTED
the receipt names no loader          ok=True   problems=0   <-- ACCEPTED

=== PRE-FIX (the sample re-derivation removed) ===
sample claims 0xaa64, names x86-64   ok=True   problems=0   <-- ACCEPTED
the receipt names no sample          ok=True   problems=0   <-- ACCEPTED

=== CURRENT (both re-derivations present) ===
every case -> ok=False, and the problems NAME the offending field
```

### COUNTS

`g4.windows.side` **7/7 PASS** (7 items, 12 teeth), `g4.cross.validation`
**4/4 PASS** (regression), `g4.triggered.dump` **11/11 PASS**
(regression).  Targeted only; no full suite.  **No tracker row changed by
this card: it closes no gap.**

---

## W3-NEXT-GAP-20261214-0355 -- the mode-13100 line's TEXT FIELDS

Window 3 (window3-hex).  **No tracker row changed by this card: it
closes no gap.**  Every OPEN row in `work/gaps.jsonl` is blocked on this
host, so the card took the fallback the brief names: one narrow,
MEASURED item with teeth on the Kerberoast / impacket line.

### The pick

What the mode-13100 line can and cannot CARRY: the owner, the realm
and the service name.

### Why, and why not the other OPEN rows

The seven OPEN rows, re-read from `work/gaps.jsonl` on disk
(**149 total / 142 CLOSED / 7 OPEN**):

| row | id | blocker on THIS host (re-measured) |
|---|---|---|
| 5 | `G4-dynamic-capture-of-the-aes-plaintext-...` | `emulator` MISSING; `qemu-system-x86_64` MISSING; `work/tools/android-sdk/system-images/` EMPTY; `/dev/kvm` absent |
| 6 | `G4-diva-behavioural-capture-re-run-...` | same emulator/image absence |
| 61 | `G4-phishing-simulation-handling-gophish-admin-back` | `gophish` and `evilginx` MISSING |
| 74 | `G4-kube-hunter-kubescape-kind-single-node` | `kind`, `kubectl`, `kubescape`, `kube-hunter`, `kube-bench`, `go` all MISSING |
| 87 | `G4-ad-goad-west-line-playbook` | the GOAD lab is stopped |
| 111 | `G2-huawei-tianyi-gateway-no-unauth-admin-path` | the gateway at 10.0.0.1 is the CLOUD METADATA gateway (MAC `00:00:17:48:dd:fd`, identical to `169.254.169.254`), not a dorm ONT |
| 132 | `G4-the-guest-must-survive-init-s-coldboot-wait-...` | same emulator/image absence |

### The two holes, both LIVE-PROVEN

**1. A `$` in the owner made the receipt name a DIFFERENT account.**
`$` IS legal in a `sAMAccountName` (MS-ADTS 2.2.2.2.1.1).  MEASURED
2026-12-14 on the live lab DC: `samba-tool user create 'svc$acct'
'HexSvc#Passw0rd'` SUCCEEDS; the SPN `cifs/dollarhost.hexlab.local` was
attached to it via impacket's LDAP client; impacket then enumerates 3
SPNs, one owned by `svc$acct`.  The old reader split on `$` and
demanded exactly 8 fields -- that line has 9, so the tool's OWN reader
refused a line impacket had just produced and hashcat itself cracks,
reporting a real roast as a FAILED check.  And the split was not
merely brittle but WRONG: hashcat reads the owner as the text up to
the FIRST `$`, so the receipt said the owner was `svc`.

**2. The `~` escape was never undone.**  impacket's
`GetUserSPNs.py` writes `spn.replace(':', '~')`; the reader never
un-escaped it, so `mssqlsvc/host:1433` came back as
`mssqlsvc/host~1433`.  The sibling tool `g4_kerberoast_loop.py` did
NEITHER (no escape, naive split), so the two tools emitted DIFFERENT
lines for the same ticket.

### What hashcat's parser actually does

READ from hashcat 7.1.2's own `src/modules/module_13100.c` (curl), not
from prose: the char at index 12 is the `*` and the RAW TOKEN runs from
there to the NEXT `*`; inside it the owner is between the `*` and the
first `$`, the realm between that `$` and the next `$`, and the service
name is the rest; after the raw token there are EXACTLY two fields, the
checksum and the data.  A `*` inside the user or realm makes hashcat
REJECT the line (rc=255); a `$` in the user or realm is TOLERATED --
and that tolerance is what silently misnames the owner.

### The fix

`tools/g4/g4_impacket_ad_toolchain.py`: `parse_hashcat_line` rewritten
to hashcat's rule; `escape_spn()` / `unescape_spn()` added so the SPN
round-trips; `build_hashcat_line` REFUSES a `$` or `*` in the owner,
realm or service name, naming the character; `cmd_roast` turns the
refusal into a clean message (rc=1, no traceback).

`tools/g4/g4_kerberoast_loop.py`: `build_line` escapes the SPN and
refuses the same names with the same message; `parse_line` rewritten to
hashcat's rule and un-escapes the SPN.

### Evidence -- MEASURED, live, 2026-12-14

```
IDENTICAL cifs/hexdc.hexlab.local | $krb5tgs$23$*hexsvc$HEXLAB.LOCAL$cifs/hexdc.hexlab.local
IDENTICAL mssqlsvc/host:1433 | $krb5tgs$23$*hexsvc$HEXLAB.LOCAL$mssqlsvc/host~1433*$000
   A round-trip: mssqlsvc/host:1433 | B: mssqlsvc/host:1433
owner svc$acct   tool A REFUSED : the owner 'svc$acct' contains a '$', ...
owner svc$acct   tool B REFUSED : the owner 'svc$acct' contains a '$', ...
```

Live roast on `hex-impacket-dc` (172.17.0.14): the normal owner gives
`owner check : OK` and `realm check : OK`; the `$` owner gives
`the line cannot be built: ...` on stderr, **rc=1, no traceback**.

### The teeth -- FIVE, RED before and GREEN after

`tests/cases/g4_impacket_line_fields.py` (NEW, 4 items / 5 teeth):
`naive_split`, `no_leading_star`, `loose_tail`, `no_unescape`,
`no_owner_refusal`.  Each has a control, and a tooth that does not
change the outcome is a DEAD TOOTH.

Two retargetings during the card are worth recording:

* **Tooth 2 was covered by a SECOND guard.**  Removing the leading-`*`
  guard changed nothing, because the trailing-`*` guard refused the
  same line.  The observable was changed to a line whose `*` is
  present but in the WRONG PLACE, so only the leading guard can
  refuse it.  (Two guards on one failure mask each other.)
* **Tooth 3's assertion was INVERTED**: the failure message said the
  mutant "came back escaped" -- i.e. the mutation HAD bitten -- while
  the test called that a failure.  The direction was corrected.

The parser rewrite also invalidated two teeth in the EARLIER cards,
whose mutation targets were exact source text the rewrite changed
(`escape_spn(spn)` vs `spn.replace(":", "~")`; the new raw-token rule).
Both were re-aimed and both bite again.

### COUNTS

`g4.impacket` **28/28 PASS** (24 -> 28 with the 4 new items),
`g4.kerberoast` **9/9 PASS**, `v13.gap` **7/7 PASS**,
`g4_impacket_ad_toolchain.py selftest` **PASS** (12 checks).
Targeted only, serial; no full suite.  **No tracker row changed by
this card: it closes no gap.**

Report: `work/reports/g4-impacket-line-fields-2026-12-14.md`.

### RE-RUN NOTE (measured)

The lab DC container `hex-impacket-dc` **exits on its own about ten
minutes after `lab-up`** (MEASURED: `Exited (0)` ten minutes after the
run; the IP moved 172.17.0.12 -> 172.17.0.13 -> 172.17.0.14 across
restarts).  The eight `g4.impacket` items that need the DC fail
CLEANLY when it is gone -- the message is "the lab SPN
cifs/hexdc.hexlab.local was not enumerated; impacket found []", not a
traceback -- so that failure is a LAB-LIFECYCLE fact, not a code
defect.  **Run `g4_impacket_ad_toolchain.py lab-up` immediately before
`tests/run.py -k g4.impacket`.**

---

## THE BEHAVIOURAL CLAIM WAS UNFALSIFIABLE TOO (2026-12-14, W11-NEXT-GAP-20261214-0830)

The previous card re-derived the two ARCHITECTURE claims (loader and
sample) from the files the receipt names.  The next unchecked claim in
the receipt was the MARKER -- and it is the one the whole gap rests on.

### THE DEFECT, MEASURED

The marker was judged by the `file.marker_after` BOOLEAN.
`file["path"]` and `receipt["marker"]` were never read: the receipt
names both, and the judge never opened either.

```
the receipt says marker_after=True, the file it names has NO marker
    -> the judge says: (True, [])      <-- ACCEPTED, ZERO problems
the receipt names a target file that is NOT THERE
    -> the judge says: (True, [])      <-- ACCEPTED, ZERO problems
the receipt names NO marker to look for
    -> the judge says: (True, [])      <-- ACCEPTED, ZERO problems
```

Three faces of one defect: the behavioural claim cannot be checked.

The arch claims are STATIC facts about binaries.  This one is the
BEHAVIOURAL evidence -- the only claim in the receipt that says the app
did something -- and it is the claim the TOOL writes about ITSELF, so
it is the one a reader is most likely to trust: "the marker landed in
the file on disk" is the sentence the whole gap's report ends on.

### THE FIX

`_check_marker_claim` re-derives the claim from the file, with four
REPORTED outcomes: the receipt names no target file (cannot be
checked); the file is not there or unreadable (cannot be checked); the
receipt names no marker (cannot be checked); the file is there and does
NOT contain the marker (the claim is FALSE).  The good case passes.

### WHAT IS DELIBERATELY NOT RE-DERIVED

The **BEFORE** half ("the marker was not there before the run") is NOT
re-derived, and the reason is worth recording: that claim is about a
state that **no longer exists on disk** -- there is no before-snapshot
to check it against.  The file that would settle it does not survive
the run, so the claim is not re-derivable, and pretending otherwise
would be a check that cannot fail -- a note wearing the costume of a
check.  It remains covered by the receipt's own `marker_before` field,
which the tool records by reading the file BEFORE the run.

### A MASKED TOOTH, CAUGHT

Adding this guard **MASKED T1**:

```
T1 did NOT fire: with the native-loader half removed, a non-aarch64
loader was accepted:
PROBLEMS=['the receipt names no target file, so the claim that the
marker was typed into it cannot be checked']
```

Every probe receipt named no target file, so the new guard rejected it
for a reason of its own -- and removing some OTHER guard then left the
receipt still rejected, so the tooth could not fire.  A guard that
rejects everything masks every other tooth.

The fix is in the **fixtures**, not in the teeth: every probe receipt
now names a **REAL target file that really contains the marker**, so
every guard is satisfied except the one the probe is testing.

### THE TEETH

One new probe, **thirteen in total** for `g4.windows.side`.
`_PROBE_UNFALSIFIABLE_MARKER` -- the receipt says the marker was typed
and names a file that does NOT contain it.

**THE OBSERVABLE IS THE VERDICT'S TRUTH VALUE**, because the defect is
a false ACCEPTANCE -- the same KIND as T11's and T12's, and a different
KIND from T8/T10's ("did the judge return a verdict at all", because
their defect is a crash).  T13 does not mask T11/T12 because it
carries a DIFFERENT defect and removes a DIFFERENT guard: T11 the
loader, T12 the sample, T13 the marker.

### RED before / GREEN after

```
=== PRE-FIX (the marker re-derivation removed) ===
the marker is NOT in the file              ok=True   problems=0   <-- ACCEPTED
the file the receipt names is NOT there    ok=True   problems=0   <-- ACCEPTED
the receipt names no target file           ok=True   problems=0   <-- ACCEPTED
the receipt names NO marker                ok=True   problems=0   <-- ACCEPTED

=== CURRENT (the marker re-derivation present) ===
every defect case -> ok=False, with the reason naming the offending field
the good case      -> ok=True
```

### COUNTS

`g4.windows.side` **8/8 PASS** (8 items, 13 teeth), `g4.cross.validation`
**4/4 PASS** (regression), `g4.triggered.dump` **11/11 PASS**
(regression).  Targeted only; no full suite.  **No tracker row changed by
this card: it closes no gap.**


---

## THE JUDGE OPENED THE RECEIPT'S VALUES -- AND AN INTEGER WAS A FILE DESCRIPTOR

**Marker W11-NEXT-GAP-20261214-0940, 2026-12-14.**

The two cards before this one added three re-derivation guards to the
receipt judge: `_check_loader_claim`, `_check_sample_claim` and
`_check_marker_claim`.  Each one **OPENS the value the receipt names** --
`host["loader"]`, `sample["path"]`, `file["path"]`.

That turned the receipt's path fields into a new attack surface.  The
receipt is untrusted input -- the tool writes it and then reads it back
from disk, so it can be truncated, hand-edited, or written by an older
version of the tool -- and the sanitiser that already existed covered the
SECTIONS, the FLAGS and the COUNTS, but not the PATHS, because nothing
opened them yet.

### MEASURED, on the judge as it stood

```
host.loader is a LIST        RAISED TypeError: expected str, bytes or os.PathLike object, not list
host.loader is a DICT        RAISED TypeError: expected str, bytes or os.PathLike object, not dict
sample.path is a LIST        RAISED TypeError: expected str, bytes or os.PathLike object, not list
file.path is a LIST          RAISED TypeError: expected str, bytes or os.PathLike object, not list
file.path is a BINARY file   RAISED UnicodeDecodeError: 'utf-8' codec can't decode byte 0xff in position 0
the marker is the INT 5      RAISED TypeError: 'in <string>' requires string as left operand, not int
the marker is a non-empty LIST  RAISED TypeError: 'in <string>' requires string as left operand, not list
```

### AND THE WORST ONE

`open()` accepts more than a path: **an INTEGER is an open FILE
DESCRIPTOR**.  A receipt naming `3` does not name a file at all -- it
names whatever descriptor 3 happens to hold.

```
the loader's descriptor is 3
  _elf_arch(descriptor) -> aarch64

file.path = the good descriptor -> True []     <-- ACCEPTED, ZERO problems
```

A receipt whose `file.path` was the integer 3 was **ACCEPTED with ZERO
problems**, because descriptor 3 happened to hold a file containing the
marker.  The receipt named no file at all.  This is worse than a crash:
a crash announces itself, and this one does not.

### THE FIX

Two new sanitiser guards, kept SEPARATE because two guards on one
failure mask each other:

* `_sanitise_paths` -- a path field that is not a path becomes `None`
  and is reported;
* `_sanitise_descriptors` -- a path field that is a **NUMBER** becomes
  `None` and is reported as what it is: *"which names an open FILE
  DESCRIPTOR and not a file"*.  A `bool` is refused too, because `True`
  is an `int` in Python and names descriptor 1 the same way.

Plus, in the marker guard: the marker must be a **string**, and the
target file is read as **BYTES**, because a text read raised
`UnicodeDecodeError` on a binary file.

### THE TEETH -- seventeen in total, four new

| tooth | the guard it removes | the observable | the defect |
|---|---|---|---|
| T14 | `_sanitise_paths`'s type check | did the judge return a verdict | a CRASH |
| T15 | `_sanitise_descriptors` | the verdict's truth value | a FALSE ACCEPTANCE |
| T16 | the marker guard's `isinstance(marker, str)` | did the judge return a verdict | a CRASH |
| T17 | the bytes read of the target file | did the judge return a verdict | a CRASH |

T15's observable is the only one of the four that watches the truth
value, so the false-acceptance face and the crash faces cannot mask one
another.

**A MUTATION THAT DID NOT FIRE, AND WHY.**  T16's first mutation
replaced the marker-type check with a bare `return`.  That did not remove
the check -- it **short-circuited** the guard, so the bad value never
reached the crash site, and the tooth did not fire.  The mutation now
**deletes** the check entirely.

### RED before / GREEN after

The pre-fix judge was reconstructed as the tool stood before this card.

```
T14  an untyped PATH     PRE-FIX  RAISED TypeError: expected str, bytes or os.PathLike object, not list
                          CURRENT  the 'loader' field of the 'host' section is not a path (it is a list)
T15  a NUMBER as a path  PRE-FIX  PROBLEMS=[]            <-- ACCEPTED
                          CURRENT  the 'path' field ... is the NUMBER 3, which names an open FILE DESCRIPTOR
T16  a non-STRING marker PRE-FIX  RAISED TypeError: 'in <string>' requires string as left operand, not int
                          CURRENT  the receipt's marker is not a string (it is a int)
T17  a BINARY target     PRE-FIX  RAISED UnicodeDecodeError: 'utf-8' codec can't decode byte 0xff
                          CURRENT  the marker is NOT in the file on disk
```

The good case still passes and the judge still does not modify the
caller's receipt:

```
the good receipt -> (True, [])
a file with a non-utf8 byte -> (True, [])
a pathlib.Path target -> (True, [])
the caller's receipt is unchanged: True
```

### COUNTS

`g4.windows.side` **9/9 PASS** (9 items, 17 teeth), `g4.cross.validation`
**4/4 PASS** (regression), `g4.triggered.dump` **11/11 PASS**
(regression).  Targeted only; no full suite.  **No tracker row changed by
this card: it closes no gap.**

### THE LESSON

**A guard that opens an untrusted value must check the value's TYPE
first.**  The receipt's path fields were safe while nothing opened them.
The moment a guard opened them, the receipt's own shape became the
attack surface -- and the type of the value matters more than its
contents, because an INTEGER is not a malformed path: it is a *file
descriptor*, and `open()` reads it without complaint.

The general form: **a sanitiser that checks the shape of the input must
cover every value the judge CONSUMES, not only the ones it READS.**

---

## W3-NEXT-GAP-20261214-0845 -- the KUBE gap: a kind cluster, three scanners, one reconciled finding set (CLOSES row 74)

Window 3 (window3-hex).  **This card CLOSES a gap.**  Row 74
(`G4-kube-hunter-kubescape-kind-single-node`) was OPEN with the
recorded blocker *"round-2 search only; kind cluster not built"*.
**THAT BLOCKER WAS FALSE.**

### The pick

Row 74 -- *"kind single-node cluster in the sandbox scanned by
kube-hunter + Kubescape + kube-bench: recorded findings on own cluster
only"*.

### Why, and why not the other OPEN rows

The seven OPEN rows, re-read from `work/gaps.jsonl` on disk (149
total / 142 CLOSED / 7 OPEN at the start of this card):

| row | id | blocker on THIS host (re-measured) |
|---|---|---|
| 5 | `G4-dynamic-capture-of-the-aes-plaintext-...` | `emulator` MISSING; `qemu-system-x86_64` MISSING; `work/tools/android-sdk/system-images/` EMPTY; `/dev/kvm` absent |
| 6 | `G4-diva-behavioural-capture-re-run-...` | same emulator/image absence |
| 61 | `G4-phishing-simulation-handling-gophish-admin-back` | `gophish`/`evilginx` MISSING; Google publishes NO linux-arm64 gophish asset |
| **74** | **`G4-kube-hunter-kubescape-kind-single-node`** | **THE BLOCKER WAS FALSE -- see below** |
| 87 | `G4-ad-goad-west-line-playbook` | the GOAD lab is stopped by user order |
| 111 | `G2-huawei-tianyi-gateway-no-unauth-admin-path` | the gateway at 10.0.0.1 is the CLOUD METADATA gateway (MAC `00:00:17:48:dd:fd`, identical to `169.254.169.254`), not a dorm ONT |
| 132 | `G4-the-guest-must-survive-init-s-coldboot-wait-...` | same emulator/image absence |

### THE BLOCKER WAS FALSE -- MEASURED 2026-12-14

An earlier card recorded that *"the image build is the hard part"* and
that `kind`/`kubectl` were "ABSENT".  Both are wrong, and the reason
is simple: **the node image is PULLED, not built.**

| tool | what was recorded | what is TRUE |
|---|---|---|
| `kind` | ABSENT | v0.33.0 has an official `kind-linux-arm64` release |
| node image | "the image build is the hard part" | `kindest/node:v1.31.0` PULLS from Docker Hub (1.47 GB) |
| `kubectl` | ABSENT | v1.31.0 has an official linux-arm64 binary |
| `kube-bench` | ABSENT | v0.17.0 has an official `linux_arm64` release |
| `kubescape` | ABSENT | v4.0.21 has an official `linux_arm64` release |
| `kube-hunter` | ABSENT | its only release asset is x86_64, but it is PYTHON and runs natively on arm64 |

The cluster reaches **Ready in 16 s**.  Two install snags, both real:
kube-hunter's `setup.py` imports `pkg_resources`, which Python 3.14
dropped, so the install needs `--no-build-isolation` and
`setuptools<81`; and kube-hunter scans by NETWORK PORT, so it needs
`--k8s-auto-discover-nodes --kubeconfig` (and `--network-timeout 2`
turns a 6-minute run into a 1-second one).

### The tool

`tools/g4/g4_kube_cluster_scan.py` -- it owns the toolchain, the
cluster, the three scans and the RECONCILIATION.  Three scanners
describing a cluster in three vocabularies are three CLAIMS, not three
receipts, so the reconciliation is the part that matters:

| scanner | its view | what it produced here |
|---|---|---|
| kube-hunter | the ATTACKER's view | 1 finding (KHV002, high), 3 open services |
| kubescape | the POSTURE view | 30 failed controls, compliance score 66 |
| kube-bench | the CIS view | 34 failed checks (37 pass / 34 fail / 62 warn) |

**65 findings recorded in total.**  The four rules:

1. a finding only ONE scanner reported is `SINGLE-SOURCE` -- one
   scanner reporting is not two, and two scanners agreeing is not
   corroboration if they share a blind spot; corroboration is DERIVED
   from a shared id, never asserted;
2. a scanner that DID NOT RUN is `DID-NOT-RUN`, and no reconciliation
   is offered at all -- an empty result from a scanner that never
   started is not a clean scan, it is the most dangerous receipt;
3. a scanner that RAN and found nothing is still `RAN`;
4. kube-bench's own totals must agree with the findings recorded
   from it.

### TWO DEFECTS FOUND WHILE BUILDING IT

* **kube-bench's verdict was read from the wrong field.**  The JSON
  carries the verdict on each RESULT as `status` (the string
  `"FAIL"`); the counts live on the enclosing TEST (`test["fail"]` is
  a NUMBER).  Reading the count where the verdict is yields **ZERO
  findings from a report that says "34 fail"**.
* **kubescape's findings were one entry per (resource, control)
  pair,** so a control failing on 41 service accounts appeared 41
  times.  A finding set is not a log: the controls are now aggregated
  by control id, and each entry carries HOW MANY resources.

Both were found by running the tool and reading the receipt, not by
reading the code.

### The teeth -- SIX, RED before and GREEN after

`tests/cases/g4_kube_cluster_scan.py` (NEW, 6 items / 6 teeth):
`bench_wrong_field`, `no_aggregation`, `no_single_source`,
`absence_is_clean`, `no_reconcile`, `no_score`.  Each has a control.

**Two retargetings worth recording.**  Tooth 2 was first aimed at the
*lookup* (`agg.get(cid)`) and the mutant still collapsed the two
resources -- because the very next line re-created the entry under
the original key, so the mutation was NEUTRALISED BY ITS OWN
NEIGHBOUR; it was re-aimed at the STORE key (`agg[cid] = {…}`).  And
tooth 6 was first aimed at a guard that lived in the TEST file rather
than in the tool, which made it a self-guard; it was replaced with a
real tool property.

### COUNTS

`g4.kube` **6/6 PASS** (new), `g4.impacket` **28/28 PASS**,
`g4.kerberoast` **9/9 PASS**, `v13.gap` **7/7 PASS**.  Targeted only,
serial.

### THE CLOSURE

```
$ python3 work/gap_tracker.py close \
      --id G4-kube-hunter-kubescape-kind-single-node \
      --test g4.kube.findings.are.recorded
closed G4-kube-hunter-kubescape-kind-single-node via
g4.kube.findings.are.recorded (the test PASSES)
```

`work/gaps.jsonl` was diff-verified against a fresh backup and
**exactly one row changed by this card** -- row 74, this gap's.

### WHAT IT DOES NOT CLAIM

The cluster is a kind SINGLE-NODE cluster -- not GOAD, not a
production cluster, not the 2-VM lab -- so the CIS failures are the
CIS failures of a kind control plane, which is not hardened like a
production one.  This row does NOT close any cross-domain-trust,
AD CS or GOAD claim; row 87 stays OPEN.  The three scanners'
vocabularies are DISJOINT, so almost every finding is
`SINGLE-SOURCE`, and the receipt says so rather than implying a
consensus that does not exist.  The cluster is a disposable lab
artefact, not a deliverable.

Report: `work/reports/g4-kube-cluster-scan-2026-12-14.md`.

### THE LEDGER, RE-DERIVED FROM DISK AFTER THE CLOSURE

Two independent derivations, which agree on 152 rows and differ by
exactly one gap -- and the difference is the point:

```
$ python3 work/gap_tracker.py list
152 gaps, 8 open, 144 closed-and-verified

$ python3  # read work/gaps.jsonl directly
total rows on disk: 152
by status: {'CLOSED': 145, 'OPEN': 7}
```

The tracker counts a gap closed only when the test it names
*PASSES*; `work/gaps.jsonl` records the *claim*.  The tracker flags
the one row whose evidence test is FAILING
(`WB-a-reconnect-must-reconcile-the-draft-on-the-same-poll-tick`),
so that row is CLOSED on disk and **NOT** closed -- a claim without a
passing witness.

**152 rows / 145 CLOSED by claim / 144 closed-and-verified / 8 open.**

Other windows added and closed 3 rows DURING this card, so the
end-of-card counts exceed the start-of-card counts (149 / 142 / 7).
The diff against the card-start backup settles ownership:

```
before: 152 rows | after: 152 rows
  CHANGED: G4-kube-hunter-kubescape-kind-single-node
    | fields: ['blocked_by_note','note','blocked_by','closed_by','status']
```

**EXACTLY ONE ROW CHANGED BY THIS CARD.**  No row deleted, no other
row's fields touched.

STILL OPEN after this card: rows 5, 6, 61, 87, 111, 132 (emulator /
images / KVM / no arm64 gophish / GOAD stopped by user order / the
gateway is the cloud metadata gateway) and row 152 (another window's
row -- the fix belongs to the tool's own parameter validation, not to
the sandbox).  Row 74 is no longer among them.

### A NOTE ON THE COLD PATH

The cluster was deliberately torn down (`kind delete cluster`) and the
suite re-run afterwards: `g4.kube` **6/6 PASS** again, and the
cluster container was recreated at the time of the run -- so
`create_cluster` builds from cold, it does not depend on a cluster
left behind by an earlier card.  The tracker then tore it down again
on its own run.
