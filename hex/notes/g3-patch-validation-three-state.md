# G3 — Patch validation: a three-state verdict on a patch

**Gap:** `G3-patch-validation-three-state` — *"Patch validation: patch diff →
fixed-code patterns → three-state verdict (fixed / still vulnerable /
undetermined), with libxml2/zlib regression sets"*

**Status:** CLOSED by `g3.patch.validation.verdict`

---

## 1. The question, and why two states are not enough

Someone hands you a patch and asks: *does this fix the bug?*

A two-state answer is a trap, because it is **wrong sometimes**, and the
two ways it can be wrong are both expensive:

* it says "fixed" when the patch does not fix it → a vulnerable build ships;
* it says "not fixed" when it does → a good patch is thrown out.

So the verdict is **three** states, and the third one carries the weight:

| state | meaning |
|---|---|
| `FIXED` | the fix's own signature is present **and** the vulnerable signature is gone |
| `STILL_VULNERABLE` | the vulnerable signature is still there |
| `UNDETERMINED` | the tool could not decide — and it says why |

`UNDETERMINED` is **not** a soft "not fixed". A report that collapses it
into either of the other two is lying about what it measured. So the
counts are reported per state, and the summary carries `decided` and
`undecided` separately — a rate over all findings would let
`UNDETERMINED` silently become "wrong".

## 2. The verdict, mechanically

```
vulnerable pattern present                    -> STILL_VULNERABLE
vulnerable absent AND fixed pattern present   -> FIXED
neither present                                -> UNDETERMINED
```

Two properties of this ordering, both **measured** on the regression set:

* **`UNDETERMINED` is reachable.** A patch that changes the file in an
  unrelated way leaves neither pattern present, and the verdict is
  `UNDETERMINED` — *not* `FIXED`. A tool that said "FIXED whenever the
  vulnerable pattern was absent" would call every unrelated patch a fix.
  This is tooth **T1** below.
* **A `FIXED` verdict needs both halves.** Removing the vulnerable
  pattern alone is *not* enough: the fixed pattern has to be there too. A
  patch that deletes the vulnerable code without adding the guard leaves
  the file with neither pattern, and the verdict is `UNDETERMINED` —
  because the tool cannot tell "the bug was fixed" from "the code was
  deleted".

## 3. The signatures are derived from MEASURED upstream fixes

**No pattern here was written from memory.** Each one was read out of a
real upstream fix diff, and the regression set holds the real before and
after files.

### 3.1 libxml2 2.9.3 → 2.9.4 — `parser.c`, the entity-recursion fix

The vulnerable `checkEntity` checks the entity's `checked` flag and calls
`xmlStringDecodeEntities` with **no depth counter and no error check
afterwards**. The fixed one increments `ctxt->depth` around the decode,
decrements it after, and clears the entity's content when the decode
reported `XML_ERR_ENTITY_LOOP`.

Measured (`diff -u libxml2-2.9.3/parser.c libxml2-2.9.4/parser.c`):

```diff
 	if ((ent != NULL) && (ent->etype != XML_INTERNAL_PREDEFINED_ENTITY) &&
-	(ent->content != NULL) && (ent->checked == 0)) {
+	(ent->content != NULL) && (ent->checked == 0) &&
+	(ctxt->errNo != XML_ERR_ENTITY_LOOP)) {
 	ent->checked = 1;
 
+        ++ctxt->depth;
 	rep = xmlStringDecodeEntities(ctxt, ent->content,
 				  XML_SUBSTITUTE_REF, 0, 0, 0);
+        --ctxt->depth;
+	if (ctxt->errNo == XML_ERR_ENTITY_LOOP) {
+	    ent->content[0] = 0;
+	}
```

The signature is therefore: *vulnerable* = `ent->checked = 1;` immediately
followed by the decode with no depth counter; *fixed* = the
`++ctxt->depth;` / `--ctxt->depth;` pair around the decode, **and**
`ent->content[0] = 0;` under an `XML_ERR_ENTITY_LOOP` guard.

### 3.2 libxml2 2.9.3 → 2.9.4 — `catalog.c`, the path-separator typo

Measured: `PATH_SEAPARATOR` (the misspelling) in 2.9.3 becomes
`PATH_SEPARATOR` in 2.9.4. The *vulnerable* pattern is the misspelling
still being used; the *fixed* pattern is the correct spelling.

### 3.3 zlib 1.2.11 → 1.2.12 — `inflate.c`, the inflate-state fix

1.2.11 sets `state->flags = 0` in the `HEAD` state — commented **"expect
zlib header"** — *before* the header has been read, and never initialises
`state->flags` in `inflateReset`. 1.2.12 sets `state->flags = -1;` in
`inflateReset` and moves the `state->flags = 0;` (now commented **"indicate
zlib header"**) to the point where the header has actually been read.

Measured:

```
$ grep -n "state->flags" zlib-1.2.11/inflate.c | head -2
451:    (state->flags ? crc32(check, buf, len) : adler32(check, buf, len))
673:            state->flags = 0;           /* expect zlib header */
$ grep -n "state->flags" zlib-1.2.12/inflate.c | head -3
133:    state->flags = -1;
700:            state->flags = 0;               /* indicate zlib header */
```

So the *fixed* signature is **both** `state->flags = -1;` (the reset) and
the `state->flags = 0;` that carries the **"indicate"** comment — the
**"expect"** comment is what makes the vulnerable side unambiguous.

## 4. The regression set is the real upstream code, digest-pinned

The blocker recorded on the gap was *"needs the libxml2/zlib regression
binary sets fetched first"*. **That blocker is gone: both are fetchable
and were fetched.**

| archive | source | sha256 |
|---|---|---|
| `libxml2-2.9.3.tar.xz` | `download.gnome.org/sources/libxml2/2.9/` | `879062af…f4d20` |
| `libxml2-2.9.4.tar.xz` | `download.gnome.org/sources/libxml2/2.9/` | `21b2824f…ec9072` |
| `zlib-1.2.11.tar.gz` | `zlib.net/fossils` | `c3e5e9fd…7cb1a1` |
| `zlib-1.2.12.tar.gz` | `zlib.net/fossils` | `91844808…136d9` |

The unpacked sources are 110 MB, which is not something to keep in a tree.
The fixture therefore holds only **the files the findings live in** —
verbatim, gzip-compressed — which is **260 KB**, and pins **two** digests
each:

* `plain_sha256` — the digest of the **uncompressed upstream file**;
* `archive_sha256` — the digest of the **release archive** it came out of.

The tool **verifies `plain_sha256` on every read** and **refuses** a
fixture file whose content changed. This matters: a fixture that was
edited, truncated or substituted would otherwise produce verdicts about a
different file, while still looking like a passing regression set. That
refusal is tooth **T3**.

Layout:

```
work/g3_patch_sets/fixture/
  manifest.json
  libxml2-entity-recursion/{before,after}.gz
  libxml2-catalog-path-separator/{before,after}.gz
  zlib-inflate-state-flags/{before,after}.gz
```

The upstream archives are kept alongside the fixture so the fixture can be
rebuilt from scratch, and their URLs and digests are in the manifest.

## 5. What the patch itself is used for

The diff is parsed, **not applied**, and it is used for exactly two things:

1. **Which files the patch touches** — so the tool can say *"this patch
   does not touch `catalog.c`, so it cannot have changed the finding"*,
   which is itself a verdict (`UNDETERMINED`, with the reason) and **not a
   silent skip**.
2. **Whether the fixed signature arrived with this patch** — a file that
   already carried the fixed signature *before* the patch was applied is
   not fixed *by* this patch, and the report says so:

   > `the fix's signature was ALREADY in the file before this patch, so
   > this patch did not bring it`

That second point is what makes this a patch validator rather than a
grep.

## 6. Measured behaviour, end to end

On the real upstream libxml2 `catalog.c` fix:

```
$ diff -u libxml2-2.9.3/catalog.c libxml2-2.9.4/catalog.c > fix.diff
$ python3 tools/g3_patch_validation.py --fixture work/g3_patch_sets/fixture \
      --patch fix.diff --source tree/ --finding libxml2-catalog-path-separator
```

| the tree holds | verdict | reason |
|---|---|---|
| the **pre-patch** `catalog.c` | `STILL_VULNERABLE` | *the vulnerable pattern is still present: the misspelled constant is still used* |
| the **patched** `catalog.c` | `FIXED` | *the vulnerable pattern is gone and the fix's own signature is present* |
| a patch that does **not touch** the file | `UNDETERMINED` | *the patch does not touch `catalog.c`, so it cannot have changed the finding* |
| a file that cannot be read | `UNDETERMINED` | *the file `catalog.c` could not be read …, so the patterns could not be applied* |

On the patched tree the report also says
`signature_arrived_with_this_patch: true`.

## 7. The teeth

Four teeth, each planting a defect and requiring the check to **fail**,
with a **control** for each. The controls run the *same* snippet against
the *unmutated* module and must find nothing — a snippet that "detects"
the defect on the good module too is not testing the defect.

| # | the defect planted | the check must fail on |
|---|---|---|
| **T1** | the fixed pattern is no longer required, so "the vulnerable pattern is absent" alone gives `FIXED` | the `UNDETERMINED` case — an unrelated patch is called a fix |
| **T2** | the vulnerable pattern is not checked at all | the `STILL_VULNERABLE` case — a file still carrying the bug is called `FIXED` |
| **T3** | the fixture's digest comparison is flipped, so an altered fixture is accepted | the digest — the regression file is accepted after it changed |
| **T4** | the signatures are never consulted; the regression rows' states are fabricated | the row invariant — the vulnerable file is reported `FIXED` |

All four mutations are applied to a **copy** of the module in a scratch
directory (`PYTHONPATH=<scratch>`), never to the shared tree, and each was
checked to be a **real** change (3, 7, 2 and 5 diff lines respectively) —
a mutation whose replacement text was not found is refused with `rc == 2`
and reported as *not applied*, so a tooth that could not be planted is
never counted as a tooth that did not fire.

Result:

```
the control for T1 passed: the defect was NOT detected on the unmutated module
the control for T2 passed: the defect was NOT detected on the unmutated module
the control for T3 passed: the defect was NOT detected on the unmutated module
the control for T4 passed: the defect was NOT detected on the unmutated module
T1 fired: the tool reports FIXED for a file that shows neither the bug nor the fix
T2 fired: the tool calls a file that still carries the bug FIXED
T3 fired: the tool accepts a fixture file whose content changed
T4 fired: the tool fabricates the regression set's verdict instead of consulting the signatures
```

## 8. What was built

| file | what it is |
|---|---|
| `tools/g3_patch_validation.py` | the validator: the signatures, the three-state verdict, the diff parser, the digest-verified fixture loader |
| `tests/cases/g3_patch_validation.py` | three items: the verdict, the teeth, the registration check |
| `work/g3_patch_sets/fixture/` | the digest-pinned regression set (260 KB) |
| `hexapi/registry.py` | the `g3.patch_validation` tool and its adapter |

The tool is a **registered G3 tool** the API can dispatch
(`g3.patch_validation.is.a.gate.step` checks it, including that the
adapter builds a bounded argv, uses no `shell=True`, and dispatches
`g3_patch_validation.py` **by name**). The adapter's own verdict is
`PASS` only when the run **decided** something: a run that
undetermined everything has not validated a patch.

## 9. What this does NOT claim

* **The signature set is not exhaustive.** It covers three findings in two
  projects. A patch for anything else reads `UNDETERMINED`, which is the
  honest answer, but it is not an answer about that bug.
* **A pattern match is not a proof of absence.** `STILL_VULNERABLE` means
  the vulnerable pattern was found in the file — not that the file is
  exploitable. `FIXED` means the fix's signature is present — not that the
  fix is complete.
* **The tool judges one file per finding.** It does not follow the call
  graph; it reads the file the finding is about.
* **The regression sets are the upstream *source*, not built binaries.**
  The gap's wording says "regression binary sets"; what is shipped here
  is the upstream *source* file the signatures were derived from, which is
  what the patterns match. Building the binaries would be a different
  exercise.

## 10. Regression

```
python3 tests/run.py -k g3.patch.validation
python3 tools/g3_patch_validation.py --fixture work/g3_patch_sets/fixture
```
