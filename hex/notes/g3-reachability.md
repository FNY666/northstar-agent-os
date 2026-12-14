# G3 — the reachability filter

**Gap:** `G3-reachability-filter-cve-noise`
**Sample:** `uncrackable-l1` (`work/samples/round4/uncrackable/L1-src/sources`,
`UnCrackable-Level1.apk`)
**Tool:** `tools/g3_reachability.py` · **Registered as:** `g3.reachability` (G3)
**Test:** `tests/cases/g3_reachability.py` — 3 items, all PASS.

## The claim

Every finding passes a call-graph reachability check. A finding whose
vulnerable code no entry point reaches is **downgraded**, with the
evidence that says so. The CVE's own claim is **preserved** — a
downgrade is not a deletion.

Three verdicts, not two:

| verdict | meaning | downgraded? |
|---|---|---|
| `REACHABLE` | a call path from an entry point reaches the symbol | no |
| `UNREACHABLE` | the code is present, no entry point reaches it | **yes** |
| `UNDETERMINED` | the call graph cannot say (no symbol named, or the symbol is not in the tree) | **no** |

`UNDETERMINED` is **held**, not downgraded. A finding the graph cannot
judge must not be silently demoted — that would hide real findings
behind a graph that does not cover the code.

## The entry points

Three sources, all needed:

1. the **Android lifecycle** methods (`onCreate`, `onClick`, …);
2. the **manifest's components**, read from the APK's binary AXML;
3. the **layouts' `android:onClick`** handlers, also from the AXML.

The decompiled tree alone cannot show (2) or (3): the L1 sample has
**no `res/` directory at all**, so a layout-wired handler would be
falsely downgraded without the APK.

### The AXML string pool cannot be trusted by its own offsets

The manifest and the layouts are **binary XML**. Their string pool has
an offset table that, in this sample, is **inconsistent with its data**:
offset 124 points into the middle of another string. Reading the pool
by its offsets loses exactly the two strings that matter —
`sg.vantagepoint.uncrackable1.MainActivity` and `verify`.

The reader therefore merges **two readings** of the pool:

* the pool, by its own offsets;
* a raw **scan** of the bytes for printable runs, in ASCII **and**
  UTF-16LE,

and keeps the entries that contain no NUL or control character. The
manifest's pool is UTF-16 (flags 0x0); the layout's is UTF-8 (flags
0x100).

## The call graph

Node keys are **`package.Class.method`**. The package is not optional:
the sample has **two classes named `a`** — `sg.vantagepoint.a.a` (the
AES decryptor) and `sg.vantagepoint.uncrackable1.a` (the checker). A
simple-name key collapses them into one node, and one of the two is
silently lost — so a finding about the lost one would be downgraded for
the wrong reason.

Call sites are resolved the way the JVM resolves them:

| written | resolved as |
|---|---|
| `sg.vantagepoint.a.a.a(...)` | that method |
| `a.a(...)` | the class the file **imported**, else a class in the file's own package |
| `this.foo(...)` | a method of the caller's own class |
| `foo(...)` | a method of the caller's own class |

The **imports** are what make `a.a(...)` unambiguous: `uncrackable1/a.java`
imports `sg.vantagepoint.a.b` and `sg.vantagepoint.a.c`, and `MainActivity.java`
imports `sg.vantagepoint.a.b` and `sg.vantagepoint.a.c`. A call that stays
ambiguous resolves to **every** candidate rather than to one guess.

## The measurement

On the L1 sample: **11 methods, 5 classes, 4 entry points, 11 reachable.**

```
MainActivity.verify -> uncrackable1.a.a -> sg.vantagepoint.a.a.a
MainActivity.onCreate -> sg.vantagepoint.a.b.a
```

The AES decryptor is reached, and the path names the checker in the
middle — so the evidence a reader gets is the real call chain, not a
bare verdict.

## The four teeth

Every revert is applied to a **copy** of the module.

| # | the revert | what it breaks | how it is caught |
|---|---|---|---|
| 1 | the entry points are not derived (all three sources removed) | 0 roots, 0 reachable methods | the AES decryptor stops being reachable |
| 2 | the traversal does not run (`seen = set(roots)`) | only the 4 roots are reachable | the AES decryptor stops being reachable |
| 3 | the class name is not qualified | the two `a` classes collide; 10 nodes for 5 classes | `sg.vantagepoint.a.a.a` is no longer a node |
| 4 | the qualified call site is truncated to two segments | `sg.vantagepoint.a.a.a(...)` is read as `a.a(...)` | the real callee loses its only incoming edge, and the path to the AES becomes **NONE** |

Revert 4 is the sharpest: the truncated regex still produces a
*plausible* graph (7 reachable methods, the wrong ones). Only the
**absence of the real edge** distinguishes it.

## The two defects found on the way

1. **The node key was the simple class name.** Two classes named `a`
   collided into one node, and the AES decryptor was overwritten by the
   checker. The graph looked complete (11 nodes) and was not.
2. **The qualified-call regex took two segments.** `sg.vantagepoint.a.a.a(...)`
   was truncated to `a.a(...)` — a different class — so the edge
   pointed at the wrong node and the traversal stopped there. A
   reachable method was reported unreachable.

Both are the same family as the SBOM's silent-drop bugs: a branch
that ran, produced a plausible-looking report, and was structurally
wrong.

## The verdict, on the CLI

```
$ python3 tools/g3_reachability.py --decompiled <tree> --findings f.json --apk <apk>
CVE-1  REACHABLE     the app reaches sg.vantagepoint.a.a.a from
                     sg.vantagepoint.uncrackable1.MainActivity.verify:
                     ...verify -> ...uncrackable1.a.a -> sg.vantagepoint.a.a.a
CVE-2  REACHABLE     the app reaches sg.vantagepoint.a.b.a from
                     sg.vantagepoint.uncrackable1.MainActivity.onCreate
CVE-3  UNDETERMINED  the symbol 'nonexistent.Symbol' is not defined
                     anywhere in the decompiled tree
```

Every finding keeps its `cve_claim` in the output, downgraded or not.
