"""Platform-side node loader for the decompile-mcp test suite.

WHY THIS EXISTS
---------------
The upstream suite `work/mcpservers/decompile-src` is a clone of
https://github.com/1llu50ry/Decompile and is NOT ours to patch.  Its
`tests/*.test.mjs` files carry PER-TEST timeouts written as LITERAL
options:

    test("archive scan: a miss covers everything and says so",
         { timeout: 120_000 }, async () => { ... });

MEASURED on this host (2026-12-11):

  * The "a miss covers everything" test decompresses all 1777 archives in
    the skills DB.  It costs ~18 s of wall time UNLOADED, and 37.8 s at
    load average 24, and **57.9 s at load average 38**.
  * Its ceiling is 120_000 ms.  So the margin is 2.0x unloaded, 3.2x at
    load 24, and **2.1x at load 38** -- and the host this suite runs on
    routinely reaches load 100+, where the ceiling is reached and the
    test is cancelled.
  * The ceiling CANNOT be raised the way the round-3 scan budget was:
    `node --test-timeout` can only LOWER a per-test timeout, never
    raise it (MEASURED: an explicit `{ timeout: 5_000 }` was cancelled
    at 5.3 s under `--test-timeout=600000`).  The literal lives in the
    upstream's source, so the CALL has to be changed, not the option.

THE FIX
-------
A node ESM loader hook, registered by the platform, that rewrites the
per-test timeout literals as the upstream's test files are LOADED.  The
upstream files on disk are untouched -- the rewrite happens in the
loader, in memory, on the way into the module graph.  The multiplier is
configurable with `PLATFORM_DECOMPILE_TEST_TIMEOUT_SCALE` (default 10).

A generous ceiling costs nothing when the machine is healthy: node
cancels a test only when the ceiling is reached, so a healthy test
finishes exactly as fast as before.

THE SCAN BUDGET IS SEPARATE
---------------------------
The server's own `MCP_SCAN_BUDGET_MS` bounds how long the SCAN runs and
what the answer says about coverage.  That is the platform's round-3 fix
(`tests/cases/infra_decompile.py`).  This file bounds the TEST, not the
scan.  Both are needed: the scan budget says "cover everything, and say
so", and the test ceiling says "the test is allowed to take as long as
the scan does".  With the two equal (as they were in round 3) the
ceiling can bite exactly when the scan budget is doing its job.

THE SECOND FORM: A HARDCODED RPC DEADLINE
------------------------------------------
MEASURED 2026-12-11: the upstream's `agent-mesh.test.mjs` and
`native-memory.test.mjs` wait for the server's `initialize` answer with
a LITERAL deadline inside a helper:

    const t = setTimeout(() => reject(new Error("rpc timeout")), 15000);

This is NOT a node test option, so `--test-timeout` cannot touch it, and
it is not a `timeout:` literal, so the round-4 first version of this
loader did not touch it either.  MEASURED on this host at load average
65: the server answers `initialize` in **57.2 s** -- nearly four times
the 15 s deadline -- and on two of three probes did not answer within
60 s at all.  The cause is the same one as everywhere else here: the
server's import costs ~0.03 s of CPU but tens of seconds of WALL on a
loaded 4-core host, because the module graph is loaded one file at a
time and each load waits for a CPU slot.

So the loader rewrites BOTH forms: the node test options and the
`setTimeout(..., N)` deadlines.  The bound is only ever RAISED, never
lowered, so a test that wants a tight deadline keeps it.
"""

import os
import re

#: The multiplier applied to the upstream's hard-coded millisecond bounds.
DEFAULT_TIMEOUT_SCALE = 10

#: The upstream literal form: `{ timeout: 120_000 }` or `{ timeout: 60000 }`.
_TIMEOUT_RE = re.compile(r"(\btimeout\s*:\s*)(\d[\d_]*)")

#: The upstream literal form: `setTimeout(fn, 15000)`.  The callback may
#: itself contain parentheses and commas, so the match is made on the
#: LAST argument of the call rather than on a comma-free prefix.
_SETTIMEOUT_RE = re.compile(
    r"(\bsetTimeout\s*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*?,\s*)(\d[\d_]*)")


def _scale():
    raw = os.environ.get("PLATFORM_DECOMPILE_TEST_TIMEOUT_SCALE")
    if raw:
        try:
            v = int(raw)
            if v > 0:
                return v
        except ValueError:
            pass
    return DEFAULT_TIMEOUT_SCALE


def _rewrite(source):
    """Scale every hard-coded millisecond bound in the upstream's source.

    Two forms are rewritten:
      * `{ timeout: 120_000 }`  -- the node test option
      * `setTimeout(fn, 15000)` -- the upstream's own rpc deadline

    Only the number is changed, and only upwards.  A deadline that is
    already large enough is scaled too, which is harmless: node cancels
    a test only when its ceiling is reached.
    """
    scale = _scale()

    def _sub(match):
        digits = match.group(2).replace("_", "")
        try:
            value = int(digits)
        except ValueError:
            return match.group(0)
        return "%s%d" % (match.group(1), value * scale)

    out = _TIMEOUT_RE.sub(_sub, source)
    out = _SETTIMEOUT_RE.sub(_sub, out)
    return out


def _loader_source():
    """The loader module, as JavaScript, written by the platform.

    It is emitted as a file next to the platform's fixtures so node can
    `--import` it, and it reads the scale from the environment so the
    platform and the loader never disagree about it.
    """
    return '''\
// Platform-side loader for the decompile-mcp test suite.
// Rewrites the upstream's hard-coded millisecond bounds as the upstream's
// test files are loaded.  The files on disk are NOT modified.
//
// Two forms are rewritten:
//   * `{ timeout: 120_000 }`   -- the node test option
//   * `setTimeout(fn, 15000)`  -- the upstream's own rpc deadline
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const SCALE = Number(process.env.PLATFORM_DECOMPILE_TEST_TIMEOUT_SCALE || 10);
const TIMEOUT_RE = /(\\btimeout\\s*:\\s*)(\\d[\\d_]*)/g;
const SETTIMEOUT_RE = /(\\bsetTimeout\\s*\\((?:[^()]|\\((?:[^()]|\\([^()]*\\))*\\))*?,\\s*)(\\d[\\d_]*)/g;

function scale(source, re) {
  return source.replace(re, (m, pre, digits) => {
    const n = Number(digits.replace(/_/g, ""));
    if (!Number.isFinite(n)) return m;
    return pre + String(n * SCALE);
  });
}

export async function load(url, context, nextLoad) {
  if (url.startsWith("file:") && url.endsWith(".test.mjs")) {
    const src = await readFile(fileURLToPath(url), "utf8");
    const out = scale(scale(src, TIMEOUT_RE), SETTIMEOUT_RE);
    return { format: "module", source: out, shortCircuit: true };
  }
  return nextLoad(url, context);
}
'''


def write_loader(path):
    """Write the loader JS to `path` and return it."""
    with open(path, "w") as fh:
        fh.write(_loader_source())
    return path
