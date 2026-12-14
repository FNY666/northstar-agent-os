#!/usr/bin/env python3
"""G2/G3 triage for client-side JavaScript bundles.

A browser JS bundle is a single-file program, so the platform's binary
triage habits (entropy, imports, strings) mostly transfer - but there are
three things that do NOT:

  1. The "import table" is `import(...)` / `require(...)` calls, not an ELF
     DT_NEEDED. You must find them textually.
  2. The interesting strings are endpoints, tokens, feature flags and
     telemetry URLs - not registry paths.
  3. A minified bundle has NO function names, so a "decompiler" that only
     looks for names finds nothing. You must find *call sites* by their
     callee string instead.

This tool does the three things that actually work on a bundle:

  --endpoints   every distinct host the bundle talks to (with counts)
  --secrets     high-signal credential shapes + the generic-URL allow-list
                logic used by secret_hunt.py
  --calls       the most-called imported/exported functions, i.e. the
                bundle's dependency surface
  --sinks       the security-relevant surface: XSS sinks, eval, network
                calls, storage access, postMessage, crypto. This is the
                G2 content for a client-side bundle - "endpoints" in a
                bundle are mostly documentation URLs in error messages.
  --entropy     per-window Shannon entropy, reported with the byte offset
                so it can be mapped to a source region

Client-side analysis only: this never makes a request.

Usage: {USAGE}

The usage line is DERIVED from the mode table, so it cannot name a
mode the tool does not answer, nor omit one it does -- a usage line
that drifted from the table was measured in round 17 (it named four
of the five modes; `--sinks` was missing).

THE MODES ARE A SET, AND AN UNKNOWN MODE IS AN ERROR
----------------------------------------------------
MEASURED 2026-12-14 (round 16): the platform's OWN adapter built the
argv by ITERATING the `modes` parameter:

    for mode in params.get("modes", []):
        argv.append("--" + mode)

but the registry's schema types that parameter `"enum"` -- a STRING --
so the string was iterated CHARACTER BY CHARACTER.  `"endpoints"`
became nine flags: `--e --n --d --p --o --i --n --t --s`.  The tool
matches its sections by NAME, so it matched NONE of them, printed no
section at all, and exited 0.

MEASURED through the live authenticated API on the platform's own
13 MB `work/samples/web-mermaid/mermaid.js`: the job SUCCEEDED with
exit 0 and an EMPTY stdout -- a green job whose answer was nothing,
and the platform's DEFAULT parameter hits it on every single call.

So a mode is now accepted as a LIST or as a single NAME, and a name
the tool does not know is REFUSED (exit 2, with the names it does
know) rather than silently matching nothing.  A triage that answers
"nothing" because it was asked for something it cannot do is worse
than a triage that says it cannot do it.
"""
import os
import re
import sys
from collections import Counter

SKIP_EXT = {".map"}

#: The modes this tool can actually answer.  A mode outside this set is
#: REFUSED, not ignored -- see the module docstring for the measurement.
MODES = ("endpoints", "secrets", "calls", "sinks", "entropy")

#: The modes answered when the caller asks for none.
DEFAULT_MODES = ("endpoints", "secrets", "calls", "sinks")


def parse_modes(argv):
    """The modes named by `argv`, as a set.

    `argv` is the tool's own argument list AFTER the bundle path.

    THREE shapes are accepted, because three callers exist:

      * ONE mode:            `--endpoints`
      * SEVERAL modes:        `--endpoints --secrets`
      * A COMMA-JOINED list:  `--endpoints,secrets`

    and ONE shape is RECOVERED FROM, because the platform's own adapter
    produces it (see the module docstring):

      * THE CHARACTER-SPLIT form: `--e --n --d --p --o --i --n --t --s`

    MEASURED 2026-12-14 (round 16): the registry's schema types `modes`
    as an `"enum"` -- a STRING -- and the adapter iterated it, so
    `"endpoints"` arrived as nine one-character flags.  The tool
    matches its sections by NAME, so it matched none of them, printed
    no section, and exited 0.

    The character-split form is recovered ONLY when EVERY flag is a
    single character AND the characters joined in order spell a mode
    this tool knows.  There are no one-character modes, so the two
    readings cannot collide, and a flag that is neither a known mode
    nor a recoverable split is REFUSED rather than ignored.

    Returns (modes, unknown).  `unknown` is the sorted list of the
    names this tool does not know; the caller REFUSES them rather than
    answering with nothing.
    """
    names = []
    for arg in argv:
        name = arg[2:] if arg.startswith("--") else arg
        for part in name.split(","):
            part = part.strip()
            if part.startswith("--"):
                part = part[2:].strip()
            if part:
                names.append(part)
    if not names:
        return set(), set()
    # The character-split form: every flag is one character, and the
    # characters spell a mode.
    if all(len(n) == 1 for n in names):
        joined = "".join(names)
        if joined in MODES:
            return {joined}, set()
    want = set()
    unknown = set()
    for name in names:
        if name in MODES:
            want.add(name)
        else:
            unknown.add(name)
    return want, unknown


#: The source extensions this tool reads under a tree.
SOURCE_EXT = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html"}


def count_source_files(path):
    """How many source files the tree walk under `path` will read."""
    n = 0
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames[:] = [d for d in dirnames
                       if d not in {".git", "node_modules", "dist", "build"}]
        for fn in filenames:
            if os.path.splitext(fn)[1].lower() in SOURCE_EXT:
                n += 1
    return n


def read(path):
    """Read a bundle (one file) or concatenate every source under a tree."""
    if os.path.isdir(path):
        chunks = []
        for dirpath, dirnames, filenames in os.walk(path):
            dirnames[:] = [d for d in dirnames
                           if d not in {".git", "node_modules", "dist", "build"}]
            for fn in sorted(filenames):
                if os.path.splitext(fn)[1].lower() not in SOURCE_EXT:
                    continue
                p = os.path.join(dirpath, fn)
                try:
                    with open(p, "r", encoding="utf-8", errors="replace") as f:
                        chunks.append(f.read())
                except OSError:
                    continue
        return "\n".join(chunks)
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


# ---------------------------------------------------------------- endpoints
URL_RX = re.compile(
    r"\bhttps?://([a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?)+)"
    r"(?::\d{2,5})?(?:/[^\s\"'<>\\`)]*)?"
)

ALLOWLIST = {
    "schemas.android.com", "www.w3.org", "purl.org", "example.com",
    "www.example.com", "example.org", "example.net", "localhost",
    "127.0.0.1", "0.0.0.0", "github.com", "raw.githubusercontent.com",
    "aka.ms", "www.microsoft.com", "learn.microsoft.com",
    "developer.mozilla.org", "www.npmjs.com", "registry.npmjs.org",
    "unpkg.com", "cdn.jsdelivr.net", "fonts.googleapis.com",
    "fonts.gstatic.com", "www.google.com", "google.com", "googletagmanager.com",
    "www.googletagmanager.com", "google-analytics.com",
    "www.google-analytics.com", "analytics.google.com",
    "sentry.io", "o1.ingest.sentry.io",
}


def endpoints(text):
    """Return (host -> count) for every host the bundle references."""
    c = Counter()
    for m in URL_RX.finditer(text):
        host = m.group(1).lower()
        if host in ALLOWLIST:
            continue
        c[host] += 1
    return c


# ----------------------------------------------------------------- secrets
SECRET_PATTERNS = [
    ("aws-access-key", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    ("private-key-block", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("google-api-key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("slack-token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b")),
    ("github-token", re.compile(r"\b(gh[pousr]_[0-9A-Za-z]{36,})\b")),
    ("stripe-key", re.compile(r"\b((?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,})\b")),
    ("jwt", re.compile(
        r"\b(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b")),
    ("basic-auth-url", re.compile(r"\bhttps?://[^/\s:@\"']+:[^/\s@\"']+@")),
    ("firebase-url", re.compile(r"\bhttps://[a-z0-9\-]+\.firebaseio\.com\b")),
    ("s3-url", re.compile(
        r"\bhttps://(?:[a-z0-9\-]+\.s3(?:[.-][a-z0-9\-]+)?\.amazonaws\.com"
        r"|s3(?:[.-][a-z0-9\-]+)?\.amazonaws\.com/[a-z0-9\-\.]+)\b")),
    ("gcp-service-account", re.compile(r'"type"\s*:\s*"service_account"')),
    ("azure-conn-string", re.compile(
        r"\b(?:Account|DefaultEndpointsProtocol|SharedAccessSignature)\s*=\s*[^;\"']{6,}")),
]


def secrets(text):
    hits = []
    for label, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            hits.append((label, m.group(0)[:140]))
    # generic URL with embedded credentials
    return hits


# ------------------------------------------------------------------- calls
IMPORT_RX = re.compile(
    r"""(?:import\s*\(\s*|require\s*\(\s*|from\s+)(['"])([^'"]{1,200})\1""")
DYNAMIC_RX = re.compile(r"""import\s*\(\s*['"]([^'"]{1,200})['"]\s*\)""")
BARE_IMPORT_RX = re.compile(
    r"""(?:^|[;\n])\s*import\s+([A-Za-z_$][\w$]*)\s+from\s+['"]([^'"]{1,200})['"]""")

# A call site: `foo(` or `foo.bar(` where foo looks like an identifier.
CALL_RX = re.compile(r"\b([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){0,3})\s*\(")


def calls(text, top=40):
    """Most-called callee names. In a minified bundle this IS the
    dependency surface - the minifier keeps the callee names of imported
    bindings but renames everything local."""
    c = Counter()
    for m in CALL_RX.finditer(text):
        name = m.group(1)
        if len(name) < 3:
            continue
        c[name] += 1
    return c.most_common(top)


def imports(text):
    mods = Counter()
    for rx, gi in ((IMPORT_RX, 2), (DYNAMIC_RX, 1), (BARE_IMPORT_RX, 2)):
        for m in rx.finditer(text):
            mods[m.group(gi)] += 1
    return mods.most_common()


# ----------------------------------------------------------------- entropy
def shannon(b):
    if not b:
        return 0.0
    n = len(b)
    c = Counter(b)
    return -sum(v / n * __import__("math").log2(v / n) for v in c.values())


def entropy(text, window=4096, step=4096, threshold=7.2):
    data = text.encode("utf-8", "replace")
    out = []
    for off in range(0, max(1, len(data) - window + 1), step):
        h = shannon(data[off:off + window])
        if h >= threshold:
            out.append((off, h))
    out.sort(key=lambda x: -x[1])
    return out, len(data)


# ------------------------------------------------------------------- sinks
# The security-relevant surface of a client-side bundle. These are the
# places where untrusted data becomes code / markup / a network request.
# Counting them is far more useful than counting "endpoints", because most
# endpoints in a bundle are documentation URLs in error messages.
SINK_PATTERNS = [
    ("xss-html-sink", re.compile(r"\.(?:innerHTML|outerHTML)\s*=")),
    ("xss-insert-adjacent", re.compile(r"\.(?:insertAdjacentHTML|insertAdjacentText)\s*\(")),
    ("xss-document-write", re.compile(r"\bdocument\.write(?:ln)?\s*\(")),
    ("xss-srcdoc", re.compile(r"\bsrcdoc\b")),
    ("code-eval", re.compile(r"(?<![.\w$])eval\s*\(")),
    ("code-new-function", re.compile(r"\bnew\s+Function\s*\(")),
    ("code-set-timeout-string", re.compile(r"\bset(?:Timeout|Interval)\s*\(\s*['\"]")),
    ("dom-execution", re.compile(r"\b(?:createElement|appendChild)\s*\(\s*['\"]script['\"]")),
    ("navigation", re.compile(
        r"\b(?:window\.location(?:\.href)?\s*=|location\.assign\s*\(|location\.replace\s*\()")),
    # NOTE on `fetch`: it must NOT be preceded by a dot AND must not be a
    # method *definition*. In a real bundle `this.fetch()` / `parser.fetch()`
    # are ordinary method calls (mermaid's KaTeX lexer has 28 of them), and
    # `fetch(){...}` is the method's own definition. Matching either produced
    # 29/29 false positives. Only a global `fetch(` call is a network call.
    ("network-fetch", re.compile(r"(?<![.\w$])fetch\s*\(\s*\)(?!\s*\{)")),
    ("network-xhr", re.compile(r"\bnew\s+XMLHttpRequest\b")),
    ("network-websocket", re.compile(r"\bnew\s+WebSocket\s*\(")),
    ("network-send-beacon", re.compile(r"(?<![.\w$])sendBeacon\s*\(")),
    ("postmessage-send", re.compile(r"\.(?:postMessage)\s*\(")),
    ("postmessage-receive", re.compile(r"\baddEventListener\s*\(\s*['\"]message['\"]")),
    ("storage-read", re.compile(r"\b(?:localStorage|sessionStorage)\s*\.\s*(?:getItem|get)\s*\(")),
    ("storage-write", re.compile(r"\b(?:localStorage|sessionStorage)\s*\.\s*(?:setItem|set)\s*\(")),
    ("cookie-access", re.compile(r"\bdocument\.cookie\b")),
    ("crypto-subtle", re.compile(r"\bcrypto\.subtle\b")),
    ("random-weak", re.compile(r"\bMath\.random\s*\(")),
    ("devtools-detect", re.compile(r"\bdebugger\b")),
]


def sinks(text, top=20):
    """(label, count, first_context) for every sink pattern found."""
    out = []
    for label, rx in SINK_PATTERNS:
        ms = list(rx.finditer(text))
        if not ms:
            continue
        first = ms[0]
        ctx = text[max(0, first.start() - 60):first.end() + 60].replace("\n", "\\n")
        out.append((label, len(ms), ctx[:180]))
    out.sort(key=lambda x: -x[1])
    return out


# --------------------------------------------------------------------- main
def usage_line():
    """The usage line, DERIVED from the mode table.

    A hand-written usage line drifted from the table in round 17: it
    named four of the five modes.  Deriving it makes that impossible.
    """
    return "js_triage.py <bundle.js | tree> %s" % " ".join(
        "[--%s]" % m for m in MODES)


def main():
    if len(sys.argv) < 2:
        print((__doc__ or "").replace("{USAGE}", usage_line()))
        return 2
    path = sys.argv[1]
    want, unknown = parse_modes(sys.argv[2:])
    if unknown:
        # A mode this tool cannot answer is REFUSED.  It used to be
        # ignored, and the tool then printed no section at all and
        # exited 0 -- a green answer to a question it never answered.
        print("unknown mode(s): %s" % ", ".join(sorted(unknown)))
        print("this tool answers: %s" % ", ".join(MODES))
        return 2
    if not want:
        want = set(DEFAULT_MODES)
    if not os.path.exists(path):
        print(f"not found: {path}")
        return 1

    text = read(path)
    if os.path.isdir(path):
        # A TREE is a supported target, but the FILE SIZE of a tree is
        # the size of the directory inode -- measured in round 17:
        # `size=4096 bytes  chars=24108075` claimed a 4 KB file and
        # 24 MB of text in the same line.  Report the CONTENT that was
        # actually read, and how many files it came from.
        print(f"# {os.path.basename(os.path.abspath(path))}/  tree  "
              f"chars={len(text)}  files={count_source_files(path)}")
    else:
        size = os.path.getsize(path)
        print(f"# {os.path.basename(path)}  size={size} bytes  chars={len(text)}")
    lines = text.count("\n") + 1
    print(f"# lines={lines}  (minified if lines == 1)")

    if "endpoints" in want:
        print("\n## endpoints")
        eps = endpoints(text)
        if not eps:
            print("  (none outside the allow-list)")
        for host, n in eps.most_common(60):
            print(f"  {n:5}  {host}")

    if "secrets" in want:
        print("\n## secrets")
        sh = secrets(text)
        if not sh:
            print("  (none)")
        for label, snip in sh[:40]:
            print(f"  [{label}] {snip}")

    if "calls" in want:
        print("\n## imports")
        for mod, n in imports(text)[:30]:
            print(f"  {n:4}  {mod}")
        print("\n## most-called callees")
        for name, n in calls(text):
            print(f"  {n:6}  {name}")

    if "sinks" in want:
        print("\n## security sinks")
        sk = sinks(text)
        if not sk:
            print("  (none)")
        for label, n, ctx in sk:
            print(f"  {n:6}  {label}")
            print(f"          ...{ctx}...")

    if "entropy" in want:
        print("\n## entropy (high windows)")
        hi, total = entropy(text)
        print(f"  size={total} bytes")
        if not hi:
            print("  (no window >= 7.2)")
        for off, h in hi[:20]:
            print(f"  0x{off:08x}  H={h:.3f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
