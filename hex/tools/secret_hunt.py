#!/usr/bin/env python3
"""G2 secret/endpoint triage over a decompiled source tree.

Scans for high-signal indicators only (API keys, tokens, private keys, cloud
credentials, hardcoded URLs/hosts). Each hit prints file:line so it is directly
clickable back to the source.

Usage: secret_hunt.py <src-root> [--min-len N]
Exit: 0 for a hunt (a hunt with no hits is a valid result); 2 for a
REFUSED argument; 1 for a missing target.

WRONG INPUT IS ANSWERED, NOT TRACED BACK
----------------------------------------
MEASURED 2026-12-14 (round 17): this tool answered a wrong argument
with a PYTHON TRACEBACK.  `--min-len abc` ->

    ValueError: invalid literal for int() with base 10: 'abc'

and `--min-len` with no value after it ->

    IndexError: list index out of range

and no arguments at all -> the same IndexError, from `sys.argv[1]`.

A traceback is the worst answer a triage tool can give, because it is
not an answer at all: it says nothing about the tree, and it is
indistinguishable from a crash in the matching itself.  A caller who
types a bound the tool cannot read is told NOTHING about what the
bound should be and NOTHING about the tree.

So the arguments are PARSED BY A FUNCTION THAT ANSWERS.  A wrong
`--min-len` is REFUSED with exit 2 and a message that says what the
bound should be; a missing target is REFUSED with exit 2 and a usage
line; and a target that is not a directory is REFUSED with exit 1 and
a message that says what it was.  The hunt itself still exits 0 when
it ran -- "no hits" and "I could not read your bound" are different
answers and must not share an exit code.

THE `--min-len` KNOB, AND WHY IT WAS DEAD
-----------------------------------------
MEASURED 2026-12-14 (round 16): `--min-len` was parsed into the
variable `min_len` and the variable was NEVER READ.  `min_len` appeared
exactly TWICE in this file -- once at the default, once at the parse --
and the AST showed no LOAD of it at all.  The platform PUBLISHES the
knob (`g2.secret_hunt`'s schema declares `min_len`, an integer,
min 4, max 64, default 8), VALIDATES it, INJECTS the default, and
HANDS it to the tool on every single job -- and the tool threw it
away.  MEASURED: `--min-len 4` and `--min-len 64` produced IDENTICAL
output.  A parameter that is accepted, published and ignored is worse
than one that does not exist: the analyst sees the knob in the schema,
turns it, and the answer does not change.

So the knob now DOES something, and what it does is stated:

    `--min-len N` is the SHORTEST CREDENTIAL-SHAPED MATCH that is
    reported.

WHICH LABELS IT APPLIES TO, AND WHY NOT ALL OF THEM.  The bound
applies to the labels that name a credential BY ITS SHAPE:
`aws-access-key`, `github-token`, `stripe-key`, `slack-token`,
`google-api-key`, `private-key-block`, `jwt` and `basic-auth-url`.

It does NOT apply to `credential-literal`, and the reason is MEASURED,
not stylistic.  `credential-literal` is an IDENTIFIER-shaped label: the
pattern deliberately matches plain words ("vendorsecretkey", "TOKEN"),
because decompiled code NAMES the credential that way.  Its length is
therefore not a property of the credential -- a 5-character `TOKEN` is
not a shorter secret, it is a different kind of thing (a variable
name).  MEASURED over the platform's own tree (`tools/`, `tests/`,
`work/samples/web-mermaid`, `work/samples/round4/diva`): 2752
`credential-literal` matches, of which **1254 (46%) are shorter than 8
characters**.  A bound of 8 applied to that label would silently
remove 46% of the platform's own credential findings -- including
every bare `TOKEN` identifier -- which is not a threshold, it is a
different triage.

Nor does the bound apply to the ENDPOINT labels (`http-url`,
`s3-url`, `ws-url`, ...): an endpoint is not a credential, and
bounding its length would hide a short but perfectly real endpoint
behind a knob that has nothing to do with it.

THE DEFAULT IS BEHAVIOUR-PRESERVING, AND THAT IS MEASURED TOO.  Every
shape label's shortest match in the measured corpus is at least 20
characters (`aws-access-key` 20, `private-key-block` 31,
`basic-auth-url` 27, `github-token` 40, `jwt` 96), so the published
default of 8 suppresses NOTHING.  The platform's answer at the default
is the answer it always gave; the knob only bites when a caller asks
for a bound above the shortest shape.

The value is REPORTED in the output, so the answer says which bound
produced it: a hunt at `--min-len 8` and a hunt with no bound are
different answers and the output says which one it is.  A match the
bound hides is COUNTED (`suppressed_by_min_len=`) rather than dropped
in silence -- a hunt that reports "hits=0" when it found three and
suppressed them is a hunt that says "nothing" when it means "nothing
long enough".
"""
import os
import re
import sys

#: The usage line, printed when the arguments cannot be read.
USAGE = "usage: secret_hunt.py <src-root> [--min-len N]"


def parse_args(argv):
    """The arguments, ANSWERED.

    MEASURED 2026-12-14 (round 17): the arguments used to be read
    inline, and a wrong one produced a Python traceback -- a
    `ValueError` from `int()`, an `IndexError` from a missing value
    or a missing target.  A traceback is not an answer.

    Returns `(root, min_len, error)`.  `error` is None when the
    arguments are fine; otherwise it is a message that says what was
    wrong, and the caller refuses with exit 2 rather than hunting.

    The bound is a THRESHOLD, so it is refused when it cannot be one:
    a negative bound and a zero bound are not thresholds (they would
    suppress nothing and everything respectively), and a value that is
    not an integer is not a number at all.
    """
    if not argv:
        return None, None, "no target: %s" % USAGE
    root = argv[0]
    min_len = None
    i = 1
    while i < len(argv):
        arg = argv[i]
        if arg == "--min-len":
            if i + 1 >= len(argv):
                return None, None, ("--min-len needs a value: %s"
                                    % USAGE)
            raw = argv[i + 1]
            try:
                value = int(raw)
            except (TypeError, ValueError):
                return None, None, ("--min-len must be an integer, not %r"
                                    % raw)
            if value < 1:
                return None, None, ("--min-len must be at least 1, not %d"
                                    % value)
            min_len = value
            i += 2
            continue
        if arg.startswith("--min-len="):
            raw = arg.split("=", 1)[1]
            try:
                value = int(raw)
            except (TypeError, ValueError):
                return None, None, ("--min-len must be an integer, not %r"
                                    % raw)
            if value < 1:
                return None, None, ("--min-len must be at least 1, not %d"
                                    % value)
            min_len = value
            i += 1
            continue
        if arg.startswith("--"):
            return None, None, "unknown option %r: %s" % (arg, USAGE)
        # A bare extra word is a second target: the tool hunts ONE tree.
        return None, None, ("expected one target, got %r as well: %s"
                            % (arg, USAGE))
    return root, min_len, None


root, min_len, arg_error = parse_args(sys.argv[1:])
if arg_error is not None:
    print(arg_error)
    sys.exit(2)
if not os.path.exists(root):
    print("not found: %s" % root)
    sys.exit(1)
if not os.path.isdir(root):
    print("not a directory: %s" % root)
    sys.exit(1)

# (label, regex). Kept high-signal on purpose: this is a triage tool, not a scanner.
PATTERNS = [
    # Credential-like literals can be plain words embedded in decompiled
    # code (for example DIVA's "vendorsecretkey") rather than shaped tokens.
    ("credential-literal", re.compile(r"\b[a-zA-Z0-9_-]*(?:api[_-]?key|secret|password|passwd|token)[a-zA-Z0-9_-]*\b", re.I)),
    ("aws-access-key", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    ("private-key-block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("google-api-key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("slack-token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b")),
    ("github-token", re.compile(r"\b(gh[pousr]_[0-9A-Za-z]{36,})\b")),
    ("stripe-key", re.compile(r"\b((?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,})\b")),
    ("jwt", re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b")),
    ("basic-auth-url", re.compile(r"\bhttps?://[^/\s:@\"']+:[^/\s@\"']+@")),
    ("firebase-url", re.compile(r"\bhttps://[a-z0-9\-]+\.firebaseio\.com\b")),
    # AWS S3 in BOTH forms:
    #   path style    https://s3[.REGION].amazonaws.com/BUCKET
    #   virtual host https://BUCKET.s3[.REGION].amazonaws.com
    # The old pattern only matched the virtual-host form.
    ("s3-url", re.compile(
        r"\bhttps://(?:[a-z0-9\-]+\.s3(?:[.-][a-z0-9\-]+)?\.amazonaws\.com"
        r"|s3(?:[.-][a-z0-9\-]+)?\.amazonaws\.com/[a-z0-9\-\.]+)\b")),
    ("meshcentral-url", re.compile(r"\bhttps?://[a-zA-Z0-9.\-]*(?:meshcentral|meshagent)[a-zA-Z0-9.\-]*\b")),
    ("ws-url", re.compile(r"\bwss?://[a-zA-Z0-9.\-]+\b")),
    # Generic HTTP(S) endpoint. Only the HOST is captured, because the path
    # is usually noise. Generic hosts are allow-listed below: XML namespaces
    # and the reserved example domains are not endpoints.
    ("http-url", re.compile(r"\bhttps?://([a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]*[a-zA-Z0-9])?)+)(?::\d{2,5})?(?:/[^\s\"'<>\\]*)?")),
]

# Hosts that are never interesting as "hardcoded endpoints".
URL_HOST_ALLOWLIST = {
    "schemas.android.com", "www.w3.org", "www.w3.org", "purl.org", "ns.adobe.com",
    "example.com", "www.example.com", "example.org", "example.net",
    "localhost", "127.0.0.1", "0.0.0.0",
    "apache.org", "www.apache.org", "opensource.org", "www.opensource.org",
    "github.com", "raw.githubusercontent.com", "gist.github.com",
    "goo.gle", "google.com", "www.google.com", "android.com",
    "developer.android.com", "source.android.com", "android.googlesource.com",
    "jetbrains.com", "youtrack.jetbrains.com", "go.dev", "pkg.go.dev",
    "git-scm.com", "git-lfs.github.com", "hawser.github.com",
    # .NET runtime diagnostic help links (SR.Format / exception messages)
    "aka.ms",
    "www.microsoft.com", "learn.microsoft.com",
}

SKIP_DIRS = {".git", "node_modules", "build", "out", "dist"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".zip", ".jar",
            ".so", ".dex", ".arsc", ".mp3", ".mp4", ".ttf", ".woff", ".woff2", ".pdf"}

#: The labels that name a credential BY ITS SHAPE, and are therefore
#: the ones the `--min-len` bound applies to.
#:
#: `credential-literal` is DELIBERATELY NOT HERE: it is an
#: IDENTIFIER-shaped label -- the pattern matches plain words like
#: "TOKEN" and "vendorsecretkey" -- so its length is not a property of
#: the credential.  MEASURED: 1254 of 2752 `credential-literal`
#: matches in the platform's own tree are shorter than 8 characters,
#: so bounding that label at the published default would silently
#: remove 46% of the platform's own credential findings.  The
#: endpoint labels are not credentials at all.
#:
#: See the module docstring for the whole measurement.
CREDENTIAL_LABELS = frozenset((
    "aws-access-key", "github-token", "stripe-key", "slack-token",
    "google-api-key", "private-key-block", "jwt", "basic-auth-url",
))

hits = []
scanned = 0
suppressed = 0

for dirpath, dirnames, filenames in os.walk(root):
    dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
    for fn in filenames:
        ext = os.path.splitext(fn)[1].lower()
        if ext in SKIP_EXT:
            continue
        p = os.path.join(dirpath, fn)
        try:
            if os.path.getsize(p) > 4_000_000:
                continue
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                for lineno, line in enumerate(f, 1):
                    scanned += 1
                    for label, rx in PATTERNS:
                        for m in rx.finditer(line):
                            # THE LENGTH BOUND, ON THE CREDENTIAL
                            # LABELS ONLY.  This is the whole of what
                            # `--min-len` does, and it is applied HERE
                            # -- where the match's length is known --
                            # rather than after the fact, so the count
                            # in the output is the count of the hits
                            # that were actually reported.
                            #
                            # A match the bound HIDES is COUNTED, not
                            # dropped in silence: a hunt that reports
                            # "hits=0" when it found three and
                            # suppressed them is a hunt that says
                            # "nothing" when it means "nothing long
                            # enough".
                            if (min_len is not None
                                    and label in CREDENTIAL_LABELS
                                    and len(m.group(0)) < min_len):
                                suppressed += 1
                                continue
                            if label == "http-url":
                                host = m.group(1).lower()
                                if host in URL_HOST_ALLOWLIST:
                                    continue
                                # only report the host + first path segment
                                snippet = m.group(0)[:120]
                            else:
                                snippet = m.group(0)[:120]
                            hits.append((label, p, lineno, snippet))
        except Exception:
            continue

print(f"scanned_lines={scanned} files_walked={root}")
# THE BOUND IS PART OF THE ANSWER.  A hunt at `--min-len 8` and a hunt
# with no bound are DIFFERENT answers, and the output has to say
# which one it is -- otherwise the count cannot be interpreted.
print(f"min_len={min_len if min_len is not None else 'UNBOUND'}")
print(f"hits={len(hits)}")
print(f"suppressed_by_min_len={suppressed}")
for label, p, lineno, snippet in hits:
    rel = os.path.relpath(p, root)
    print(f"[{label}] {rel}:{lineno}")
    print(f"    {snippet}")
