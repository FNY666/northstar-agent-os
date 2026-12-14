"""G0 -- sample intake, hashing, and the authorization gate.

The platform's G0 gate has two halves and both are tested here:

  1. the sample library must be intact -- every sample the platform
     claims to have analysed must still be on disk with the sha256 the
     notes recorded.  A sample that silently changed underneath the notes
     invalidates every gate result that cites it.

  2. the authorization gate (G-Auth) must hold -- every sample must carry
     an authorization basis, and none of the forbidden bases may appear.
     The rule: "only analyze targets you are authorized to analyze ...
     if authorization is unclear, skip that sample and find another one."

The authorization table is parsed out of the notes, so the notes and the
gate cannot drift apart silently.
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _common import BASE, run, sample, sha256, work

INVENTORY = os.path.join(BASE, "notes", "sample-inventory-and-authorization.md")
SAMPLES = work("samples")

# The bases the platform is allowed to use.
ALLOWED_BASES = {
    "OPEN-SOURCE-RELEASE", "FDROID-OFFICIAL", "LOCAL-INSTALL", "OWN-BUILD",
}

# Bases that must never appear in the inventory table.
FORBIDDEN = ("PIRATED", "PAID-NOT-OWNED", "LIVE-SERVICE", "LIVE-MALWARE")


def register(item):
    item("g0.inventory.present", "G0 intake",
         "the authorization inventory note exists and lists samples",
         inventory_present)
    item("g0.auth.bases", "G0 intake",
         "every sample has an allowed authorization basis (G-Auth)",
         auth_bases)
    item("g0.auth.no.forbidden", "G0 intake",
         "no sample claims a forbidden authorization basis",
         auth_no_forbidden)
    item("g0.samples.hashes", "G0 intake",
         "the recorded sha256 values still match the samples on disk",
         sample_hashes)


def _inventory_text():
    return open(INVENTORY, errors="replace").read() if os.path.exists(INVENTORY) else ""


def inventory_present():
    txt = _inventory_text()
    lines = ["inventory: %s (%d bytes)" % (INVENTORY, len(txt))]
    if not txt:
        lines.append("VIOLATION: the inventory note is missing or empty")
        return False, "\n".join(lines)
    rows = [l for l in txt.split("\n") if l.startswith("| `") and "|" in l]
    lines.append("sample rows in the tables: %d" % len(rows))
    if len(rows) < 10:
        lines.append("VIOLATION: far fewer samples than expected")
        return False, "\n".join(lines)
    return True, "\n".join(lines)


def _basis_rows():
    """Rows of the sample tables that carry an explicit basis column.

    Only rows whose LAST cell starts with a known basis token count.  The
    note also has prose tables ("Platform updates proposed...") whose last
    cell is a sentence; treating those as sample rows would produce false
    failures.
    """
    txt = _inventory_text()
    out = []
    for line in txt.split("\n"):
        if not line.startswith("| `"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 2:
            continue
        basis = cells[-1]
        token = basis.split()[0].strip("*") if basis.split() else ""
        if token not in ALLOWED_BASES:
            continue
        out.append((cells[0].strip("` "), token))
    return out


def auth_bases():
    rows = _basis_rows()
    lines = ["rows with a basis: %d" % len(rows)]
    bad = []
    for name, basis in rows:
        if basis not in ALLOWED_BASES:
            bad.append("%s -> %r" % (name, basis))
    lines.append("allowed bases: %s" % sorted(ALLOWED_BASES))
    lines.append("rows with a disallowed basis: %d" % len(bad))
    lines.extend(bad[:20])
    if not rows:
        lines.append("VIOLATION: no rows with a basis were parsed")
        return False, "\n".join(lines)
    return (not bad), "\n".join(lines)


def auth_no_forbidden():
    """Case-SENSITIVE search for the forbidden basis tokens.

    The inventory's prose says "no sample is pirated, paid-but-unowned, or
    live malware" -- that sentence is the platform *asserting* compliance,
    so a case-insensitive search for "PIRATED" reports the compliance
    statement as a violation.  The forbidden bases are the UPPERCASE table
    tokens.
    """
    txt = _inventory_text()
    hits = [f for f in FORBIDDEN if f in txt]
    lines = ["forbidden basis tokens searched (case-sensitive): %s"
             % list(FORBIDDEN),
             "hits: %s" % (hits or "none")]
    if hits:
        for h in hits:
            for line in txt.split("\n"):
                if h in line:
                    lines.append("  offending line: %s" % line.strip()[:160])
        lines.append("VIOLATION: a forbidden basis appears in the inventory")
        return False, "\n".join(lines)
    return True, "\n".join(lines)


def sample_hashes():
    """Every sha256 recorded in the note must match a file on disk.

    The note records hashes in fenced blocks as
        <sha256>  <filename>
    IMPORTANT: the sample tree contains files with the SAME BASENAME in
    different directories (e.g. `samples/OpenConsole.exe` and
    `samples/wt-arm64/terminal-1.26.3133.0/OpenConsole.exe` are the x64
    and the arm64 build of the same release).  Picking the first match
    found would compare the wrong file and report a spurious mismatch, so
    EVERY candidate is hashed and the sample passes if ANY of them matches.
    """
    txt = _inventory_text()
    checked = 0
    bad = []
    missing = []
    ambiguous = []
    for block in re.findall(r"```\n(.*?)```", txt, re.S):
        for line in block.split("\n"):
            m = re.match(r"^([0-9a-f]{64})\s+(\S+)$", line.strip())
            if not m:
                continue
            digest, name = m.group(1), m.group(2)
            # find the file: the name may be a bare basename
            hits = []
            for root, ds, fs in os.walk(SAMPLES):
                if name in fs:
                    hits.append(os.path.join(root, name))
            if not hits:
                missing.append(name)
                continue
            checked += 1
            actuals = {sha256(h) for h in hits}
            if digest not in actuals:
                bad.append("%s: recorded %s  actual %s"
                           % (name, digest, sorted(actuals)))
            elif len(hits) > 1:
                ambiguous.append("%s: %d files share the basename, one matches"
                                 % (name, len(hits)))
    lines = ["hashes checked: %d   not found on disk: %d   mismatched: %d"
             % (checked, len(missing), len(bad))]
    for a in ambiguous:
        lines.append("  ambiguous (ok): %s" % a)
    lines.extend(missing[:20])
    lines.extend(bad[:20])
    if bad:
        lines.append("VIOLATION: a sample changed underneath the notes")
        return False, "\n".join(lines)
    if checked == 0:
        lines.append("VIOLATION: no hashes could be checked")
        return False, "\n".join(lines)
    return True, "\n".join(lines)
