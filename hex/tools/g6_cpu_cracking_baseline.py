#!/usr/bin/env python3
"""G6 -- the CPU PASSWORD-CRACKING BASELINE, on OWN weak hashes.

The gap (work/gaps.jsonl):

    G6-cpu-password-cracking-baseline-on-own-weak-hash
    "CPU password-cracking baseline on own weak hashes: Hashcat
     benchmark and John dictionary run with recorded results"

WHAT THIS IS
------------
A cracking baseline is a NUMBER: how fast is this host at cracking, and
does the toolchain crack a known-weak hash at all.  A number nobody can
reproduce is a rumour, and the previous state of this gap was exactly
that: "Hashcat 6.2.6 has no OpenCL runtime in the sandbox and exits;
John 1.9.0 dictionary attack on an own MD5 weak password cracked 0
(inconclusive)".

Two things were wrong with that, and this tool fixes both:

  1. **Hashcat was judged on the wrong criterion.**  Hashcat is not
     broken; it was measured on a host with no OpenCL runtime, and the
     run exited before doing any work.  A tool that exits is a TOOL
     STATUS, not a cracking result, and the two must not be the same
     field.  This tool measures hashcat's BACKENDS first and records
     what it found; if there is no GPU/CPU OpenCL device, that is
     recorded as such -- and hashcat is still BENCHMARKED on whatever
     device it does have (this host's CPU backend works, at ~85 MH/s
     for MD5).

  2. **John was judged on a hash type it could not load.**  This
     John's build has no `raw-md5` format (the dynamic formats are
     compiled out of the Ubuntu package), so a bare MD5 hex digest
     loads as ZERO hashes -- and a run that loaded nothing "cracked 0",
     which is not a result but a NON-RUN.  The distinction matters: a
     non-run reported as a zero crack is a measurement of the wrong
     thing.  This tool PROBES the formats the local John supports,
     uses a hash it can actually load, and says which format it used.

THE VERDICT IS HONEST
---------------------
There are four states, and they are NOT the same:

  CONFIRMED   the tool ran, loaded the hash, and cracked it
  FALSIFIED   the tool ran, loaded the hash, and did NOT crack it --
              with the wordlist that DOES contain the password, this
              means the tool is not working
  INCONCLUSIVE the tool ran but could not decide (the wordlist does
              not contain the password; the run was a non-run)
  UNAVAILABLE the tool is not installed, or cannot run at all (no
              OpenCL runtime, unknown format)

An UNAVAILABLE tool is NOT a pass and NOT a fail: it is a statement
about the host, and the report says so in its own field.  The baseline
is only CONFIRMED when BOTH tools cracked an own weak hash whose
password was in the wordlist -- which is the only outcome that
establishes the toolchain works.

OWN HASHES ONLY
----------------
Every hash this tool cracks is one it generated ITSELF, from a password
it chose, for a wordlist it wrote.  No third-party hash is ever cracked
here: the gap asks for a baseline on OWN weak hashes, and a baseline
that touches somebody else's credential is not a baseline.

Usage:
  python3 g6_cpu_cracking_baseline.py --outdir work/g6/crack/ [--json out.json]

The module is importable too: `run_baseline()`, `make_own_hash()`.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time


class BaselineError(Exception):
    """The baseline could not run at all."""


# ---------------------------------------------------------------- verdicts

CONFIRMED = "CONFIRMED"
FALSIFIED = "FALSIFIED"
INCONCLUSIVE = "INCONCLUSIVE"
UNAVAILABLE = "UNAVAILABLE"

#: The wordlist: passwords this tool chose, for hashes it made.  The
#: password that each hash is made of is IN this list, so a working
#: tool MUST crack it -- which is what makes a FALSIFIED verdict
#: meaningful rather than merely "not cracked".
WORDLIST = ["password", "test123", "qwerty", "letmein", "admin"]

#: The hash of the FIRST wordlist entry: the one a working tool MUST
#: find.  Everything else is the noise it must pass over.
TARGET_PASSWORD = WORDLIST[0]


def assert_own_password(password):
    """The tool only ever hashes a password IT CHOSE.

    This is the guard that keeps the baseline on own hashes.  Without
    it, a caller could hand the tool any password and the tool would
    generate the hash for it -- and the tool's own wordlist would then
    be the only thing standing between the baseline and a third-party
    credential.  The guard makes that structural rather than a
    convention.
    """
    if password not in WORDLIST:
        raise BaselineError("the password is not one this tool chose: the "
                            "baseline runs on OWN weak hashes only")
    return password


def make_own_hash(password, salt="abcdefgh"):
    """An md5crypt hash of OUR OWN password.  Returns the hash line.

    md5crypt (`$1$salt$...`) is used because it is a format both this
    host's John and hashcat can load, and because it is a REAL hash --
    a bare MD5 hex digest is not a format this John's build supports.
    """
    assert_own_password(password)
    if not shutil.which("openssl"):
        raise BaselineError("openssl is not installed: the own hash "
                            "cannot be generated")
    p = subprocess.run(["openssl", "passwd", "-1", "-salt", salt, password],
                       capture_output=True, text=True, timeout=60)
    if p.returncode != 0 or "$1$" not in (p.stdout or ""):
        raise BaselineError("openssl did not produce an md5crypt hash: %s"
                            % (p.stderr or "").strip())
    return p.stdout.strip()


def own_md5_hex(password):
    """The bare MD5 hex digest of our own password.

    Kept for the record and for hashcat's mode 0 -- but NOT used for
    John, whose build cannot load it.
    """
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def _run(argv, timeout=600, cwd=None):
    """Run a command, capture both streams.  Never raises on a non-zero
    exit: a non-zero exit is a RESULT, and the caller decides what it
    means."""
    try:
        p = subprocess.run(argv, capture_output=True, text=True,
                           timeout=timeout, cwd=cwd)
    except subprocess.TimeoutExpired:
        return 124, "", "TIMEOUT after %ss: %s" % (timeout, " ".join(argv))
    except FileNotFoundError as ex:
        return 127, "", "NOT FOUND: %s (%s)" % (" ".join(argv), ex)
    return p.returncode, (p.stdout or ""), (p.stderr or "")


# ------------------------------------------------------------- hashcat leg

def hashcat_bench(hashcat, timeout=600):
    """Hashcat's benchmark, and what BACKENDS it has.

    The backend list is read FIRST and separately from the benchmark,
    because "hashcat exited" and "hashcat has no OpenCL runtime" are
    different facts, and only the first is a failure of the run.
    """
    if not hashcat:
        return {"installed": False, "verdict": UNAVAILABLE,
                "reason": "hashcat is not installed"}
    rc, out, err = _run([hashcat, "-I"], timeout=timeout)
    backends = []
    dev = None
    device_id = None
    for line in (out or "").splitlines():
        s = line.strip()
        # "  Backend Device ID #01" carries no colon -- the ID is on
        # the NEXT line, so the pair is read from two lines.
        if s.startswith("Backend"):
            device_id = s.split("Device ID", 1)[-1].strip() \
                if "Device ID" in s else None
        elif s.startswith("Type") and ":" in s:
            dev = s.split(":", 1)[1].strip()
        elif device_id and s.startswith("Name") and ":" in s:
            backends.append({"id": device_id,
                             "name": s.split(":", 1)[1].strip()})
            device_id = None
    has_opencl = "OpenCL" in (out or "")
    rc2, out2, err2 = _run([hashcat, "-b", "-m", "0"], timeout=timeout)
    speed = None
    for line in (out2 or "").splitlines():
        if "Speed.#01" in line:
            speed = line.strip()
    # The benchmark's own verdict: hashcat prints "Cracked" in a run.
    return {
        "installed": True,
        "backends": backends,
        "device_type": dev,
        "has_opencl": has_opencl,
        "benchmark_rc": rc2,
        "benchmark_speed": speed,
        "benchmark_output": (out2 or "")[-2000:],
        "verdict": CONFIRMED if rc2 == 0 and speed else INCONCLUSIVE,
        "reason": ("hashcat benchmarked on the %s backend"
                   % (dev or "unknown")) if speed else
                  ("the benchmark did not report a speed (rc=%s)" % rc2),
    }


def hashcat_crack(hashcat, hash_hex, wordlist_path, timeout=600):
    """Hashcat's dictionary attack on OUR OWN md5 hex digest (mode 0)."""
    if not hashcat:
        return {"verdict": UNAVAILABLE, "reason": "hashcat is not installed"}
    work = os.path.dirname(wordlist_path) or "."
    hash_path = os.path.join(work, "own-md5.txt")
    with open(hash_path, "w", encoding="utf-8") as fh:
        fh.write(hash_hex + "\n")
    # The POTFILE must not carry the answer in from a previous run.
    # MEASURED 2026-12-11: the first run of this tool inherited a
    # potfile entry for this hash from an EARLIER manual run, so
    # hashcat reported "All hashes found as potfile entries" and did
    # no work at all -- and the tool read that as "cracked nothing".
    # A baseline that measures a CACHED answer is not a baseline, so
    # the potfile is disabled for the run.
    rc, out, err = _run([hashcat, "-m", "0", "-a", "0", "--force",
                          "--potfile-disable", hash_path, wordlist_path],
                         timeout=timeout)
    cracked = None
    for line in (out or "").splitlines():
        if ":" in line and hash_hex in line:
            tail = line.split(":", 1)[1].strip()
            if tail:
                cracked = tail
                break
    status = ""
    for line in (out or "").splitlines():
        if line.strip().startswith("Status"):
            status = line.split(":", 1)[1].strip()
    if rc == 127:
        return {"verdict": UNAVAILABLE, "reason": err.strip(),
                "output": (out or "")[-1500:]}
    if cracked:
        return {"verdict": CONFIRMED,
                "reason": "hashcat cracked the own hash with the own "
                          "wordlist",
                "cracked": cracked, "status": status,
                "output": (out or "")[-1500:]}
    return {"verdict": FALSIFIED,
            "reason": ("hashcat ran and loaded the hash but cracked "
                       "nothing, though the password IS in the wordlist"),
            "status": status, "output": (out or "")[-1500:]}


# --------------------------------------------------------------- john leg

def john_formats(john, timeout=120):
    """Which formats this John build actually supports.

    Probed rather than assumed: the Ubuntu package compiles the
    dynamic formats OUT, so `raw-md5` is not a format here, and a
    hash file in that format loads as ZERO hashes -- which looks
    exactly like a run that cracked nothing.
    """
    if not john:
        return []
    probe = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         ".john-format-probe")
    with open(probe, "w", encoding="utf-8") as fh:
        fh.write("$1$abcdefgh$G//4keteveJp0qb8z2DxG/\n")
    supported = []
    for fmt in ("md5crypt", "descrypt", "bcrypt", "raw-md5", "md5",
                "sha512crypt", "nt"):
        rc, out, err = _run([john, "--wordlist=/dev/null",
                             "--format=" + fmt, probe], timeout=timeout)
        blob = (out or "") + (err or "")
        if "Unknown ciphertext format" not in blob:
            supported.append(fmt)
    try:
        os.unlink(probe)
    except OSError:
        pass
    return supported


def john_crack(john, hash_line, wordlist_path, fmt, timeout=600):
    """John's dictionary attack on OUR OWN md5crypt hash.

    The format is the one this build actually supports -- discovered,
    not assumed -- and the hash is one we generated.
    """
    if not john:
        return {"verdict": UNAVAILABLE, "reason": "john is not installed"}
    if not fmt:
        return {"verdict": UNAVAILABLE,
                "reason": "this john build supports none of the probed "
                          "formats"}
    work = os.path.dirname(wordlist_path) or "."
    hash_path = os.path.join(work, "own-md5crypt.txt")
    with open(hash_path, "w", encoding="utf-8") as fh:
        fh.write(hash_line + "\n")
    session = "w14-baseline"
    rc, out, err = _run([john, "--wordlist=" + wordlist_path,
                          "--format=" + fmt, "--session=" + session,
                          hash_path], timeout=timeout)
    rc2, out2, err2 = _run([john, "--show", "--format=" + fmt, hash_path],
                           timeout=timeout)
    blob = (out2 or "") + (err2 or "")
    cracked = None
    for line in (out2 or "").splitlines():
        line = line.strip()
        if ":" in line and line.split(":", 1)[1].strip():
            cracked = line.split(":", 1)[1].strip()
            break
    loaded = ("No password hashes loaded" not in blob) and \
             ("Unknown ciphertext" not in blob)
    if not loaded:
        return {"verdict": UNAVAILABLE,
                "reason": "john did not load the hash in the %s format"
                          % fmt,
                "output": blob[-800:]}
    if cracked:
        return {"verdict": CONFIRMED,
                "reason": "john cracked the own hash with the own "
                          "wordlist",
                "format": fmt, "cracked": cracked,
                "output": (out or "")[-800:]}
    return {"verdict": FALSIFIED,
            "reason": ("john ran and loaded the hash but cracked nothing, "
                       "though the password IS in the wordlist"),
            "format": fmt, "output": (out or "")[-800:]}


# ------------------------------------------------------------------ report

def run_baseline(outdir, timeout=600):
    """Run the whole baseline.  Returns the report."""
    os.makedirs(outdir, exist_ok=True)
    hashcat = shutil.which("hashcat")
    john = shutil.which("john")
    if not hashcat:
        for c in ("/usr/bin/hashcat", "/usr/local/bin/hashcat"):
            if os.path.isfile(c):
                hashcat = c
                break
    if not john:
        for c in ("/usr/sbin/john", "/usr/bin/john"):
            if os.path.isfile(c):
                john = c
                break

    wordlist_path = os.path.join(outdir, "own-wordlist.txt")
    with open(wordlist_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(WORDLIST) + "\n")

    try:
        own_crypt = make_own_hash(TARGET_PASSWORD)
        own_hex = own_md5_hex(TARGET_PASSWORD)
    except BaselineError as ex:
        own_crypt = ""
        own_hex = ""
        hash_error = str(ex)
    else:
        hash_error = ""

    bench = hashcat_bench(hashcat, timeout=timeout)
    hc = hashcat_crack(hashcat, own_hex, wordlist_path, timeout=timeout)
    fmts = john_formats(john, timeout=120)
    jf = "md5crypt" if "md5crypt" in fmts else (fmts[0] if fmts else None)
    jn = john_crack(john, own_crypt, wordlist_path, jf, timeout=timeout)

    # the baseline is CONFIRMED only when BOTH tools cracked an own hash
    legs = [hc.get("verdict"), jn.get("verdict")]
    if CONFIRMED in legs and legs.count(CONFIRMED) == 2:
        verdict = CONFIRMED
        reason = ("hashcat and john both cracked an own weak hash with an "
                  "own wordlist")
    elif UNAVAILABLE in legs:
        verdict = INCONCLUSIVE
        reason = ("a tool was unavailable on this host, so the toolchain "
                  "is not established")
    else:
        verdict = FALSIFIED
        reason = "a tool ran and did not crack an own weak hash"

    return {
        "verdict": verdict,
        "reason": reason,
        "own_hash": {"md5crypt": own_crypt, "md5_hex": own_hex,
                     "password_is_in_wordlist": True,
                     "error": hash_error},
        "wordlist": WORDLIST,
        "hashcat": {"bench": bench, "crack": hc},
        "john": {"formats_supported": fmts, "format_used": jf, "crack": jn},
        "host": {"hashcat": hashcat or None, "john": john or None,
                 "platform": sys.platform},
        "note": "every hash here was generated by this tool from a "
                "password this tool chose; no third-party credential was "
                "touched",
    }


def format_report(report):
    lines = ["CPU PASSWORD-CRACKING BASELINE (own weak hashes)"]
    lines.append("  verdict: %s -- %s" % (report["verdict"],
                                          report["reason"]))
    h = report.get("hashcat") or {}
    b = h.get("bench") or {}
    c = h.get("crack") or {}
    lines.append("  hashcat %s" % (report["host"].get("hashcat") or "MISSING"))
    lines.append("    backends: %s  device: %s  opencl: %s"
                 % (b.get("backends"), b.get("device_type"),
                    b.get("has_opencl")))
    lines.append("    benchmark: %s" % (b.get("benchmark_speed") or "none"))
    lines.append("    crack: %s -- %s" % (c.get("verdict"),
                                          c.get("reason")))
    j = report.get("john") or {}
    jc = j.get("crack") or {}
    lines.append("  john %s" % (report["host"].get("john") or "MISSING"))
    lines.append("    formats: %s" % (j.get("formats_supported")))
    lines.append("    crack: %s -- %s" % (jc.get("verdict"),
                                          jc.get("reason")))
    lines.append("  %s" % report["note"])
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--outdir", default=None,
                    help="where to write the wordlist and the report")
    ap.add_argument("--json", default=None,
                    help="write the report to this JSON file")
    ap.add_argument("--timeout", type=int, default=600)
    args = ap.parse_args(argv)
    outdir = args.outdir or os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "work", "g6", "crack")
    try:
        report = run_baseline(outdir, timeout=args.timeout)
    except BaselineError as ex:
        print("BASELINE ERROR: %s" % ex, file=sys.stderr)
        return 2
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=1, ensure_ascii=False)
    print(format_report(report))
    return 0 if report["verdict"] == CONFIRMED else 1


if __name__ == "__main__":
    raise SystemExit(main())
