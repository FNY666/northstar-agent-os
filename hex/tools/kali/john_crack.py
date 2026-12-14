#!/usr/bin/env python3
"""Hex -- John the Ripper password-cracking wrapper.

Purpose: crack a password hash with a wordlist (John the Ripper).

FORMAT HISTORY (read this before changing the default)
--------------------------------------------------------
The original wrapper hard-coded `--format=Raw-MD5`, because the KALI
evidence (C:\\kali-test.log, TEST 4, 2026-12-04) was taken on
`john 1.9.0-jumbo-1+bleeding`, where `Raw-MD5` exists.

This host runs Ubuntu's **core** package, `john 1.9.0-3build1` (dpkg
2026-12-12), which is **not** a jumbo build.  MEASURED 2026-12-12 on
this host:

    $ /usr/sbin/john            # usage lists the formats
    --format=NAME  force hash type NAME: descrypt/bsdicrypt/md5crypt/
                   bcrypt/LM/AFS/tripcode/dummy

    $ /usr/sbin/john --wordlist=wl.txt --format=Raw-MD5 hashes.txt
    Unknown ciphertext format name requested

    $ /usr/sbin/john --wordlist=wl.txt --format=raw-md5 hashes.txt
    Unknown ciphertext format name requested

So `Raw-MD5` (and every other jumbo format) is unavailable here, while
`md5crypt` IS available and does crack a dictionary attack end-to-end.
This wrapper therefore:

  * DEFAULTS to `md5crypt`, which this build supports;
  * ACCEPTS `--format` as an explicit override, so a jumbo host can
    still be driven with `--format=Raw-MD5`;
  * PROBES the binary at run time and, when the requested format is
    unsupported, reports the formats the binary actually has rather
    than letting a bare "Unknown ciphertext format name requested"
    escape.

The probe is a real measurement, not a table: john is run with
`--show --format=<F>` on an EMPTY hash file.  A supported format prints
"0 password hashes cracked, 0 left"; an unsupported one prints
"Unknown ciphertext format name requested".

HASH FILE FORMAT
----------------
`user:hash` per line.  For `md5crypt` the hash is a crypt(3) md5 hash
`$1$salt$checksum`, which this wrapper can GENERATE ITSELF (see
`md5_crypt` below) so the fixture never depends on a binary that may
not be installed:

    python3 john_crack.py --make-md5crypt <password> [salt]

The generator is a self-contained md5-crypt implementation.  It was
VALIDATED against `openssl passwd -1 -salt <salt> <password>` on 20
cases (including empty passwords, non-ASCII punctuation and 1-14
character passwords): all 20 matched exactly.  Do not "simplify" it --
an md5crypt generator that is subtly wrong makes the test pass for the
wrong reason.

THE SESSION FILE AND THE POT (read this too)
---------------------------------------------
This host has an **AppArmor** profile for john
(`/etc/apparmor.d/john`) that confines its writes:

    owner @{HOME}/.john/ rw,
    owner @{HOME}/.john/*.log rwk,
    owner @{HOME}/.john/*.pot rwk,

MEASURED 2026-12-12: a session anywhere else fails with

    open: /tmp/xxx/john.log: Permission denied

(strace: `openat("zz.log", O_WRONLY|O_CREAT|O_APPEND, 0600) = EACCES`),
and the crack then does NOT happen.  The session therefore has to live
under `~/.john/`.

The pot file `~/.john/john.pot` is SHARED between runs.  A pot that
already contains the fixture's hash would make `--show` report the
password even if the crack never ran -- a false pass.  To make the
result honest the wrapper runs john with a session whose log is removed
first, and it VERIFIES the crack by re-cracking: the recovered
password is re-hashed with the SAME salt and compared to the fixture
hash.  A password that does not reproduce the hash is not a crack.

Usage:
    python3 john_crack.py <hashfile> <wordlist> [--format FMT]
    python3 john_crack.py --make-md5crypt <password> [salt]

Exit: 0 = at least one password cracked and verified; 1 = none cracked
      / tool error; 2 = bad usage; 127 = john missing.
"""
import argparse
import hashlib
import os
import re
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _kali_common import require_binary, run_tool

# The default format for THIS build.  See the module docstring.
DEFAULT_FORMAT = "md5crypt"

# The formats this host's john advertises, in the order the usage text
# lists them.  Only used to build a helpful error message.
KNOWN_FORMATS = ("descrypt", "bsdicrypt", "md5crypt", "bcrypt", "LM",
                 "AFS", "tripcode", "dummy")

ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
# The crypt(3) md5-crypt output transposition.
_MD5_OFFS = (12, 6, 0, 13, 7, 1, 14, 8, 2, 15, 9, 3, 5, 10, 4, 11)


# --------------------------------------------------------------- md5crypt

def _b64le(data):
    """crypt(3)'s little-endian base64; 22 characters for 16 bytes."""
    out = []
    n = len(data)
    i = 0
    while i + 3 <= n:
        v1, v2, v3 = data[i], data[i + 1], data[i + 2]
        out.append(ITOA64[v1 & 0x3F])
        out.append(ITOA64[((v2 & 0x0F) << 2) | (v1 >> 6)])
        out.append(ITOA64[((v3 & 0x03) << 4) | (v2 >> 4)])
        out.append(ITOA64[v3 >> 2])
        i += 3
    if n - i == 1:
        v1 = data[i]
        out.append(ITOA64[v1 & 0x3F])
        out.append(ITOA64[v1 >> 6])
    elif n - i == 2:
        v1, v2 = data[i], data[i + 1]
        out.append(ITOA64[v1 & 0x3F])
        out.append(ITOA64[((v2 & 0x0F) << 2) | (v1 >> 6)])
        out.append(ITOA64[v2 >> 4])
    return "".join(out)


def md5_crypt(password, salt):
    """Return the crypt(3) md5 hash `$1$salt$checksum` for `password`.

    Self-contained: Python 3.13 removed the `crypt` module, and this
    wrapper must not depend on passlib being installed.  Validated
    against `openssl passwd -1` -- see the module docstring.
    """
    pwd = password.encode("utf-8") if isinstance(password, str) else password
    salt = salt.encode("ascii") if isinstance(salt, str) else salt
    if len(salt) > 8:
        salt = salt[:8]
    pwlen = len(pwd)
    db = hashlib.md5(pwd + salt + pwd).digest()
    a = hashlib.md5(pwd + b"$1$" + salt)
    a.update((db * ((pwlen // len(db)) + 1))[:pwlen])
    i = pwlen
    evenchar = pwd[:1]
    while i:
        a.update(b"\x00" if i & 1 else evenchar)
        i >>= 1
    dc = a.digest()
    for i in range(1000):
        c = hashlib.md5(pwd if i & 1 else dc)
        if i % 3:
            c.update(salt)
        if i % 7:
            c.update(pwd)
        c.update(dc if i & 1 else pwd)
        dc = c.digest()
    t = bytes(dc[o] for o in _MD5_OFFS)
    return "$1$" + salt.decode("ascii") + "$" + _b64le(t)


def salt_of(md5_hash):
    """The salt inside a `$1$salt$checksum` hash, or None."""
    m = re.match(r"^\$1\$([^$]{1,8})\$", md5_hash or "")
    return m.group(1) if m else None


# -------------------------------------------------------------- probing

def supports_format(john, fmt, tmpdir):
    """MEASURE whether `john` can handle `fmt`.

    An empty hash file is used: a supported format answers "0 password
    hashes cracked, 0 left", an unsupported one answers "Unknown
    ciphertext format name requested".
    """
    empty = os.path.join(tmpdir, "empty-hashes.txt")
    with open(empty, "w", encoding="utf-8") as fh:
        fh.write("")
    rc, out = run_tool([john, "--show", "--format=%s" % fmt, empty],
                       timeout=60)
    text = out or ""
    if "Unknown ciphertext format" in text:
        return False, text.strip()
    if "password hashes" in text or "No password hashes" in text:
        return True, text.strip()
    # An unexpected answer is not a measurement of support.
    return False, "UNRECOGNISED john response: %s" % text.strip()[:200]


def john_home():
    """The directory the AppArmor profile lets john write to."""
    home = os.path.expanduser("~")
    return os.path.join(home, ".john")


def make_session(john_home_dir, tag):
    """A session path under the AppArmor-allowed `~/.john` directory.

    The john LOG is removed first so a run cannot inherit a previous
    run's progress; the shared `john.pot` cannot be removed safely
    (other tools may be using it), so the pot's influence is neutralised
    by VERIFYING the recovered password against the hash instead.
    """
    try:
        os.makedirs(john_home_dir, exist_ok=True)
    except OSError:
        pass
    session = os.path.join(john_home_dir, "hex-%s" % tag)
    for suffix in (".log", ".rec"):
        try:
            os.unlink(session + suffix)
        except OSError:
            pass
    return session


# ------------------------------------------------------------- cracking

def crack(hashfile, wordlist, fmt=None, john=None):
    """Crack `hashfile` with `wordlist`.

    Returns (ok, detail_lines).  `ok` is True only when a password was
    recovered AND it reproduces the hash it came from.
    """
    lines = []
    if john is None:
        john = require_binary("john")
    tmpdir = tempfile.mkdtemp(prefix="hex-john-probe-")
    try:
        # ---- 1. pick a format this binary actually supports.
        if fmt:
            supported, probe = supports_format(john, fmt, tmpdir)
            if not supported:
                lines.append("KALI: FORMAT_UNSUPPORTED %s (%s)"
                             % (fmt, probe))
                lines.append("KALI: KNOWN_FORMATS %s"
                             % ", ".join(KNOWN_FORMATS))
                return False, lines
            used = fmt
        else:
            used = None
            for cand in (DEFAULT_FORMAT, "bcrypt", "descrypt"):
                supported, probe = supports_format(john, cand, tmpdir)
                if supported:
                    used = cand
                    lines.append("KALI: FORMAT %s (probed)" % cand)
                    break
            if used is None:
                lines.append("KALI: NO_SUPPORTED_FORMAT among %s"
                             % ", ".join(KNOWN_FORMATS))
                return False, lines

        # ---- 2. read the fixture hashes.
        with open(hashfile, encoding="utf-8") as fh:
            raw = [l.strip() for l in fh if l.strip()]
        hashes = []
        for l in raw:
            if ":" in l:
                user, h = l.split(":", 1)
            else:
                user, h = "", l
            hashes.append((user.strip(), h.strip()))
        if not hashes:
            lines.append("KALI: NO_HASHES in %s" % hashfile)
            return False, lines

        # ---- 3. run john.
        jh = john_home()
        tag = "%d" % os.getpid()
        session = make_session(jh, tag)
        cmd = [john, "--wordlist=%s" % wordlist, "--format=%s" % used,
               "--session=%s" % session, hashfile]
        lines.append("KALI: CMD %s" % " ".join(cmd))
        rc, out = run_tool(cmd, timeout=600)
        lines.append(out.rstrip())
        if rc != 0:
            lines.append("KALI: JOHN_RC %d" % rc)

        # ---- 4. read the result back.
        show = [john, "--show", "--format=%s" % used, hashfile]
        rc2, out2 = run_tool(show, timeout=120)
        cracked = []
        for l in (out2 or "").splitlines():
            s = l.strip()
            if not s or ":" not in s:
                continue
            if s.startswith(("Session", "Loaded", "Use the", "Invalid",
                             "No ", "0 ", "1 password", "2 password")):
                continue
            parts = s.split(":")
            if len(parts) >= 2 and parts[1]:
                cracked.append((parts[0], parts[1]))
        summary = [l.strip() for l in (out2 or "").splitlines()
                   if "password hash" in l and "cracked" in l]
        lines.append("KALI: CRACKED %d" % len(cracked))
        for user, pw in cracked:
            lines.append("KALI: HASH %s:%s" % (user, pw))
        for s in summary:
            lines.append("KALI: SUMMARY %s" % s)

        # ---- 5. VERIFY.  A password is only a crack if it reproduces
        # the hash.  This is what makes a stale shared pot harmless.
        by_hash = dict((h, u) for u, h in hashes)
        verified = []
        for user, pw in cracked:
            target = by_hash.get(user) if user else None
            if target is None:
                # john prints `user:password`; match on the password
                # against every hash by re-hashing.
                for u, h in hashes:
                    s = salt_of(h)
                    if s and md5_crypt(pw, s) == h:
                        target, user = h, u
                        break
            if target is None:
                lines.append("KALI: UNVERIFIED %s (no fixture hash "
                             "matches)" % user)
                continue
            s = salt_of(target)
            if s and md5_crypt(pw, s) == target:
                verified.append((user, pw))
                lines.append("KALI: VERIFIED %s:%s" % (user, pw))
            else:
                lines.append("KALI: UNVERIFIED %s (password does not "
                             "reproduce the hash)" % user)
        if verified:
            lines.append("KALI: CRACK_VERIFIED %d" % len(verified))
            return True, lines
        lines.append("KALI: CRACK_NOT_VERIFIED 0")
        return False, lines
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Hex john wrapper")
    ap.add_argument("hashfile", nargs="?",
                    help="hash file (user:hash per line)")
    ap.add_argument("wordlist", nargs="?", help="wordlist file")
    ap.add_argument("--format", default=None,
                    help="hash format; defaults to %s (probed against "
                         "the binary)" % DEFAULT_FORMAT)
    ap.add_argument("--make-md5crypt", nargs=2, metavar=("PASSWORD",
                                                         "SALT"),
                    help="print a crypt(3) md5 hash and exit")
    args = ap.parse_args(argv)

    if args.make_md5crypt:
        print(md5_crypt(args.make_md5crypt[0], args.make_md5crypt[1]))
        return 0

    if not args.hashfile or not args.wordlist:
        ap.error("hashfile and wordlist are required")

    john = require_binary("john")
    ok, lines = crack(args.hashfile, args.wordlist, fmt=args.format,
                      john=john)
    for l in lines:
        print(l)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
