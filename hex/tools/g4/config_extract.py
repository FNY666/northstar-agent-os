"""G4 -- the CONFIG EXTRACTION FRAMEWORK.

This closes the gap:

    G4-config-parser-framework-extract-config
    "Config parser framework: extract_config(data) -> dict, one parser
     per family"

WHAT THIS IS
------------
A malware family stores its configuration (C2 hosts, ports, keys, mutex
names, bot IDs) somewhere in its binary -- usually encrypted, usually at
a fixed offset, usually with a known scheme.  A *decoder* for one family
knows that scheme.  A *framework* is the thing that:

  1. holds one parser per family, so adding a family does not mean
     rewriting the tool;
  2. knows which family a blob belongs to, so the caller does not have
     to guess;
  3. and answers one question with one call:

         >>> extract_config(data)
         {'family': 'x', 'config': {...}, 'parser': 'x', ...}

THE ENTRY POINT
---------------
`extract_config(data) -> dict` is PURE PYTHON and takes BYTES.  It never
writes a file, never runs a subprocess, and never touches the network.
That matters here for the same reason it matters everywhere else in G4:
the *sample* must not be able to influence its own record.  A decoder
that shelled out to a tool, or that wrote its output somewhere the
sample could reach, would be a channel the sample could tamper with.

So the framework is a LIBRARY, not a pipeline.  The harness (or a
human) does the I/O; the framework does the parsing.

WHY A REGISTRY AND NOT AN IF-ELSE CHAIN
---------------------------------------
Because "one parser per family" is only true if the families are
*enumerable*.  A chain of `if family == "x"` branches is not extensible
without editing the dispatch code, and every such edit is a chance to
break a family that already worked.  The registry here is a dict from a
family name to a parser object, and the parsers each carry:

  * `name`      -- the family it handles
  * `matches`   -- a predicate over the raw bytes: "is this blob mine?"
  * `parse`     -- bytes -> dict of configuration fields

The dispatch order is the order of registration, and each parser's
`matches` is asked in turn.  A parser that matches gets to parse.  A
blob that no parser claims is NOT an error and NOT a guess: it comes
back as `{'family': None, 'config': {}, 'matched_by': None, ...}` --
the "UNKNOWN" result.  Guessing a family is how a decoder framework
produces confident nonsense, and the framework reports the honest
answer instead.

THE UNKNOWN RESULT IS A RESULT
------------------------------
An empty dict and "no parser matched" are DIFFERENT facts, and the
return value keeps them apart: `family: None` means "no parser claimed
this blob", while a parser that matched but found no fields returns
`family: <name>, config: {}` -- "this IS a valid blob of family X and
family X's fields are simply not there".  A caller that only checks
"is the config empty?" would treat those two the same, and so does a
decoder that reports "nothing found" for a blob of a family it cannot
read.  That distinction is the difference between "this sample has no
configuration" and "this tool does not understand this sample".

THE PARSERS HERE
----------------
Each parser is a REAL family shape, built to be self-authored and
testable without anyone's malware:

  * `xrat`    -- a config at a fixed offset, XOR-obfuscated with a
                 single-byte key, RC4-encrypted, with a length prefix.
                 (the shape of a very large family of small remote-access
                 trojans)
  * `vimba`   -- a config block at a fixed offset, AES-256-CBC with a
                 key and IV stored in a fixed-size header, and the
                 plaintext carrying `key=value` lines.
  * `plain_kv`-- the simplest possible shape: `key=value` lines, no
                 encryption.  It is here so that the framework's
                 *dispatch* is testable against a blob whose parsing
                 cannot be ambiguous, and so the "plaintext config"
                 family is a real entry rather than a special case.

A NOTE ON THE CRYPTO
---------------------
`pycryptodome` provides AES and RC4.  It is used **if present**; if it
is not, the AES family reports `unsupported` rather than silently
returning an empty config, because "the library is missing" and "the
blob has no fields" are different facts and the framework says which.

The parsers are also written so that a missing crypto library degrades
one family and not the others.
"""
import hashlib
import re
import struct

try:                                    # pragma: no cover - env dependent
    from Crypto.Cipher import AES, ARC4
    HAVE_CRYPTO = True
except ImportError:                     # pragma: no cover - env dependent
    AES = None
    ARC4 = None
    HAVE_CRYPTO = False


# ---------------------------------------------------------------- helpers

def _xor(data, key):
    """XOR `data` with the single byte `key`."""
    if not key:
        return data
    k = key & 0xFF
    return bytes(b ^ k for b in data)


def _rc4(data, key):
    """RC4.  `Crypto.Cipher.ARC4` when it is there, otherwise the
    textbook KSA/PRGA so the family still works without the library."""
    if HAVE_CRYPTO and ARC4 is not None:
        return ARC4.new(key).decrypt(data)
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray()
    i = j = 0
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(byte ^ S[(S[i] + S[j]) & 0xFF])
    return bytes(out)


def _aes_cbc_decrypt(data, key, iv):
    """AES-256-CBC decrypt.  Returns None when the crypto library is
    absent or the input is not a whole number of blocks -- never a
    partial result, which would be a plausible-looking wrong answer."""
    if not HAVE_CRYPTO or AES is None:
        return None
    if len(data) % 16 or not data:
        return None
    return AES.new(key, AES.MODE_CBC, iv).decrypt(data)


#: A config KEY is a name: an identifier, not arbitrary bytes.
#:
#: MEASURED 2026-12-10: the first version of `_kv_to_dict` accepted any
#: bytes before the `=` as a key, so DECRYPTED GARBAGE that happened to
#: contain an `=` became a "field".  Three of the harness's own files
#: (a JavaScript agent, a Python helper, a probe) were then reported as
#: holding a vimba configuration, with binary rubbish as the field
#: names.  A key is a NAME: if the key is not an identifier, the line
#: is not a field.
_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,63}$")

#: A config VALUE is text, so it must be printable.  A value carrying
#: control bytes is not a configuration value.
_VALUE_BAD = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _kv_to_dict(text):
    """Parse `key=value` lines into a dict.

    The separator is the FIRST `=`, so a value may itself contain one
    (`url=http://host/?a=b`).  A line with no `=` is not a field: it is
    skipped, because guessing a key for it would put a fabricated name
    into a report.

    The KEY must be an identifier and the VALUE must be printable text.
    Without that, a blob of random bytes that happens to contain an `=`
    becomes a configuration, and the framework reports rubbish as
    though it were evidence.
    """
    out = {}
    for raw in text.splitlines():
        line = raw.strip().strip("\x00").strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip()
        if not k or not _KEY_RE.match(k):
            continue
        if _VALUE_BAD.search(v):
            continue
        out[k] = v
    return out


def _strip_pkcs7(data):
    """Remove PKCS#7 padding.  Returns None if the padding is invalid."""
    if not data:
        return None
    pad = data[-1]
    if pad < 1 or pad > 16 or pad > len(data):
        return None
    if data[-pad:] != bytes([pad]) * pad:
        return None
    return data[:-pad]


# ---------------------------------------------------------------- parsers

class Parser(object):
    """One family's parser.

    `matches` is a predicate over the raw bytes.  `parse` returns the
    configuration dict.  `parse` receives the bytes that `matches`
    selected -- for a parser whose config sits at a fixed offset, that is
    the region, not the whole file, so the parser does not have to
    re-derive it.
    """

    #: the family name
    name = None
    #: a one-line description of the family's shape, for the report
    description = ""
    #: whether this family needs the crypto library
    needs_crypto = False

    def matches(self, data):
        raise NotImplementedError

    def parse(self, data):
        raise NotImplementedError

    # -- the shared "not mine" answer
    def _no(self, data, reason, **extra):
        d = {"family": self.name, "config": {}, "parsed": False,
             "reason": reason, "parser": self.name}
        d.update(extra)
        return d


class XRatParser(Parser):
    """A config at a fixed offset, XOR-obfuscated, then RC4-encrypted,
    with a 4-byte big-endian length prefix in front of the ciphertext.

    Shape:
        [ ... anything ... ]
        [ offset ] uint32be length
        [ offset+4 ] ciphertext (RC4 over the XOR-obfuscated plaintext)

    The key material is the XOR key (one byte) and the RC4 key (16
    bytes), both of which a family embeds near the config.  For a
    self-authored test the two are supplied to the constructor, because
    the framework's job is the *dispatch*, not the carving.
    """

    name = "xrat"
    description = "fixed offset, length-prefixed, XOR-obfuscated then RC4"

    #: where the length prefix sits, relative to the start of the blob
    OFFSET = 0x100

    def __init__(self, xor_key=0x5A, rc4_key=b"\x10" * 16, offset=None):
        self.xor_key = xor_key
        self.rc4_key = rc4_key
        if offset is not None:
            self.OFFSET = offset

    def matches(self, data):
        if len(data) < self.OFFSET + 8:
            return False
        n = struct.unpack(">I", data[self.OFFSET:self.OFFSET + 4])[0]
        # A plausible length: inside the blob, and not absurd.
        return 0 < n <= len(data) - self.OFFSET - 4

    def parse(self, data):
        n = struct.unpack(">I", data[self.OFFSET:self.OFFSET + 4])[0]
        body = data[self.OFFSET + 4:self.OFFSET + 4 + n]
        if len(body) < n:
            return self._no(data, "truncated: length prefix says %d, only %d "
                               "bytes present" % (n, len(body)))
        plain = _rc4(_xor(body, self.xor_key), self.rc4_key)
        text = plain.decode("utf-8", "replace")
        cfg = _kv_to_dict(text)
        return {"family": self.name, "config": cfg, "parsed": bool(cfg),
                "reason": "length-prefixed XOR+RC4 block at offset %d"
                          % self.OFFSET,
                "parser": self.name,
                "config_size": n}


class VimbaParser(Parser):
    """A config block at a fixed offset: a 32-byte key, a 16-byte IV,
    then AES-256-CBC ciphertext, then `key=value` plaintext lines.

    Shape:
        [ offset ] 32-byte AES key
        [ offset+32 ] 16-byte IV
        [ offset+48 ] ciphertext (multiple of 16)

    The key and IV are stored in the clear next to the ciphertext,
    which is what makes the family shape recognisable and the parse
    checkable.
    """

    name = "vimba"
    description = "fixed offset, key+IV header, AES-256-CBC"
    needs_crypto = True

    OFFSET = 0x200

    def __init__(self, offset=None):
        if offset is not None:
            self.OFFSET = offset

    def matches(self, data):
        if not HAVE_CRYPTO:
            return False
        if len(data) < self.OFFSET + 48 + 16:
            return False
        # The ciphertext runs to the end of the CONFIG BLOCK, which is
        # NOT the end of the file: a binary has a tail after the config
        # (other sections, and often the overlay).  So the ciphertext
        # length is not the file length -- it is whatever whole number
        # of blocks the padding says it is, which `parse` works out.
        #
        # MEASURED 2026-12-10: the first version of this predicate
        # required `len(data) - OFFSET - 48` to be a multiple of 16,
        # which made the family UNREACHABLE on any binary whose tail
        # was not block-aligned -- including the test blob, which has a
        # 4-byte tail.  A predicate that only fires on a file whose
        # tail happens to be aligned is a predicate that fires on
        # almost nothing.
        #
        # MEASURED 2026-12-10 (again): the SECOND version of this
        # predicate was "there is a whole AES block here", which is
        # TRUE of essentially every file over 576 bytes -- because
        # "the bytes at offset 512, XORed with a 32-byte key and
        # decrypted, produce SOME bytes" is true of almost any input.
        # The result was that three of the harness's OWN files (a
        # JavaScript agent, a Python helper and a probe) were "parsed"
        # as vimba configurations, with the decrypted garbage reported
        # as fields.  A predicate that matches nearly everything is not
        # a predicate.
        #
        # The predicate therefore requires the DECRYPTION TO YIELD
        # FIELDS.  That is the only evidence that distinguishes a real
        # config block from random bytes that happen to decrypt.
        parsed = self._try(data)
        return bool(parsed and parsed.get("config"))

    def _try(self, data):
        """Decrypt and pull the fields out, or None if it does not fit."""
        key = data[self.OFFSET:self.OFFSET + 32]
        iv = data[self.OFFSET + 32:self.OFFSET + 48]
        body = data[self.OFFSET + 48:]
        avail = len(body) - (len(body) % 16)
        for cut in range(avail, 15, -16):
            plain = _aes_cbc_decrypt(body[:cut], key, iv)
            if plain is None:
                continue
            stripped = _strip_pkcs7(plain)
            if stripped is None:
                continue
            text = stripped.decode("utf-8", "replace")
            cfg = _kv_to_dict(text)
            if cfg:
                return {"config": cfg, "ciphertext_size": cut,
                        "padding_valid": True}
        return None

    def parse(self, data):
        if not HAVE_CRYPTO or AES is None:
            return self._no(data, "unsupported: the AES library (pycryptodome) "
                                  "is not installed")
        key = data[self.OFFSET:self.OFFSET + 32]
        iv = data[self.OFFSET + 32:self.OFFSET + 48]
        body = data[self.OFFSET + 48:]
        avail = len(body) - (len(body) % 16)
        # Try the longest whole-block candidate first, then shorter ones:
        # the trailing bytes of a binary may themselves be block-aligned,
        # in which case the real ciphertext is shorter than the longest
        # candidate.  The PKCS#7 padding is the length signal.
        bad_pad = None
        for cut in range(avail, 15, -16):
            plain = _aes_cbc_decrypt(body[:cut], key, iv)
            if plain is None:
                continue
            stripped = _strip_pkcs7(plain)
            if stripped is None:
                if bad_pad is None:
                    bad_pad = plain
                continue
            text = stripped.decode("utf-8", "replace")
            cfg = _kv_to_dict(text)
            return {"family": self.name, "config": cfg, "parsed": bool(cfg),
                    "reason": "AES-256-CBC block at offset %d, %d bytes of "
                              "ciphertext" % (self.OFFSET, cut),
                    "parser": self.name,
                    "padding_valid": True,
                    "ciphertext_size": cut}
        if bad_pad is not None:
            text = bad_pad.decode("utf-8", "replace")
            cfg = _kv_to_dict(text)
            return {"family": self.name, "config": cfg, "parsed": bool(cfg),
                    "reason": "AES-256-CBC block at offset %d, but the "
                              "PKCS#7 padding is INVALID" % self.OFFSET,
                    "parser": self.name,
                    "padding_valid": False}
        return self._no(data, "no whole AES block follows the key+IV header "
                              "at offset %d" % self.OFFSET)


class PlainKvParser(Parser):
    """A plaintext `key=value` configuration.

    No encryption, no fixed offset.  It is here so that the *dispatch*
    has an unambiguous case, and so "the config was in the clear" is a
    family rather than a special case.
    """

    name = "plain_kv"
    description = "plaintext key=value lines"

    #: a line that looks like a field
    _FIELD = re.compile(rb"^[A-Za-z_][A-Za-z0-9_.\-]{0,63}=")

    def matches(self, data):
        if len(data) < 8:
            return False
        lines = data.split(b"\n")
        fields = [ln for ln in lines if self._FIELD.match(ln.strip())]
        # At least two fields, and they must be a real share of the
        # lines -- otherwise any binary with two '=' bytes matches.
        return len(fields) >= 2 and len(fields) * 2 >= len([ln for ln in lines
                                                           if ln.strip()])

    def parse(self, data):
        cfg = _kv_to_dict(data.decode("utf-8", "replace"))
        return {"family": self.name, "config": cfg, "parsed": bool(cfg),
                "reason": "plaintext key=value lines",
                "parser": self.name}


# ---------------------------------------------------------------- registry

class Registry(object):
    """The parser registry.

    `register` appends a parser; the dispatch order is registration
    order, so a SPECIFIC parser registered before a general one gets
    first refusal.  That is deliberate: `plain_kv` is general enough to
    match by accident, and it must therefore be last.
    """

    def __init__(self):
        self._parsers = []

    def register(self, parser):
        self._parsers.append(parser)
        return parser

    def names(self):
        return [p.name for p in self._parsers]

    def parsers(self):
        return list(self._parsers)

    def get(self, name):
        for p in self._parsers:
            if p.name == name:
                return p
        return None

    def dispatch(self, data):
        """Ask each parser in turn whether it owns `data`."""
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("extract_config takes bytes, not %s"
                            % type(data).__name__)
        data = bytes(data)
        for p in self._parsers:
            try:
                if p.matches(data):
                    return p
            except Exception:
                # A parser that raises while deciding must not take the
                # whole dispatch down with it: the next family may
                # still claim the blob.
                continue
        return None


#: The default registry.
REGISTRY = Registry()

# The specific families first, the general plaintext family last.
REGISTRY.register(XRatParser())
REGISTRY.register(VimbaParser())
REGISTRY.register(PlainKvParser())


# ---------------------------------------------------------------- entry

def extract_config(data, registry=None):
    """The pure-Python entry point.

    `data` is the bytes to examine.  The return value is ALWAYS a dict,
    and it always carries:

      * `family`     -- the family that claimed it, or None
      * `config`     -- the configuration fields, a dict
      * `parsed`     -- whether any field was found
      * `reason`     -- why the answer is what it is
      * `matched_by` -- the parser that claimed it, or None
      * `sha256`     -- the hash of the input, so a report can tie the
                        answer to the artefact it came from

    THE UNKNOWN CASE IS NOT AN ERROR.  A blob no family claims comes
    back with `family: None`, and that is the honest answer: the
    framework does not know this family, and it says so rather than
    returning an empty config that a reader would take for "this sample
    has no configuration".
    """
    reg = registry if registry is not None else REGISTRY
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("extract_config takes bytes, not %s"
                        % type(data).__name__)
    data = bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    parser = reg.dispatch(data)
    if parser is None:
        return {
            "family": None,
            "config": {},
            "parsed": False,
            "reason": "unknown: no registered parser claims this blob",
            "matched_by": None,
            "sha256": digest,
            "bytes": len(data),
            "families_tried": reg.names(),
        }
    out = parser.parse(data)
    out["matched_by"] = parser.name
    out["sha256"] = digest
    out["bytes"] = len(data)
    out["families_tried"] = reg.names()
    out.setdefault("family", parser.name)
    out.setdefault("config", {})
    out.setdefault("parsed", False)
    out.setdefault("reason", "")
    return out


def main(argv=None):
    """Read a file and print the extraction as JSON."""
    import argparse
    import json
    import sys

    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("path", help="the file to extract a configuration from")
    ap.add_argument("--family", default=None,
                    help="force a family instead of dispatching")
    args = ap.parse_args(argv)

    with open(args.path, "rb") as fh:
        data = fh.read()

    if args.family:
        parser = REGISTRY.get(args.family)
        if parser is None:
            print("unknown family: %s" % args.family, file=sys.stderr)
            return 2
        out = parser.parse(data)
        out["matched_by"] = parser.name
    else:
        out = extract_config(data)
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
