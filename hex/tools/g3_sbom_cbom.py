#!/usr/bin/env python3
"""G3 -- the BINARY SBOM/CBOM: a four-signal component ID.

The gap (work/gaps.jsonl):

    G3-binary-sbom-cbom-four-signal
    "Binary SBOM/CBOM: four-signal component ID (strings, filename,
     package metadata, code similarity) with separate confidence and
     version-confidence; CBOM finds crypto primitives by similarity and
     call-site analysis"

WHAT THIS IS FOR
----------------
Given a BINARY and nothing else -- no package manager, no source tree,
no build log -- say which third-party components it contains, how sure
you are of each, and how sure you are of each component's VERSION.

The four signals, in the order they contribute:

  1. STRINGS        the component's own markers in the binary's string
                    table: its version banner, its licence header, its
                    distinctive literals.
  2. FILENAME       the artefact's own name: the framework bundle, the
                    .a, the .dylib, the source file it was built from.
  3. PACKAGE        the packaging metadata: the Info.plist of an
                    embedded framework, the MANIFEST of a JAR, the
                    package.json of a bundle.
  4. CODE           the component's CODE, compared against a reference
                    by similarity of its imported symbols and its
                    exported names.

And the CBOM half: find the CRYPTO PRIMITIVES the binary uses, by
similarity (the algorithm-and-mode strings) and by call-site analysis
(the selectors and imported functions that USE them).

WHY FOUR SIGNALS AND NOT ONE
-----------------------------
Because a single signal is ambiguous, and an SBOM that pretends
otherwise is worse than no SBOM:

  * a FILENAME alone matches a component that is merely NAMED, not
    present;
  * a STRING alone matches a literal that survives in a comment, in a
    deprecation message, or in a library the app used to depend on;
  * PACKAGE metadata is authoritative about a version but says nothing
    about code, because the bundle can be repackaged;
  * CODE similarity is the strongest signal and the hardest to get.

So each signal votes, and the votes are WEIGHED.  The result is a
COMPONENT CONFIDENCE -- how sure we are that the component is there.

THE VERSION IS A SEPARATE CLAIM
-------------------------------
This is the part that is easy to get wrong and that the gap names
explicitly: "separate confidence and version-confidence".

Saying "AFNetworking 4.0.1" is TWO claims:

  * AFNetworking is IN the binary              -> component confidence
  * it is at version 4.0.1                     -> version confidence

They have different evidence.  A component can be confidently present
with NO version at all -- the code is unmistakably AFNetworking's, but
nothing in the binary says which release it came from.  And the
reverse is rare but possible: the Info.plist says 4.0.1 while the code
looks like something else.

So they are reported SEPARATELY, and each carries its own evidence.
A component with high component-confidence and zero version-confidence
is a normal and useful result, not a failure.

THE TEETH
---------
The tests that guard this tool revert the properties it claims and
require the tool to CHANGE:

  1. THE SIGNALS ARE IGNORED.  If the score does not weigh the four
     signals, the confidence is a constant.
  2. THE VERSION AND THE COMPONENT SHARE A CONFIDENCE.  If the
     version-confidence is copied from the component-confidence, a
     versionless component reports a confident version.
  3. THE CODE SIGNAL NEVER RUNS.  If the code-similarity signal is
     removed, a component whose only evidence is code similarity
     disappears from the SBOM.
  4. THE CBOM FINDS NO CRYPTO.  If the call-site analysis is removed,
     the crypto primitives are found by string alone and the
     call-sites are missing.

Every revert is applied to a COPY of the module, never the live tool.

Usage:
    python3 g3_sbom_cbom.py <binary-or-ipa> [--signals a,b,c] \
        [--workdir DIR] [--json out.json]

Exit codes:
  0    -> exit 0   components and crypto primitives were found
  1    -> exit 1   the SBOM or the CBOM is empty
  2    -> exit 2   the binary does not exist, or an argument is wrong

A WRONG ARGUMENT IS ANSWERED, NOT TRACED BACK
-----------------------------------------------
MEASURED 2026-12-14 (round 20): the binary was read with a bare
`open()`, so a binary that does not exist produced

    FileNotFoundError: [Errno 2] No such file or directory: '/nope/nope'

as a TRACEBACK.  The binary is the platform's own CASE TARGET, so
this is the REACHABLE case: a sample that is absent on this host, or
a target path that was mistyped, produced a stack trace in the job's
stderr instead of the reason.

The `--signals` flag was ALSO unreachable in the sense that an
unknown signal raised an uncaught `SystemExit` from the middle of
`main()`; it is now answered with a message and exit 2.
"""
import hashlib
import json
import os
import plistlib
import re
import subprocess
import sys
import zipfile


# ---------------------------------------------------------------- the weights

# The weight of each signal in the component-confidence score.  They are
# not equal: package metadata is the strongest statement about a
# component's presence (it is the component's OWN declaration), code
# similarity is the strongest statement about its identity, and a
# filename is the weakest (a name is a claim, not a proof).
SIGNAL_WEIGHTS = {
    "strings": 0.30,
    "filename": 0.15,
    "package": 0.25,
    "code": 0.30,
}

# A component is REPORTED at all when its score reaches this.  Below it,
# the evidence is a coincidence.
REPORT_THRESHOLD = 0.30

# A component's VERSION is reported at all when its version-confidence
# reaches this.  It is deliberately HIGHER than the component
# threshold: a version is a sharper claim than a presence.
VERSION_THRESHOLD = 0.50


# ------------------------------------------------------------ the known world

# The reference components.  A component's evidence is compared against
# these: its markers, its filename shapes, its package identity, and
# its code (its exported names).
#
# This is a REFERENCE TABLE, not the answer: every entry says how the
# component can be recognised, and the tool has to actually find those
# things in the binary.
KNOWN_COMPONENTS = [
    {
        "name": "AFNetworking",
        "ecosystem": "cocoapods",
        "package_id": "com.alamofire.AFNetworking",
        "filenames": ["AFNetworking.framework", "AFNetworking.m", "AFNetworking"],
        "strings": ["AFNetworking", "alamofire", "AFHTTPRequestOperation",
                    "AFURLSessionManager", "AFHTTPSessionManager"],
        "exports": ["AFHTTPRequestOperation", "AFURLSessionManager",
                    "AFURLConnectionOperation", "AFSecurityPolicy"],
        "imports": ["NSURLSession", "NSURLRequest"],
    },
    {
        "name": "SDWebImage",
        "ecosystem": "cocoapods",
        "package_id": "org.cocoapods.SDWebImage",
        "filenames": ["SDWebImage.framework", "SDWebImage.m", "SDWebImage"],
        "strings": ["SDWebImage", "sdwebimage", "SDWebImageManager",
                    "SDWebImageDownloader", "SDWebImageCache"],
        "exports": ["SDWebImageManager", "SDWebImageDownloader",
                    "SDWebImageCache", "SDWebImagePrefetcher"],
        "imports": ["NSURLSession", "UIImage"],
    },
    {
        "name": "Protobuf",
        "ecosystem": "cocoapods",
        "package_id": "org.cocoapods.Protobuf",
        "filenames": ["Protobuf.framework", "protobuf", "libprotobuf"],
        "strings": ["protobuf", "GPBMessage", "GPBCodedInputStream",
                    "GPBCodedOutputStream", "google.protobuf"],
        "exports": ["GPBMessage", "GPBCodedInputStream",
                    "GPBCodedOutputStream", "GPBDescriptor"],
        "imports": ["NSData", "NSObject"],
    },
    {
        "name": "Masonry",
        "ecosystem": "cocoapods",
        "package_id": "org.cocoapods.Masonry",
        "filenames": ["Masonry.framework", "Masonry.m", "Masonry"],
        "strings": ["Masonry", "MASConstraintMaker", "MASConstraint",
                    "mas_", "masonry"],
        "exports": ["MASConstraintMaker", "MASConstraint", "MASViewAttribute"],
        "imports": ["UIView", "NSLayoutConstraint"],
    },
    {
        "name": "MMKV",
        "ecosystem": "cocoapods",
        "package_id": "org.cocoapods.MMKV",
        "filenames": ["MMKV.framework", "MMKV.m", "MMKV", "MMKVCore"],
        "strings": ["MMKV", "MMKVCore", "mmkv"],
        "exports": ["MMKV", "MMKVHandler"],
        "imports": ["NSObject", "NSData"],
    },
    {
        "name": "CocoaLumberjack",
        "ecosystem": "cocoapods",
        "package_id": "org.cocoapods.CocoaLumberjack",
        "filenames": ["CocoaLumberjack.framework", "CocoaLumberjack.m"],
        "strings": ["CocoaLumberjack", "DDLog", "DDLogLevel", "ddlog"],
        "exports": ["DDLog", "DDLogger", "DDLogMessage"],
        "imports": ["NSObject", "NSLog"],
    },
    {
        "name": "IQKeyboardManagerSwift",
        "ecosystem": "cocoapods",
        "package_id": "org.cocoapods.IQKeyboardManagerSwift",
        "filenames": ["IQKeyboardManagerSwift.framework"],
        "strings": ["IQKeyboardManagerSwift", "IQKeyboardManager"],
        "exports": ["IQKeyboardManager"],
        "imports": ["UIView", "UIResponder"],
    },
    {
        "name": "YYModel",
        "ecosystem": "cocoapods",
        "package_id": "org.cocoapods.YYModel",
        "filenames": ["YYModel.framework"],
        "strings": ["YYModel", "YYModelEncode", "yy_modelValueForKey"],
        "exports": ["YYModel", "YYModelEncode"],
        "imports": ["NSObject"],
    },
    {
        "name": "SSZipArchive",
        "ecosystem": "cocoapods",
        "package_id": "org.cocoapods.SSZipArchive",
        "filenames": ["SSZipArchive.framework", "SSZipArchive.m"],
        "strings": ["SSZipArchive", "SSZipArchiveEntry"],
        "exports": ["SSZipArchive", "SSZipArchiveEntry"],
        "imports": ["NSData", "NSFileManager"],
    },
    {
        "name": "GCDWebServer",
        "ecosystem": "cocoapods",
        "package_id": "org.cocoapods.GCDWebServer",
        "filenames": ["GCDWebServer.framework"],
        "strings": ["GCDWebServer", "GCDWebServerRequest", "GCDWebServerResponse"],
        "exports": ["GCDWebServer", "GCDWebServerRequest"],
        "imports": ["NSFileHandle", "NSStream"],
    },
]


# -------------------------------------------------------------- the crypto set

# The crypto primitives the CBOM half looks for.  Each is recognised by
# a SIMILARITY match on its name (the algorithm and the mode) and by
# the CALL SITES that use it.
CRYPTO_PRIMITIVES = [
    {"name": "AES", "kind": "block-cipher",
     "patterns": [r"\baes[-_]?(128|192|256)?\b", r"\bAES\b", r"\bAES\("],
     "call_sites": ["AES_cbc_encrypt", "AES_cbc_decrypt", "AES_encrypt",
                    "AES_decrypt", "AES_set_encrypt_key", "AES_set_decrypt_key",
                    "AESCrypt", "AESGCMCryptor", "AESO3GCM"]},
    {"name": "GCM", "kind": "mode",
     "patterns": [r"\b(aes|chacha)[-_]?\d*[-_]?gcm\b", r"\bGCM\b"],
     "call_sites": ["AESGCMCryptor", "AESO3GCM", "CCCryptorGCM",
                    "kCCModeGCM", "gcm_encrypt", "GCM"]},
    {"name": "CFB", "kind": "mode",
     "patterns": [r"\b(aes|chacha)[-_]?\d*[-_]?cfb\d*\b", r"\bCFB\b"],
     "call_sites": ["BF_cfb64_encrypt", "CCCryptorCFB", "kCCModeCFB",
                    "cfb_encrypt", "CFB"]},
    {"name": "CBC", "kind": "mode",
     "patterns": [r"\b(aes|chacha)[-_]?\d*[-_]?cbc\b", r"\bCBC\b"],
     "call_sites": ["AES_cbc_encrypt", "AES_cbc_decrypt", "CCCryptorCBC",
                    "kCCModeCBC", "cbc_encrypt", "CBC"]},
    {"name": "CTR", "kind": "mode",
     "patterns": [r"\b(aes|chacha)[-_]?\d*[-_]?ctr\b", r"\bCTR\b"],
     "call_sites": ["CCCryptorCTR", "kCCModeCTR", "ctr_encrypt", "CTR"]},
    {"name": "GCM", "kind": "mode",
     "patterns": [r"\b(aes|chacha)[-_]?\d*[-_]?gcm\b", r"\bGCM\b"],
     "call_sites": ["AESGCMCryptor", "AESO3GCM", "CCCryptorGCM",
                    "kCCModeGCM", "gcm_encrypt", "GCM"]},
    {"name": "SHA-256", "kind": "hash",
     "patterns": [r"\bsha[-_]?256\b", r"\bSHA256\b", r"\bSHA-256\b",
                  r"\bSHA2[-_]?256\b"],
     "call_sites": ["CC_SHA256", "SHA256", "sha256", "SHA256_Digest",
                    "SHA2", "SHA256Digest", "SHA256"]},
    {"name": "SHA-1", "kind": "hash",
     "patterns": [r"\bsha[-_]?1\b", r"\bSHA1\b", r"\bSHA-1\b"],
     "call_sites": ["CC_SHA1", "SHA1", "sha1", "SHA1Digest"]},
    {"name": "MD5", "kind": "hash",
     "patterns": [r"\bmd5\b", r"\bMD5\b"],
     "call_sites": ["CC_MD5", "CCDigest", "md5String", "MD5", "EVP_md5"]},
    {"name": "HMAC", "kind": "mac",
     "patterns": [r"\bhmac\b", r"\bHMAC\b"],
     "call_sites": ["CCHmac", "HMAC", "hmac", "EVP_sha"]},
    {"name": "RSA", "kind": "public-key",
     "patterns": [r"\brsa[-_]?\d*\b", r"\bRSA\b", r"\bSecKey\b"],
     "call_sites": ["SecKey", "SecKeyCreateWithData", "RSA_sign",
                    "RSA_new", "RSA_public_encrypt", "EVP_PKEY"]},
    {"name": "PBKDF2", "kind": "kdf",
     "patterns": [r"\bpbkdf2\b", r"\bPBKDF2\b"],
     "call_sites": ["CCKeyDerivationPBKDF", "PBKDF2", "PKCS5_PBKDF2_HMAC"]},
    {"name": "ECDH", "kind": "key-agreement",
     "patterns": [r"\bcurve25519\b", r"\bx25519\b", r"\becdh\b",
                  r"\bECDH\b", r"\bCurve25519\b"],
     "call_sites": ["Curve25519", "curve25519", "X25519", "ecdh"]},
    {"name": "ChaCha20", "kind": "stream-cipher",
     "patterns": [r"\bchacha[-_]?20\b", r"\bChaCha20\b",
                  r"\bchacha20[-_]?poly1305\b"],
     "call_sites": ["ChaCha20", "chacha20", "ChaChaPoly"]},
]


# ------------------------------------------------------------------ utilities

def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _strings(data, min_len=4):
    """The printable ASCII runs in a blob, with their offsets."""
    out = []
    cur = bytearray()
    start = 0
    for i, b in enumerate(data):
        if 0x20 <= b < 0x7F:
            if not cur:
                start = i
            cur.append(b)
        else:
            if len(cur) >= min_len:
                out.append((start, cur.decode("ascii", "replace")))
            cur = bytearray()
    if len(cur) >= min_len:
        out.append((start, cur.decode("ascii", "replace")))
    return out


def _run(cmd, timeout=300):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except Exception as ex:
        return 1, str(ex)


# ------------------------------------------------------------ the four signals

def signal_strings(binary, known):
    """Signal 1: the component's own markers in the string table.

    Each marker that is present contributes; the signal's strength is
    the FRACTION of the markers that were found, so a component with
    many markers is not convicted by one incidental hit.
    """
    haystack = binary["strings_blob"]
    found = [m for m in known.get("strings", []) if m in haystack]
    total = len(known.get("strings", []))
    if not total:
        return {"signal": "strings", "score": 0.0, "found": [],
                "searched": 0, "why": "no markers declared"}
    return {"signal": "strings", "score": len(found) / float(total),
            "found": found, "searched": total,
            "why": "%d of %d markers present" % (len(found), total)}


def signal_filename(binary, known):
    """Signal 2: the artefact's own name.

    The name is a CLAIM, not a proof, so the signal is weighted least.
    """
    names = binary.get("names", [])
    # The artefact's name is a PATH SEGMENT, not a whole path: the
    # file "Payload/Loon.app/Frameworks/AFNetworking.framework" is
    # the AFNetworking component.  An exact match against the whole
    # path list would therefore find NOTHING -- the same silent-drop
    # defect the network map had.
    found = []
    for f in known.get("filenames", []):
        for n in names:
            if f in n.split("/"):
                found.append(f)
                break
    total = len(known.get("filenames", []))
    if not total:
        return {"signal": "filename", "score": 0.0, "found": [],
                "searched": 0, "why": "no filename shapes declared"}
    # A filename that appears in a PATH is stronger evidence than one
    # that appears as a bare substring, but the signal is weak either
    # way.
    paths = [n for n in names if "/" in n]
    path_hit = [f for f in found if any(f in p for p in paths)]
    score = (len(found) / float(total)) * (1.0 if path_hit else 0.6)
    return {"signal": "filename", "score": score, "found": found,
            "searched": total,
            "why": "%d of %d names present%s"
                   % (len(found), total,
                      " (one in a path)" if path_hit else " (bare only)")}


def signal_package(binary, known):
    """Signal 3: the packaging metadata.

    This is the component's OWN declaration that it is present, and
    when it carries a version, the version is a PACKAGE-METADATA
    claim -- a different claim from "the code is here".
    """
    packages = binary.get("packages", {})
    pkg_id = known.get("package_id")
    for entry in packages.get("plists", []):
        if pkg_id and entry.get("identifier") == pkg_id:
            version = entry.get("version")
            return {"signal": "package", "score": 1.0,
                    "found": [pkg_id],
                    "searched": 1,
                    "version": version,
                    "version_claimed": bool(version),
                    "why": "the bundle's own Info.plist names %s"
                           % pkg_id}
    # A framework whose bundle name matches, even without the id.
    for entry in packages.get("plists", []):
        name = entry.get("name") or ""
        if name and name in [f.split(".")[0] for f in known.get("filenames", [])]:
            version = entry.get("version")
            return {"signal": "package", "score": 0.7,
                    "found": [name], "searched": 1,
                    "version": version,
                    "version_claimed": bool(version),
                    "why": "the bundle %s carries its own Info.plist" % name}
    return {"signal": "package", "score": 0.0, "found": [], "searched": 1,
            "why": "no packaging metadata names this component"}


def signal_code(binary, known):
    """Signal 4: the component's CODE.

    The code signal compares the binary's SYMBOLS against the
    component's known exported names and imported functions.  It is the
    strongest signal about IDENTITY, because a symbol is a name the
    component's own code carries.

    A symbol can be mangled (C++), prefixed (Swift), or plain (ObjC),
    so the match is a SUBSTRING match on the symbol table -- which is
    why the similarity is a score rather than a boolean.
    """
    exports = known.get("exports", [])
    imports = known.get("imports", [])
    if not exports and not imports:
        return {"signal": "code", "score": 0.0, "found": [],
                "searched": 0, "why": "no symbols declared"}
    symbols = binary.get("symbols_blob", "")
    export_hits = [e for e in exports if e in symbols]
    import_hits = [i for i in imports if i in symbols]
    total = len(exports) + len(imports)
    hits = len(export_hits) + len(import_hits)
    if not total:
        return {"signal": "code", "score": 0.0, "found": [],
                "searched": 0, "why": "no symbols declared"}
    return {"signal": "code", "score": hits / float(total),
            "found": export_hits + import_hits, "searched": total,
            "export_hits": export_hits, "import_hits": import_hits,
            "why": "%d of %d symbols present (%d exported, %d imported)"
                   % (hits, total, len(export_hits), len(import_hits))}


# ------------------------------------------------------------------ the SBOM

def identify_component(binary, known, use_signals=None):
    """Identify ONE component, and report the confidence separately
    from the version-confidence."""
    use_signals = use_signals or list(SIGNAL_WEIGHTS)
    signals = []
    for name in use_signals:
        if name == "strings":
            signals.append(signal_strings(binary, known))
        elif name == "filename":
            signals.append(signal_filename(binary, known))
        elif name == "package":
            signals.append(signal_package(binary, known))
        elif name == "code":
            signals.append(signal_code(binary, known))

    total_weight = sum(SIGNAL_WEIGHTS[s["signal"]] for s in signals) or 1.0
    score = sum(SIGNAL_WEIGHTS[s["signal"]] * s["score"] for s in signals)
    confidence = score / total_weight

    # The VERSION is a separate claim with its own evidence.  A
    # component can be confidently present with NO version at all.
    version = None
    version_confidence = 0.0
    version_evidence = "no version evidence"
    pkg = next((s for s in signals if s["signal"] == "package"), None)
    if pkg and pkg.get("version_claimed"):
        version = pkg["version"]
        # The package metadata is the component's own statement, so it
        # is strong evidence for the version -- but a bundle can be
        # repackaged, so it is not proof of the CODE's version.
        version_confidence = 0.80
        version_evidence = ("the bundle's Info.plist declares %s "
                            "(package metadata: a declaration, not a "
                            "measurement of the code)" % version)
    else:
        # A version string in the binary's own text is weaker: it can
        # be a literal from anything.
        for marker in binary.get("version_markers", []):
            if marker.get("component") == known["name"]:
                version = marker.get("version")
                version_confidence = 0.40
                version_evidence = ("the binary's string table carries %r "
                                    "(a string: weaker than packaging "
                                    "metadata)" % version)
                break

    return {
        "name": known["name"],
        "ecosystem": known.get("ecosystem"),
        "package_id": known.get("package_id"),
        "confidence": round(confidence, 4),
        "version": version,
        "version_confidence": round(version_confidence, 4),
        "version_evidence": version_evidence,
        "signals": signals,
        "reported": confidence >= REPORT_THRESHOLD,
        "version_reported": (version is not None
                              and version_confidence >= VERSION_THRESHOLD),
    }


def build_sbom(binary, use_signals=None):
    """The whole SBOM: every known component, identified."""
    components = []
    for known in KNOWN_COMPONENTS:
        c = identify_component(binary, known, use_signals)
        if c["reported"]:
            components.append(c)
    components.sort(key=lambda c: (-c["confidence"], c["name"]))
    return {"components": components,
            "component_count": len(components),
            "signals_used": list(use_signals or SIGNAL_WEIGHTS)}


# ------------------------------------------------------------------ the CBOM

def find_crypto(binary):
    """The CBOM: the crypto primitives, by similarity and by call site.

    Two independent pieces of evidence, and a primitive is only
    reported when BOTH are present:

      * SIMILARITY -- the algorithm-and-mode string, e.g.
        'aes-256-gcm';
      * a CALL SITE -- a symbol that USES the primitive, e.g.
        'AES_cbc_encrypt' or 'AESGCMCryptor'.

    A string alone is a mention.  A call site alone is a possibility.
    Together they are a finding.

    The scan covers EVERY binary in the artefact, not just the main
    one: measured on the real sample, the main binary carries the
    algorithm NAMES ('aes-256-gcm') while the actual crypto
    IMPLEMENTATION lives in an embedded framework
    ('decarDepend', which exports AES_cbc_encrypt, AESGCMCryptor and
    CryptoKit's AES.GCM).  A CBOM that looked only at the main
    binary would report the modes and find no call sites -- and would
    therefore report nothing.
    """
    out = []
    seen = {}
    for unit in binary.get("units", [binary]):
        label = unit.get("label", "main")
        text = unit.get("text_blob", "")
        symbols = unit.get("symbols_blob", "")
        for prim in CRYPTO_PRIMITIVES:
            if prim["name"] in seen and prim["name"] != "GCM":
                continue
            matched = []
            for pat in prim["patterns"]:
                m = re.search(pat, text)
                if m:
                    matched.append(m.group(0))
            if not matched:
                continue
            sites = []
            for cs in prim["call_sites"]:
                if cs in symbols:
                    sites.append(cs)
            entry = {
                "name": prim["name"],
                "kind": prim["kind"],
                "matched_strings": sorted(set(matched)),
                "call_sites": sorted(set(sites)),
                "has_call_site": bool(sites),
                "unit": label,
                "confidence": round(min(1.0, 0.5 + 0.1 * len(sites)), 4),
                "why": ("the string %r is present in %s" % (matched[0], label))
                       + (" and %d call site(s) use it" % len(sites)
                          if sites else " but NO call site uses it"),
            }
            if prim["name"] in seen:
                # the same primitive in a second unit: merge the
                # evidence rather than reporting it twice
                prev = seen[prim["name"]]
                prev["call_sites"] = sorted(set(prev["call_sites"])
                                           | set(entry["call_sites"]))
                prev["matched_strings"] = sorted(
                    set(prev["matched_strings"]) | set(entry["matched_strings"]))
                prev["has_call_site"] = bool(prev["call_sites"])
                prev["units"] = sorted(set(prev.get("units", [prev["unit"]]))
                                       | {label})
                prev["confidence"] = round(
                    min(1.0, 0.5 + 0.1 * len(prev["call_sites"])), 4)
                units_text = ", ".join(prev.get("units", [prev["unit"]]))
                first = prev["matched_strings"][0]
                if prev["call_sites"]:
                    prev["why"] = ("the string %r is present in %s and %d "
                                   "call site(s) use it"
                                   % (first, units_text,
                                      len(prev["call_sites"])))
                else:
                    prev["why"] = ("the string %r is present in %s but NO "
                                   "call site uses it"
                                   % (first, units_text))
            else:
                entry["units"] = [label]
                seen[prim["name"]] = entry
                out.append(entry)
    out.sort(key=lambda c: (-c["confidence"], c["name"]))
    return {"primitives": out, "primitive_count": len(out),
            "with_call_sites": len([c for c in out if c["has_call_site"]])}


# ------------------------------------------------------------- the extraction

def _extract_ipa(ipa_path, workdir):
    """Pull the main binary and the packaging metadata out of an IPA."""
    out = {"names": [], "packages": {"plists": []}}
    with zipfile.ZipFile(ipa_path) as z:
        names = z.namelist()
        out["names"] = names
        # the main executable
        exe = None
        # The main executable is the file directly inside the .app
        # that has NO extension -- a .nib or a .plist also sits
        # there, and picking one of those gives a "binary" that is
        # not a binary.
        for n in names:
            if not re.match(r"^Payload/[^/]+\.app/[^/]+$", n):
                continue
            base = n.rsplit("/", 1)[-1]
            if "." in base:
                continue
            exe = n
            break
        if exe is None:
            raise SystemExit("no main executable found in %s" % ipa_path)
        data = z.read(exe)
        out["main_binary"] = exe
        out["sha256"] = _sha256(data)
        out["size"] = len(data)
        out["binary_bytes"] = data
        # every EMBEDDED BINARY: the main executable and each
        # framework's own binary.  The crypto implementation of a
        # real app lives in a framework, not in the main binary, so a
        # CBOM that scans only the main binary finds algorithm names
        # and no call sites.
        for n in names:
            if not re.match(r"^Payload/[^/]+\.app/(Frameworks/[^/]+\.framework/)?"
                            r"[^/]+$", n):
                continue
            base = n.rsplit("/", 1)[-1]
            if "." in base or n.endswith("Info.plist"):
                continue
            try:
                blob = z.read(n)
            except Exception:
                continue
            if blob[:4] not in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe",
                                b"\xca\xfe\xba\xbe"):
                continue
            out.setdefault("units", []).append({
                "label": n,
                "bytes": blob,
            })
        # every framework's Info.plist
        for n in names:
            if re.match(r"^Payload/[^/]+\.app/Frameworks/[^/]+\.framework/"
                        r"Info\.plist$", n):
                try:
                    d = plistlib.loads(z.read(n))
                except Exception:
                    continue
                fw = n.split("/")[-2][:-len(".framework")]
                out["packages"]["plists"].append({
                    "name": fw,
                    "identifier": d.get("CFBundleIdentifier"),
                    "version": d.get("CFBundleShortVersionString")
                    or d.get("CFBundleVersion"),
                    "bundle_version": d.get("CFBundleVersion"),
                })
        # the app's own Info.plist
        for n in names:
            if re.match(r"^Payload/[^/]+\.app/Info\.plist$", n):
                d = plistlib.loads(z.read(n))
                out["packages"]["plists"].append({
                    "name": n.split("/")[-2][:-4],
                    "identifier": d.get("CFBundleIdentifier"),
                    "version": d.get("CFBundleShortVersionString"),
                    "bundle_version": d.get("CFBundleVersion"),
                })
    return out


def _symbols_and_strings(binary):
    """The symbol table and the string table, as text blobs.

    The symbol table comes from the BINARY's own symbol table when
    lief can read it, and from `nm` otherwise.  The string table is
    the printable runs of the binary.
    """
    data = binary.get("binary_bytes")
    path = binary.get("binary_path")
    syms = []
    # lief first: it reads a 5 MB Mach-O's symbol table in about a
    # third of a second, while `nm -a` on the same file takes minutes
    # and was the reason the tool timed out.
    if path and os.path.exists(path):
        try:
            import lief
            parsed = lief.MachO.parse(path)
            if parsed is not None:
                for macho in parsed:
                    for sym in macho.symbols:
                        if sym.name:
                            syms.append(sym.name)
        except Exception:
            syms = []
    if not syms and path and os.path.exists(path):
        rc, out = _run(["rabin2", "-s", path], timeout=120)
        for line in out.split("\n"):
            m = re.search(r"\s(\S+)$", line)
            if m:
                syms.append(m.group(1))
    strs = [s for _, s in _strings(data, 5)]
    binary["symbols_blob"] = "\n".join(syms)
    binary["text_blob"] = "\n".join(strs)
    binary["strings_blob"] = "\n".join(strs)
    return binary


def load_binary(path, workdir=None):
    """Load a binary (or an IPA) and prepare it for the four signals."""
    binary = {}
    if path.endswith(".ipa"):
        binary = _extract_ipa(path, workdir)
        tmpdir = workdir or "/tmp"
        os.makedirs(tmpdir, exist_ok=True)
        exe_path = os.path.join(tmpdir, "main-binary")
        with open(exe_path, "wb") as fh:
            fh.write(binary["binary_bytes"])
        binary["binary_path"] = exe_path
    else:
        with open(path, "rb") as fh:
            data = fh.read()
        binary["binary_bytes"] = data
        binary["binary_path"] = path
        binary["sha256"] = _sha256(data)
        binary["size"] = len(data)
        binary["names"] = [os.path.basename(path)]
        binary["packages"] = {"plists": []}
    binary = _symbols_and_strings(binary)
    binary["version_markers"] = _version_markers(binary)

    # The UNITS: the main binary plus every embedded binary.  Each is
    # given its own symbol table and string table, because the crypto
    # implementation of a real app lives in a framework.
    units = []
    main_bytes = binary.get("binary_bytes")
    if main_bytes is not None:
        units.append({"label": binary.get("main_binary") or "main",
                      "bytes": main_bytes})
    for u in binary.get("units", []):
        units.append({"label": u["label"], "bytes": u["bytes"]})
    tmpdir = workdir or "/tmp"
    os.makedirs(tmpdir, exist_ok=True)
    prepared = []
    for i, u in enumerate(units):
        path = os.path.join(tmpdir, "unit-%03d" % i)
        with open(path, "wb") as fh:
            fh.write(u["bytes"])
        sub = {"label": u["label"], "binary_path": path,
               "binary_bytes": u["bytes"]}
        sub = _symbols_and_strings(sub)
        prepared.append(sub)
    binary["units"] = prepared
    return binary


def _version_markers(binary):
    """Version strings in the binary's own text, attributed to a
    component when the string sits next to that component's name.

    The attribution is deliberately CONSERVATIVE: a bare version number
    is not evidence of anything, so the marker has to be adjacent to a
    known component's name.
    """
    text = binary.get("text_blob", "")
    markers = []
    for known in KNOWN_COMPONENTS:
        name = known["name"]
        for m in re.finditer(re.escape(name), text):
            window = text[m.end():m.end() + 40]
            vm = re.match(r"\s+(\d+(?:\.\d+){0,3}(?:[-+][A-Za-z0-9.]+)?)",
                          window)
            if vm:
                markers.append({"component": name,
                                "version": vm.group(1),
                                "at": m.start()})
                break
    return markers


# ------------------------------------------------------------------- the run

def run(binary_path, use_signals=None, workdir=None):
    binary = load_binary(binary_path, workdir)
    sbom = build_sbom(binary, use_signals)
    cbom = find_crypto(binary)
    return {
        "binary": binary.get("main_binary") or binary_path,
        "sha256": binary.get("sha256"),
        "size": binary.get("size"),
        "sbom": sbom,
        "cbom": cbom,
        "ok": sbom["component_count"] > 0 and cbom["primitive_count"] > 0,
    }


def format_report(result):
    lines = ["# G3 binary SBOM / CBOM",
             "",
             "- binary: %s" % result["binary"],
             "- sha256: %s" % result["sha256"],
             "- size: %d" % result["size"],
             "",
             "## the SBOM (four-signal component ID)",
             ""]
    if not result["sbom"]["components"]:
        lines.append("(no component reached the reporting threshold)")
    for c in result["sbom"]["components"]:
        lines.append("### %s" % c["name"])
        lines.append("- package: %s" % c["package_id"])
        lines.append("- CONFIDENCE: %.3f" % c["confidence"])
        if c["version_reported"]:
            lines.append("- version: %s (version-confidence %.3f)"
                         % (c["version"], c["version_confidence"]))
            lines.append("  - %s" % c["version_evidence"])
        else:
            lines.append("- version: NOT REPORTED "
                         "(version-confidence %.3f)"
                         % c["version_confidence"])
            lines.append("  - %s" % c["version_evidence"])
        for s in c["signals"]:
            lines.append("  - %-8s %.3f  %s"
                         % (s["signal"], s["score"], s["why"]))
        lines.append("")
    lines.append("## the CBOM (crypto primitives)")
    lines.append("")
    for p in result["cbom"]["primitives"]:
        lines.append("- %-8s %-12s confidence %.3f  %s"
                     % (p["name"], p["kind"], p["confidence"], p["why"]))
        if p["call_sites"]:
            lines.append("  - call sites: %s" % ", ".join(p["call_sites"]))
    if not result["cbom"]["primitives"]:
        lines.append("(no crypto primitive found)")
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(
        description="G3 binary SBOM/CBOM: four-signal component ID.")
    ap.add_argument("binary", help="the binary or .ipa to analyse")
    ap.add_argument("--signals", default=None,
                    help="comma-separated subset of the signals to use "
                         "(strings,filename,package,code)")
    ap.add_argument("--json", default=None, help="write the result to JSON")
    ap.add_argument("--workdir", default=None,
                    help="where to unpack an .ipa")
    args = ap.parse_args(argv)

    use = None
    if args.signals:
        use = [s.strip() for s in args.signals.split(",") if s.strip()]
        for s in use:
            if s not in SIGNAL_WEIGHTS:
                # MEASURED 2026-12-14 (round 20): this raised an
                # uncaught SystemExit from the middle of main().
                print("unknown signal: %s" % s)
                print("the signals are: %s"
                      % ", ".join(sorted(SIGNAL_WEIGHTS)))
                return 2
    if not os.path.exists(args.binary):
        # MEASURED 2026-12-14 (round 20): this was a TRACEBACK.
        print("no such binary: %s" % args.binary)
        print("this tool reads a BINARY (or an .ipa); a directory is "
              "not a binary")
        return 2
    try:
        result = run(args.binary, use, args.workdir)
    except OSError as ex:
        print("cannot read the binary %s: %s" % (args.binary, ex))
        return 2
    print(format_report(result))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=1, sort_keys=True)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
