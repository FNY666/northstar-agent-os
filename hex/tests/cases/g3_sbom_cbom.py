"""G3 -- the binary SBOM/CBOM: the four-signal component ID, and its teeth.

The gap (work/gaps.jsonl):

    G3-binary-sbom-cbom-four-signal
    "Binary SBOM/CBOM: four-signal component ID (strings, filename,
     package metadata, code similarity) with separate confidence and
     version-confidence; CBOM finds crypto primitives by similarity and
     call-site analysis"

WHAT IS GUARDED
---------------
Given a BINARY and nothing else, the platform must say which
third-party components it contains, HOW SURE it is of each, and -- as a
SEPARATE claim -- how sure it is of each component's version.

Three items:

  g3.sbom.cbom.verdict       -- the four-signal ID works on the real
                                sample, the confidence and the
                                version-confidence are SEPARATE, and the
                                CBOM finds crypto with call sites
  g3.sbom.cbom.has.teeth     -- the tool FAILS when the property it
                                claims to check is removed
  g3.sbom.cbom.is.a.gate.step -- the tool is a REGISTERED tool the API
                                can dispatch

THE TEETH
---------
  1. THE SIGNALS ARE IGNORED.  If the score does not weigh the four
     signals, every component gets the same confidence.  Reverted: the
     confidences collapse to one value.
  2. THE VERSION AND THE COMPONENT SHARE A CONFIDENCE.  If the
     version-confidence is copied from the component-confidence, a
     component with NO version reports a confident version.  Reverted:
     the version-confidence equals the component-confidence for a
     component that has no version evidence.
  3. THE CODE SIGNAL NEVER RUNS.  If the code-similarity signal is
     removed, a component whose strongest evidence is code similarity
     loses confidence.  Reverted: the code signal returns nothing.
  4. THE CBOM FINDS NO CALL SITE.  If the call-site analysis is
     removed, the crypto primitives are found by string alone and
     every one of them has no call site.  Reverted: no primitive has a
     call site.

Every revert is applied to a COPY of the module, never the live tool.
"""
import importlib.util
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools"))

from _common import work, skipped                       # noqa: E402


IPA = os.path.join(work(".."), "loon-3.3.6.ipa")
TOOL = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))), "tools", "g3_sbom_cbom.py")


def _load_module():
    """Import the tool fresh, so a mutated copy never leaks."""
    spec = importlib.util.spec_from_file_location("g3_sbom_cbom_live", TOOL)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def mod_src(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def register(item):
    item("g3.sbom.cbom.verdict", "G3 decompilation",
         "the four-signal SBOM identifies the real sample's components, "
         "the component confidence and the VERSION confidence are "
         "separate claims, and the CBOM finds crypto primitives WITH "
         "call sites",
         sbom_cbom_verdict)
    item("g3.sbom.cbom.has.teeth", "G3 decompilation",
         "the binary SBOM/CBOM FAILS when the property it claims to "
         "check is removed -- an ignored score, a copied version "
         "confidence, a dead code signal and a dead call-site analysis "
         "are all caught",
         sbom_cbom_has_teeth)
    item("g3.sbom.cbom.is.a.gate.step", "G3 decompilation",
         "the binary SBOM/CBOM is a real gate step: it is a REGISTERED "
         "tool the API can dispatch",
         sbom_cbom_is_a_gate_step)


# --------------------------------------------------------------- item 1

def sbom_cbom_verdict():
    """The SBOM and the CBOM on the REAL sample."""
    if not os.path.exists(IPA):
        return skipped("the sample is not on this host: %s" % IPA)
    mod = _load_module()
    workdir = tempfile.mkdtemp(prefix="g3sbom-")
    try:
        result = mod.run(IPA, None, workdir)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    lines = ["$ python3 tools/g3_sbom_cbom.py loon-3.3.6.ipa"]
    sbom = result["sbom"]
    cbom = result["cbom"]
    lines.append("components identified: %d" % sbom["component_count"])
    lines.append("crypto primitives: %d" % cbom["primitive_count"])

    # --- the SBOM found real components
    if sbom["component_count"] < 5:
        lines.append("FAIL: only %d components were identified -- the "
                     "four-signal ID is not working on the real sample"
                     % sbom["component_count"])
        return False, "\n".join(lines)
    names = [c["name"] for c in sbom["components"]]
    lines.append("components: %s" % ", ".join(names))

    # --- the confidences are NOT all the same: the signals are weighed
    confs = sorted({round(c["confidence"], 3) for c in sbom["components"]})
    lines.append("distinct confidences: %s" % ", ".join(
        str(c) for c in confs))
    if len(confs) < 3:
        lines.append("FAIL: the components have %d distinct confidence "
                     "value(s) -- the four signals are not being weighed"
                     % len(confs))
        return False, "\n".join(lines)

    # --- EVERY component carries all four signals
    for c in sbom["components"]:
        got = sorted(s["signal"] for s in c["signals"])
        if got != ["code", "filename", "package", "strings"]:
            lines.append("FAIL: %s carries the signals %s -- the "
                         "four-signal ID is not four signals"
                         % (c["name"], got))
            return False, "\n".join(lines)
    lines.append("every component carries all four signals")

    # --- THE VERSION CONFIDENCE IS A SEPARATE CLAIM
    #
    # The test that matters: there must be at least one component whose
    # version-confidence is NOT the component-confidence, because a
    # version is a sharper claim than a presence.  If the two are
    # always equal, the tool is reporting one number twice.
    differing = [c for c in sbom["components"]
                 if abs(c["version_confidence"] - c["confidence"]) > 1e-6]
    lines.append("components whose version-confidence differs from the "
                 "component confidence: %d" % len(differing))
    if not differing:
        lines.append("FAIL: no component has a version-confidence that "
                     "differs from its component-confidence -- the two "
                     "claims are the same number")
        return False, "\n".join(lines)
    for c in differing[:3]:
        lines.append("  - %s: confidence %.3f, version-confidence %.3f"
                     % (c["name"], c["confidence"], c["version_confidence"]))

    # --- and a component with NO version reports no version
    versionless = [c for c in sbom["components"] if not c["version_reported"]]
    lines.append("components with no reported version: %d"
                 % len(versionless))
    for c in versionless[:3]:
        if c["version_confidence"] > 0:
            lines.append("FAIL: %s reports NO version but carries a "
                         "version-confidence of %.3f -- the two claims "
                         "are not separate" % (c["name"],
                                               c["version_confidence"]))
            return False, "\n".join(lines)
    lines.append("a component with no version reports no version")

    # --- the CBOM found crypto WITH call sites
    if cbom["primitive_count"] < 3:
        lines.append("FAIL: only %d crypto primitives found" %
                     cbom["primitive_count"])
        return False, "\n".join(lines)
    with_sites = [p for p in cbom["primitives"] if p["has_call_site"]]
    lines.append("primitives with a CALL SITE: %d of %d"
                 % (len(with_sites), cbom["primitive_count"]))
    if not with_sites:
        lines.append("FAIL: no crypto primitive has a call site -- the "
                     "call-site analysis is not running")
        return False, "\n".join(lines)
    for p in with_sites[:5]:
        lines.append("  - %-9s %-14s %s"
                     % (p["name"], p["kind"], ", ".join(p["call_sites"][:4])))

    # --- the CBOM found crypto in MORE THAN ONE UNIT
    units = set()
    for p in cbom["primitives"]:
        units.update(p.get("units", [p.get("unit")]))
    lines.append("units the crypto was found in: %d" % len(units))
    if len(units) < 2:
        lines.append("FAIL: the crypto was found in %d unit(s) -- the "
                     "scan is not covering the embedded frameworks, "
                     "where a real app's crypto lives" % len(units))
        return False, "\n".join(lines)

    return True, "\n".join(lines)


# --------------------------------------------------------------- item 2

def sbom_cbom_has_teeth():
    """The tool must FAIL when the property it claims is removed."""
    if not os.path.exists(IPA):
        return skipped("the sample is not on this host: %s" % IPA)
    lines = []
    workdir = tempfile.mkdtemp(prefix="g3sbom-teeth-")
    try:
        # --- revert 1: THE SIGNALS ARE IGNORED
        #
        # The confidence becomes the package signal alone -- so every
        # component with package metadata gets 1.0 and every component
        # without gets 0.0.  The confidences collapse onto ONE value
        # for the components that are actually present.
        r1 = _run_mutated(workdir, [
            ('    total_weight = sum(SIGNAL_WEIGHTS[s["signal"]] '
             'for s in signals) or 1.0\n'
             '    score = sum(SIGNAL_WEIGHTS[s["signal"]] * s["score"] '
             'for s in signals)\n'
             '    confidence = score / total_weight',
             '    confidence = 1.0'),
        ])
        out = r1.run(IPA, None, os.path.join(workdir, "r1"))
        confs = {round(c["confidence"], 3) for c in out["sbom"]["components"]}
        lines.append("revert 1 (ignore the signals): %d distinct "
                     "confidences" % len(confs))
        if len(confs) > 1:
            lines.append("FAIL: the reverted tool still reported %d "
                         "distinct confidences -- the score is not what "
                         "produces the confidence" % len(confs))
            return False, "\n".join(lines)
        lines.append("  the confidences collapsed onto one value -- the "
                     "score is what produces them")

        # --- revert 2: THE VERSION SHARES THE COMPONENT'S CONFIDENCE
        r2 = _run_mutated(workdir, [
            ('        version_confidence = 0.80',
             '        version_confidence = confidence'),
        ])
        out = r2.run(IPA, None, os.path.join(workdir, "r2"))
        bad = [c for c in out["sbom"]["components"]
               if not c["version_reported"] and c["version_confidence"] > 0]
        lines.append("revert 2 (copy the confidence): %d components "
                     "report no version but carry a version-confidence"
                     % len(bad))
        if not bad:
            lines.append("FAIL: the reverted tool did not make a "
                         "versionless component report a confident "
                         "version -- the two claims are still separate")
            return False, "\n".join(lines)
        lines.append("  a versionless component now reports a confident "
                     "version -- the two claims are no longer separate")

        # --- revert 3: THE CODE SIGNAL NEVER RUNS
        r3 = _run_mutated(workdir, [
            ('    symbols = binary.get("symbols_blob", "")\n'
             '    export_hits = [e for e in exports if e in symbols]\n'
             '    import_hits = [i for i in imports if i in symbols]',
             '    symbols = ""\n'
             '    export_hits = []\n'
             '    import_hits = []'),
        ])
        out = r3.run(IPA, None, os.path.join(workdir, "r3"))
        code_scores = []
        for c in out["sbom"]["components"]:
            for s in c["signals"]:
                if s["signal"] == "code":
                    code_scores.append(s["score"])
        lines.append("revert 3 (dead code signal): %d code signal(s), "
                     "all at %.3f" % (len(code_scores),
                                      code_scores[0] if code_scores else -1))
        if not code_scores or any(s > 0 for s in code_scores):
            lines.append("FAIL: the reverted tool still gave the code "
                         "signal a score -- the signal is not the "
                         "instrument")
            return False, "\n".join(lines)
        lines.append("  the code signal returned nothing -- it is the "
                     "instrument, and it is dead")

        # --- revert 4: THE CALL-SITE ANALYSIS NEVER RUNS
        r4 = _run_mutated(workdir, [
            ('            sites = []\n'
             '            for cs in prim["call_sites"]:\n'
             '                if cs in symbols:\n'
             '                    sites.append(cs)',
             '            sites = []'),
        ])
        out = r4.run(IPA, None, os.path.join(workdir, "r4"))
        with_sites = [p for p in out["cbom"]["primitives"]
                      if p["has_call_site"]]
        lines.append("revert 4 (dead call-site analysis): %d primitive(s) "
                     "with a call site" % len(with_sites))
        if with_sites:
            lines.append("FAIL: the reverted tool still found %d call "
                         "site(s) -- the call-site analysis is not the "
                         "instrument" % len(with_sites))
            return False, "\n".join(lines)
        lines.append("  no primitive has a call site -- the call-site "
                     "analysis is dead")

    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    return True, "\n".join(lines)


def _run_mutated(workdir, mutations):
    """Copy the tool, apply the mutations, and load the copy."""
    path = os.path.join(workdir, "mutated-tool-%d.py" % len(mutations))
    shutil.copy(TOOL, path)
    src = mod_src(path)
    for old, new in mutations:
        if old not in src:
            raise AssertionError("the mutation target is not in the tool:\n%s"
                                 % old[:200])
        src = src.replace(old, new, 1)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(src)
    spec = importlib.util.spec_from_file_location(
        "g3_sbom_cbom_mut_%d" % len(mutations), path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------- item 3

def sbom_cbom_is_a_gate_step():
    """The tool must be a REGISTERED tool the API can dispatch."""
    lines = []
    try:
        from hexapi import registry
    except ImportError as ex:
        return skipped("the hexapi registry is not importable: %s" % ex)
    tool = registry.get("g3.sbom_cbom")
    if tool is None:
        lines.append("FAIL: g3.sbom_cbom is not in the registry")
        return False, "\n".join(lines)
    lines.append("registered: %s" % tool.tool_id)
    lines.append("adapter: %s" % tool.adapter.__name__)
    lines.append("timeout: %s" % tool.timeout)
    return True, "\n".join(lines)
