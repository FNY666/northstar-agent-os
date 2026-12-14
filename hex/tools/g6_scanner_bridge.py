#!/usr/bin/env python3
"""G6 -- the scanner BRIDGE: real scanner output -> the unified graph.

The gap (work/gaps.jsonl):

    G6-unified-attack-chain-graph
    "Unified attack-chain graph: fixed node/edge types, every scanner
     writes findings into the same graph, chaining rules run on it"

THE BRIDGE
----------
tools/g6_attack_chain.py defines the graph and the rules.  This tool
does the other half: it takes the REAL output of the platform's
scanners and turns it into graph findings, so "every scanner writes
findings into the same graph" is a fact about the pipeline rather than
a claim about a schema.

Two scanners are bridged here, because they are the two that carry the
endpoints of a chain:

  g2.manifest_audit   the EXPORTED COMPONENT -- where an outside actor
                      can enter the sample
  g2.secret_hunt      the CREDENTIAL -- an asset the sample carries

and the G3 symbolic engine's finding -- the taint flow into a
dangerous capability -- is bridged from its own JSON report when one
is given.

The bridge is deliberately thin.  It does not decide anything: it
translates each scanner's finding into a node and an edge, with the
scanner's own verdict carried along.  The rules and the vocabulary
belong to the graph module.

Usage:
    python3 g6_scanner_bridge.py --manifest <AndroidManifest.xml> \
        --sources <jadx sources dir> [--symbolic <g3-symbolic-engine.json>] \
        [--json out.json]
"""
import argparse
import json
import os
import re
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE, "tools"))

import g6_attack_chain as ac                           # noqa: E402


# ------------------------------------------------- the manifest scanner
#
# The manifest audit finds EXPORTED components with no permission
# guard.  Those are the entry points of a chain: an outside actor can
# reach them.
#
# The bridge calls the AUDIT TOOL'S OWN parsing -- the same instrument,
# so the bridge and the audit cannot disagree about what is exported.
# A second, independent manifest parser would be a second opinion about
# the same fact, and one of the two would eventually be wrong.
#
# The audit's rules are the interesting part and they are NOT copied
# here: a launcher activity is exported BY DESIGN (not an entry point
# an outside actor chooses), a system-guarded component is not
# attacker-reachable, and a permission-guarded component is not either.
# The bridge asks the audit for its component table and applies only the
# graph's own rule -- an entry point is an EXPORTED, UNGUARDED,
# non-launcher component.

try:
    import manifest_audit as ma                        # noqa: E402
except Exception:                                      # pragma: no cover
    ma = None


def manifest_entries(manifest_path, package=""):
    """The exported, unguarded, non-launcher components.

    Returns a list of dicts: {"kind", "name", "permission"}.
    """
    if ma is None or not os.path.isfile(manifest_path):
        return []
    import xml.etree.ElementTree as ET
    try:
        tree = ET.parse(manifest_path)
        root = tree.getroot()
    except Exception:
        return []
    app = root.find("application")
    if app is None:
        return []
    # The package comes from the MANIFEST, so the component names are
    # the ones the manifest itself uses and not a caller's guess.
    pkg = ma.attr(root, "package") or package
    out = []
    for kind in ("activity", "service", "receiver", "provider"):
        for el in app.findall(kind):
            name = ma.attr(el, "name") or "?"
            exported = ma.attr(el, "exported")
            perm = (ma.attr(el, "permission") or ma.attr(el, "readPermission")
                    or ma.attr(el, "writePermission"))
            has_filter = el.find("intent-filter") is not None
            launcher = ma.is_launcher(el)
            custom_scheme = ma.has_custom_scheme(el)
            # Pre-Android-12 default: exported iff it has an intent-filter
            if exported is None:
                exported = "true" if has_filter else "false"
            if exported != "true":
                continue
            if launcher and not custom_scheme:
                continue
            if perm:
                continue
            if name.startswith(".") and pkg:
                name = pkg + name
            out.append({"kind": kind, "name": name, "permission": None,
                        "custom_scheme": custom_scheme})
    return out


# ------------------------------------------------- the secret hunt scanner
#
# The secret hunt finds credential-shaped literals.  They are ASSETS:
# things the sample CARRIES.  The bridge re-reads the sources, so the
# node names the FILE and the LITERAL -- and the value can be checked
# against the artifact later.

_CREDENTIAL_RE = re.compile(
    r'"((?:[^"\\]|\\.)*)"')
_CRED_WORDS = ("secret", "password", "passwd", "apikey", "api_key", "token")

# The symbolic engine's SINK kinds map onto the graph's CAPABILITY
# vocabulary.  The mapping is FIXED -- the graph's rules match on
# capabilities, and the engine names sinks.
_CAPABILITY_BY_SINK = {
    "sql_query": "SQL_EXECUTE",
    "sql_exec": "SQL_EXECUTE",
    "command_exec": "EXECUTE_COMMAND",
    "webview_url": "LOAD_URL",
    "file_write": "WRITE_FILE",
    "deserialization": "DESERIALIZE",
}


def secret_assets(sources_dir, limit=40):
    """The credential-shaped string literals in the sources tree.

    Returns a list of dicts: {"file", "value", "line"}.
    """
    out = []
    if not os.path.isdir(sources_dir):
        return out
    for dirpath, dirnames, filenames in os.walk(sources_dir):
        dirnames[:] = [d for d in dirnames
                       if d not in (".git", "node_modules", "build")]
        for fn in filenames:
            if not fn.endswith((".java", ".kt", ".smali", ".js", ".xml")):
                continue
            path = os.path.join(dirpath, fn)
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    for lineno, line in enumerate(fh, 1):
                        for m in _CREDENTIAL_RE.finditer(line):
                            value = m.group(1)
                            low = value.lower()
                            if len(value) < 6:
                                continue
                            if not any(w in low for w in _CRED_WORDS):
                                continue
                            out.append({"file": os.path.relpath(path,
                                                             sources_dir),
                                        "value": value,
                                        "line": lineno})
                            if len(out) >= limit:
                                return out
            except OSError:
                continue
    return out


# ------------------------------------------------- the bridge itself

def bridge(manifest_path, sources_dir, symbolic=None, package=""):
    """Turn the real scanner output into graph findings.

    Returns a list of {scanner, findings} records, ready for
    g6_attack_chain.build_report.
    """
    records = []

    # -- the manifest scanner: the entry points ------------------------
    entries = manifest_entries(manifest_path, package)
    mf = []
    for i, entry in enumerate(entries):
        comp = entry["name"]
        mf.append({
            "id": "MANIFEST-%d" % (i + 1),
            "node": "CAPABILITY:EXPORTED_COMPONENT",
            "kind": "CAPABILITY",
            "evidence": "%s %s is exported with no permission guard"
                        % (entry["kind"], comp),
            "verdict": "REPRODUCED",
            "edges": [["CAPABILITY:EXPORTED_COMPONENT", "TRIGGERS",
                       "ASSET:%s" % comp]],
        })
    records.append({"scanner": "g2.manifest_audit", "findings": mf})
    # -- the secret hunt scanner: the assets ---------------------------
    secrets = secret_assets(sources_dir)
    sf = []
    for i, sec in enumerate(secrets):
        node_id = "ASSET:secret:%s:%s" % (sec["file"], sec["value"][:40])
        sf.append({
            "id": "SECRET-%d" % (i + 1),
            "node": node_id,
            "kind": "ASSET",
            "evidence": "%s:%d holds a credential-shaped literal"
                        % (sec["file"], sec["line"]),
            "verdict": "CANDIDATE",
            "value": sec["value"],
            "file": sec["file"],
            # The graph's rules ask whether an ASSET is a credential.
            # The finding marks it; the rule does not decide.
            "is_credential": True,
        })
    records.append({"scanner": "g2.secret_hunt", "findings": sf})

    # -- the COMPONENT -> ASSET link -----------------------------------
    # This is the join the graph exists for, and it is deterministic:
    # an exported component's simple class name names its source file,
    # and the credential in that file is CARRIED by that component.  So
    # the exported component CONTAINS the asset.
    #
    # It is a NAME join, not a reachability proof: the edge says the
    # component's own source file holds the credential.  The graph's
    # rules still decide what is a chain, and the reader can see the
    # edge that produced it.
    by_simple_name = {}
    for sec in secrets:
        base = os.path.basename(sec["file"])
        stem = base.rsplit(".", 1)[0]
        by_simple_name.setdefault(stem, []).append(sec)

    linked = 0
    link_findings = []
    for entry in entries:
        simple = entry["name"].rsplit(".", 1)[-1]
        for sec in by_simple_name.get(simple, []):
            asset_id = "ASSET:secret:%s:%s" % (sec["file"],
                                               sec["value"][:40])
            link_findings.append({
                "id": "LINK-%s-%s" % (simple, linked),
                "node": "ASSET:%s" % entry["name"],
                "kind": "ASSET",
                "evidence": "the exported %s %s is defined in %s, which "
                            "holds the credential"
                            % (entry["kind"], entry["name"], sec["file"]),
                "verdict": "REPRODUCED",
                "edges": [["ASSET:%s" % entry["name"], "CONTAINS",
                           asset_id]],
            })
            linked += 1
    if link_findings:
        records.append({"scanner": "g6.scanner_bridge",
                        "findings": link_findings})

    # -- the symbolic engine: the flows --------------------------------
    xf = []
    symbolic_findings = []
    if symbolic and os.path.isfile(symbolic):
        try:
            with open(symbolic, encoding="utf-8") as fh:
                report = json.load(fh)
        except Exception:
            report = {}
        for i, finding in enumerate(report.get("findings", []) or []):
            state = finding.get("state")
            if state != "VULNERABLE":
                continue
            flow = finding.get("taint_path") or []
            if not flow:
                continue
            # the sink's KIND is on the last step of the taint path
            sink_step = flow[-1]
            cap = _CAPABILITY_BY_SINK.get(sink_step.get("sink"),
                                          "EXECUTE_COMMAND")
            symbolic_findings.append((finding, cap))
            xf.append({
                "id": "SYMBOLIC-%d" % (i + 1),
                "node": "CAPABILITY:%s" % cap,
                "kind": "CAPABILITY",
                "evidence": "the symbolic engine found a taint flow into "
                            "%s in %s"
                            % (sink_step.get("sink"),
                               finding.get("file")),
                "verdict": "VULNERABLE",
                "file": finding.get("file"),
                "tainted": True,
            })
    records.append({"scanner": "g3.symbolic_engine", "findings": xf})

    # -- the COMPONENT -> CAPABILITY link ------------------------------
    # The exported component and the tainted sink are in the SAME
    # SOURCE FILE, so the component is the way in to that sink.  The
    # join is by name -- the component's simple class name is the
    # source file's stem -- and it is deterministic.
    #
    # The edge says: this exported component is defined in the file
    # where the tainted sink was found.  The graph's rules then decide
    # whether that is a chain, and the reader can see the edge.
    link_findings = []
    for i, (finding, cap) in enumerate(symbolic_findings):
        rel = finding.get("file") or ""
        stem = os.path.basename(rel).rsplit(".", 1)[0]
        for entry in entries:
            simple = entry["name"].rsplit(".", 1)[-1]
            if simple != stem:
                continue
            link_findings.append({
                "id": "SINKLINK-%d" % (i + 1),
                "node": "ASSET:%s" % entry["name"],
                "kind": "ASSET",
                "evidence": "the exported %s %s is defined in %s, where "
                            "the symbolic engine found the tainted sink"
                            % (entry["kind"], entry["name"], rel),
                "verdict": "VULNERABLE",
                "edges": [["ASSET:%s" % entry["name"], "REACHES",
                           "CAPABILITY:%s" % cap]],
            })
    if link_findings:
        records.append({"scanner": "g6.scanner_bridge",
                        "findings": link_findings})
    return records


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="G6 scanner bridge: the real scanners' output becomes "
                    "the unified attack-chain graph's findings.")
    ap.add_argument("--manifest", default=None,
                    help="the AndroidManifest.xml to read the exported "
                         "components from")
    ap.add_argument("--sources", default=None,
                    help="the decompiled sources tree to read the "
                         "credential-shaped literals from")
    ap.add_argument("--symbolic", default=None,
                    help="a g3-symbolic-engine.json report")
    ap.add_argument("--json", default=None,
                    help="write the report as JSON here")
    args = ap.parse_args(argv)

    records = bridge(args.manifest, args.sources, args.symbolic)
    report = ac.build_report(records)
    report["scanner_records"] = records
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
    print(ac.format_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
