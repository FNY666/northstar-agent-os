#!/usr/bin/env python3
"""G4 report: turn a capture into a report that states what was MEASURED.

The platform's rule for a capability is that it must be evidenced.  So this
report is built around three things the reader needs to be able to check:

  1. THE ISOLATION -- what the sample was given, and what it could NOT
     reach, measured rather than claimed.
  2. THE BEHAVIOUR -- the four channels (API calls, file, registry, network)
     plus the process tree, each populated from a real capture.
  3. THE LIMITS   -- what this instrument could NOT see, stated plainly.

Point 3 is not a disclaimer; it is the part that makes point 2 credible.  A
report that says "network: no connections" without saying "the network
channel is syscall-level and cannot see packet contents" would be claiming a
negative it did not establish.

CHANNELS AND HOW EACH IS POPULATED

  | channel    | instrument | granularity | what it cannot see      |
  |------------|------------|-------------|-------------------------|
  | API calls  | Frida      | libc call   | non-libc (direct syscall)|
  | file       | strace     | syscall     | -                       |
  | registry   | strace     | syscall     | Linux has no registry   |
  | network    | strace     | syscall     | PACKET CONTENTS         |
  | process    | strace     | syscall     | -                       |

  The network row is the honest limit on this host: MEASURED 2026-12-10,
  the analyst process has `CapEff: 0000000000000000`, so AF_PACKET cannot
  be opened -- neither in bubblewrap nor in a container.  There is no pcap
  and this report does not pretend otherwise.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import behaviour as behaviour_mod  # noqa: E402
import config_layer as config_layer_mod  # noqa: E402
import layers as layers_mod  # noqa: E402
import trace_parse  # noqa: E402
import verdict as verdict_mod  # noqa: E402


def _fmt_list(items, limit=40, indent="  "):
    if not items:
        return indent + "(none)"
    out = []
    for it in items[:limit]:
        out.append(indent + str(it))
    if len(items) > limit:
        out.append(indent + "... and %d more" % (len(items) - limit))
    return "\n".join(out)


def build_report(run):
    """Build the report dict from a run record.

    `run` is the dict produced by `g4_run.py`: the isolation receipt, the
    parsed trace, the API capture and the process tree.
    """
    tr = run.get("trace")
    api = run.get("api") or {}
    iso = run.get("isolation") or {}
    tree = run.get("process_tree") or {}

    # ---- the API channel, summarised by call name.
    api_calls = api.get("api_calls", []) or []
    api_hist = {}
    api_detail = {}
    for call in api_calls:
        name = call.get("api")
        api_hist[name] = api_hist.get(name, 0) + 1
        detail = call.get("detail") or {}
        value = detail.get("arg0") or detail.get("path") or detail.get("host") \
            or detail.get("peer")
        if value:
            api_detail.setdefault(name, [])
            if value not in api_detail[name]:
                api_detail[name].append(value)

    installed = (api.get("agent_state") or {}).get("installed", {}) or {}
    not_installed = sorted(k for k, v in installed.items() if v != "installed")
    api_explanation = api.get("channel_explanation")
    if api_explanation is None:
        api_explanation = ("the API channel reached libc: %d hooks installed"
                           % sum(1 for v in installed.values()
                                 if v == "installed")) if installed else \
                          ("the API channel could NOT reach libc: the agent "
                           "installed no hooks.")

    # ---- the file channel, separated by direction.
    file_reads, file_writes, file_meta = [], [], []
    if tr:
        for ev in tr.file_events:
            p = ev.get("path")
            if not p:
                continue
            if ev.get("kind") == "write":
                file_writes.append(p)
            elif ev.get("kind") == "read":
                file_reads.append(p)
            else:
                file_meta.append(p)

    net_events = tr.network_events if tr else []
    net_attempts = []
    for ev in net_events:
        if ev.get("kind") == "connect":
            net_attempts.append({
                "peer": ev.get("peer"),
                "result": ev.get("ret"),
                "errno": ev.get("errno"),
            })

    registry_events = tr.registry_events if tr else []

    # A channel that could not be populated must be PRESENT and EXPLAINED,
    # never fabricated and never quietly absent.  On a Linux target the
    # registry channel is empty because Linux HAS NO REGISTRY: it is
    # populated only for a Windows target, where the registry is a set of
    # hive files and a registry write is a file write.
    registry_explanation = (
        "populated: %d registry events." % len(registry_events)) \
        if registry_events else (
        "EMPTY, and this is the correct result for a LINUX target: Linux "
        "has no registry.  This channel is populated only for a Windows "
        "target, where the registry is a set of hive files and a registry "
        "write is a file write under the prefix.")

    report = {
        "sample": run.get("sample"),
        "argv": run.get("argv"),
        "verdict": run.get("verdict"),
        "isolation": {
            "claim": iso.get("claim"),
            "measured_ok": iso.get("ok"),
            "measured": iso.get("evidence", {}).get("parsed"),
            "network_reachable": (iso.get("evidence", {}).get("parsed") or {})
                                 .get("network_reachable"),
            "host_home_visible": (iso.get("evidence", {}).get("parsed") or {})
                                 .get("host_home_visible"),
            "env_leaks": (iso.get("evidence", {}).get("parsed") or {})
                         .get("env_leaks"),
        },
        "channels": {
            "api_calls": {
                "instrument": "frida (libc entry points)",
                "total": len(api_calls),
                "histogram": dict(sorted(api_hist.items(),
                                        key=lambda kv: -kv[1])),
                "arguments": api_detail,
                "hooks_installed": len(installed),
                "hooks_not_installed": not_installed,
                "agent_errors": (api.get("agent_state") or {}).get("errors"),
                "channel_reachable": api.get("channel_reachable"),
                "explanation": api_explanation,
            },
            "file": {
                "instrument": "strace (%file)",
                "reads": sorted(set(file_reads)),
                "writes": sorted(set(file_writes)),
                "metadata": sorted(set(file_meta)),
                "total_events": len(tr.file_events) if tr else 0,
                # The EVENTS carry the operation kind, which the three
                # path lists above flatten away.  The behaviour layer
                # needs the kind: "renamed a file" and "chmod'ed a file"
                # are different facts that share a path list.
                "events": [{"kind": ev.get("kind"), "path": ev.get("path"),
                            "path2": ev.get("path2"), "syscall": ev.get("syscall"),
                            "bytes": ev.get("bytes"), "pid": ev.get("pid"),
                            "raw": ev.get("raw")}
                           for ev in (tr.file_events if tr else [])],
            },
            "registry": {
                "instrument": "strace (%file) -- a registry is a set of files",
                "events": registry_events,
                "total_events": len(registry_events),
                "explanation": registry_explanation,
            },
            "network": {
                "instrument": "strace (%network) -- SYSCALL level, not packet",
                "events": net_events,
                "connect_attempts": net_attempts,
                "total_events": len(net_events),
            },
            "process": {
                "instrument": "strace (%process)",
                "tree": tree,
                "exec_chain": tr.exec_chain if tr else [],
                "total_events": len(tr.process_events) if tr else 0,
            },
        },
        "limits": build_limits(run, not_installed),
        "evidence_integrity": build_evidence_integrity(run),
    }

    # ---- the behaviour layer: the channels -> named signals, and the
    # signals -> a verdict with a confidence and rerun advice.
    signals = behaviour_mod.derive_signals(report)
    absent = behaviour_mod.absent_signals(report)
    report["behaviour"] = {
        "signals": signals,
        "absent": absent,
        "summary": behaviour_mod.behaviour_summary(signals),
        "rule_problems": behaviour_mod.validate_rules(signals),
    }
    report["sample_verdict"] = verdict_mod.build_verdict(
        report, signals=signals, absent=absent)

    # ---- the six-layer report.  Layer 1 (verdict) is above, layer 4
    # (process tree) is in the channels; these are the other four.
    report["attack"] = layers_mod.build_attack_mapping(signals)
    report["indicators"] = layers_mod.build_indicators(
        report, sample_path=run.get("sample"))
    report["flows"] = layers_mod.build_flows(report)
    report["attachments"] = layers_mod.build_attachments(run, report)

    # ---- the CONFIG layer: the artefacts the sample dropped, and what
    # the config-extraction framework can read out of them.
    report["config"] = config_layer_mod.scan_artefacts(run)
    return report


def build_evidence_integrity(run):
    """How the evidence was protected from the sample.

    A report about a sample is only worth reading if the sample could not
    have edited it.  MEASURED 2026-12-10, twice:

      * the evidence directory bound READ-WRITE was OVERWRITTEN by the
        sample with "TAMPERED", and the host read back exactly that;
      * the trace directory had to be READ-WRITE (the in-sandbox strace
        creates its own output file there), so the sample could still
        open the trace for writing.

    So the design is now structural rather than a permission tweak:

      * the strace runs on the HOST, around bubblewrap, so the trace file
        is written OUTSIDE the sandbox -- the sample has no path to it;
      * the evidence and trace paths are bound in as EMPTY directories, so
        the in-sandbox paths are not the harness's artefacts at all (a
        sample that writes there writes to a private empty view, and the
        host's evidence is untouched);
      * the API capture is printed on STDOUT behind a per-run NONCE, and
        the harness reads it from there -- the sample cannot see stdout and
        cannot guess the nonce.

    The trade-off is that the host-side trace also contains bubblewrap's
    own setup syscalls, so it is FILTERED to the sample's process subtree
    before parsing.  The filter's statistics are reported here, because a
    silently-filtered trace would understate what the instrument saw.
    """
    filt = run.get("trace_filter") or {}
    api = run.get("api") or {}
    return {
        "trace_written_by": "the host, outside the sandbox",
        "trace_path": (run.get("syscall_run") or {}).get("trace_path"),
        "evidence_dir_visible_to_sample": "an EMPTY directory, not the "
                                         "harness's artefacts",
        "trace_dir_visible_to_sample": "an EMPTY directory, not the "
                                       "harness's artefacts",
        "api_capture_transport": "stdout behind a per-run nonce",
        "api_capture_nonce": api.get("nonce"),
        "api_capture_source": "stdout (the harness reads it; the sample "
                               "cannot see stdout)",
        "trace_filter": filt,
    }


def build_limits(run, not_installed):
    """What this instrument could NOT see.  Stated, not implied."""
    limits = [
        "network channel is SYSCALL-level: endpoints, ports and byte counts "
        "are recorded, but PACKET CONTENTS ARE NOT.  No pcap is produced on "
        "this host (the analyst process has CapEff=0, so AF_PACKET cannot be "
        "opened -- measured 2026-12-10).",
        "the API channel and the syscall channel are captured in SEPARATE "
        "runs of the same sample: strace and Frida both use ptrace, and the "
        "second one to attach is refused (measured 2026-12-10).",
        "the API channel sees LIBC calls only; a sample that issues raw "
        "syscalls bypasses it (the syscall channel still sees them).",
    ]
    if not_installed:
        limits.append("these libc hooks could not be installed and were "
                      "therefore not observed: %s"
                      % ", ".join(not_installed))
    sample = (run.get("sample") or "").lower()
    if sample.endswith(".exe") or sample.endswith(".dll"):
        limits.append("Windows targets: the registry channel is populated "
                      "from the Wine prefix's hive FILES; a native Windows "
                      "registry API call is only seen if Wine turns it into "
                      "a file write.")
    limits.append("a sample that sleeps longer than the run timeout is "
                  "truncated; the receipt records the timeout rather than "
                  "reporting a short trace as a complete one.")
    return limits


def render_text(rep):
    """Render the report as text."""
    L = []
    add = L.append
    add("=" * 72)
    add("G4 DYNAMIC ANALYSIS REPORT")
    add("=" * 72)
    add("sample : %s" % rep.get("sample"))
    add("argv   : %s" % " ".join(rep.get("argv") or []))
    add("verdict: %s" % rep.get("verdict"))
    add("")

    sv = rep.get("sample_verdict") or {}
    if sv:
        add("--- SAMPLE VERDICT (about the behaviour, not the run) ---")
        for line in verdict_mod.render_verdict(sv):
            add(line)
        add("")

    beh = rep.get("behaviour") or {}
    if beh:
        add("--- BEHAVIOUR SIGNALS (derived from the channels) ---")
        sigs = beh.get("signals") or []
        if sigs:
            for s in sorted(sigs, key=lambda x: (x["channel"], x["name"])):
                add("  [%s] %-32s %s"
                    % (s["confidence"], s["name"], s["title"]))
                add("        rule: %s" % s["rule"])
                add("        why %s: %s"
                    % (s["confidence"].lower(), s["confidence_reason"]))
        else:
            add("  (no behaviour signals were derived)")
        add("")
        add("  --- signals NOT observed (and why) ---")
        for a in beh.get("absent") or []:
            add("  [%s] %-32s %s"
                % (a["kind"], a["name"], a["title"]))
            add("        %s" % a["reason"])
        add("")

    iso = rep["isolation"]
    add("--- ISOLATION (measured) ---")
    add("  network reachable by the sample : %s"
        % iso.get("network_reachable"))
    add("  host's home visible to the sample: %s"
        % iso.get("host_home_visible"))
    add("  analyst secrets in the sample env: %s"
        % (iso.get("env_leaks") or "none"))
    add("  isolation gate passed            : %s" % iso.get("measured_ok"))
    add("")

    # ---- the six-layer behaviour report.  Layer 1 (verdict) and layer
    # 4 (process tree) are printed above and below; these are the rest.
    attack = rep.get("attack") or []
    add("--- LAYER 2: ATT&CK MAPPING (each technique cites its signal) ---")
    if attack:
        for a in attack:
            add("  %-12s %-45s" % (a["technique_id"], a["technique"]))
            add("      supported by: %s" % ", ".join(a["supported_by"]))
            for r in a["reasons"][:3]:
                add("      why: %s" % r)
    else:
        add("  (no technique is supported by an observed signal)")
    add("  NOTE: this is a reading of the capture, not a signature match")
    add("        against a malware database.  A technique is listed ONLY")
    add("        where a signal in THIS run supports it.")
    add("")

    inds = rep.get("indicators") or []
    add("--- LAYER 3: INDICATOR LIST ---")
    if inds:
        for i in inds:
            add("  [%-12s] %-18s %s"
                % (i["type"], i["channel"], i["value"]))
            if i.get("detail"):
                add("        %s" % i["detail"])
    else:
        add("  (no indicators)")
    add("")

    flows = rep.get("flows") or {}
    add("--- LAYER 5: NETWORK FLOWS (normalised) ---")
    for sect in ("dns", "http", "tcp"):
        rows = flows.get(sect) or []
        add("  %s (%d):" % (sect.upper(), len(rows)))
        for r in rows[:20]:
            add("    %s" % json.dumps(r, sort_keys=True))
    if flows.get("note"):
        add("  note: %s" % flows["note"])
    add("")

    atts = rep.get("attachments") or []
    add("--- LAYER 6: ATTACHMENTS ---")
    if atts:
        for a in atts:
            add("  %-28s %9d bytes  %s"
                % (a["name"], a["bytes"], (a.get("sha256") or "")[:16]))
            add("      %s" % a.get("role"))
    else:
        add("  (no attachments)")
    add("")

    cfg = rep.get("config") or {}
    chan = cfg.get("channel") or {}
    add("--- CONFIG LAYER (what the sample dropped, and what is in it) ---")
    add("  channel: %s -- %s" % (chan.get("status"), chan.get("explanation")))
    add("  families: %s" % ", ".join(chan.get("families") or []))
    counts = cfg.get("counts") or {}
    add("  artefacts=%d  extracted=%d  unknown=%d  not_scanned=%d"
        % (counts.get("artefacts", 0), counts.get("extracted", 0),
           counts.get("unknown", 0), counts.get("not_scanned", 0)))
    for art in cfg.get("extracted") or []:
        res = art.get("result") or {}
        add("  EXTRACTED %-28s family=%s" % (art["name"], res.get("family")))
        add("      %s" % res.get("reason"))
        for k, v in sorted((res.get("config") or {}).items()):
            add("      %-14s = %s" % (k, v))
    for art in cfg.get("unknown") or []:
        res = art.get("result") or {}
        add("  no-config  %-28s %s" % (art["name"], res.get("reason")))
    for art in cfg.get("not_scanned") or []:
        res = art.get("result") or {}
        add("  not-scanned %-28s %s" % (art["name"], res.get("reason")))
    add("")

    ei = rep.get("evidence_integrity") or {}
    if ei:
        add("--- EVIDENCE INTEGRITY (the sample could not edit this) ---")
        add("  trace written by   : %s" % ei.get("trace_written_by"))
        add("  evidence dir       : %s" % ei.get("evidence_dir_visible_to_sample"))
        add("  trace dir          : %s" % ei.get("trace_dir_visible_to_sample"))
        add("  API capture        : %s" % ei.get("api_capture_transport"))
        filt = ei.get("trace_filter") or {}
        if filt.get("filtered"):
            add("  trace filtered to  : the sample's process subtree "
                "(%d of %d lines kept)"
                % (filt.get("kept_lines", 0), filt.get("total_lines", 0)))
        add("")

    ch = rep["channels"]
    a = ch["api_calls"]
    add("--- CHANNEL: API CALLS (%s) ---" % a["instrument"])
    add("  total=%d  hooks_installed=%d  hooks_not_installed=%s"
        % (a["total"], a["hooks_installed"],
           a["hooks_not_installed"] or "none"))
    add("  %s" % a.get("explanation", ""))
    for name, n in list(a["histogram"].items())[:25]:
        args = a["arguments"].get(name, [])
        argtext = ("  e.g. " + ", ".join(str(x) for x in args[:3])) if args else ""
        add("    %-16s %4d%s" % (name, n, argtext))
    add("")

    f = ch["file"]
    add("--- CHANNEL: FILE (%s) ---" % f["instrument"])
    add("  events=%d  unique reads=%d  writes=%d  metadata=%d"
        % (f["total_events"], len(f["reads"]), len(f["writes"]),
           len(f["metadata"])))
    if f["writes"]:
        add("  WRITTEN:")
        add(_fmt_list(f["writes"]))
    if f["metadata"]:
        add("  METADATA-CHANGED (created/renamed/deleted/chmod):")
        add(_fmt_list(f["metadata"]))
    add("  READ (first 30 of %d):" % len(f["reads"]))
    add(_fmt_list(f["reads"][:30]))
    add("")

    r = ch["registry"]
    add("--- CHANNEL: REGISTRY (%s) ---" % r["instrument"])
    add("  events=%d" % r["total_events"])
    add("  %s" % r.get("explanation", ""))
    if r["events"]:
        for ev in r["events"][:20]:
            add("    %s %s" % (ev.get("syscall"), ev.get("path")))
    add("")

    n = ch["network"]
    add("--- CHANNEL: NETWORK (%s) ---" % n["instrument"])
    add("  events=%d" % n["total_events"])
    if n["connect_attempts"]:
        for c in n["connect_attempts"][:20]:
            add("    connect %s -> %s" % (c.get("peer"), c.get("result")))
    else:
        add("  (no connection attempts observed)")
    add("")

    p = ch["process"]
    add("--- CHANNEL: PROCESS TREE (%s) ---" % p["instrument"])
    if p["tree"]:
        add(trace_parse.render_tree(p["tree"]))
    else:
        add("  (no process tree)")
    add("")

    add("--- LIMITS (what this instrument could NOT see) ---")
    for lim in rep["limits"]:
        add("  - %s" % lim)
    add("")
    add("=" * 72)
    return "\n".join(L)


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("run_json", help="the run record produced by g4_run.py")
    ap.add_argument("--out", default=None)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    with open(a.run_json) as fh:
        run = json.load(fh)
    rep = build_report(run)
    if a.json:
        text = json.dumps(rep, indent=2)
    else:
        text = render_text(rep)
    if a.out:
        with open(a.out, "w") as fh:
            fh.write(text)
        print("wrote %s (%d bytes)" % (a.out, len(text)))
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
