#!/usr/bin/env python3
"""G4 verdict: what the run established, how much to trust it, what to change.

THE PROBLEM THIS EXISTS FOR
----------------------------
The G4 harness's run verdict (ISOLATED / SAMPLE-EXITED / ...) is about the
RUN, not the sample's malice.  That is deliberate -- a sample is not
"safe" because it made no network calls.  But it leaves the reader with
two gaps that the dig report names (`G4-verdict-confidence-rerun-advice`):

  * the verdict must be about the SAMPLE'S BEHAVIOUR, with a confidence
    and a reason for that confidence; and
  * **a zero-behaviour sample is UNDETERMINED, never CLEAN.**  "We saw
    nothing" and "there was nothing to see" are different claims, and
    only the second one is a finding.

THE THREE VERDICTS
-------------------
    MALICIOUS      the behaviour observed is inconsistent with benign
                   activity -- but only when the signals that establish
                   it were actually OBSERVED.
    SUSPICIOUS     the behaviour observed is unusual but not conclusive.
    BENIGN         the behaviour observed is consistent with benign
                   activity.
    UNDETERMINED   the run established nothing either way.

UNDETERMINED is the DEFAULT and it is reached in three different ways,
which the reason states explicitly:

  * ZERO BEHAVIOUR      no signal was derived at all, and the channels
                        that were populated were populated -- so the
                        sample really did nothing observable.  Still
                        UNDETERMINED, because "nothing observable" is
                        not "clean": the instrument sees libc calls, file
                        paths and syscalls, not intent.
  * CHANNEL BLIND       a channel that would have carried the decisive
                        signal could not be populated (e.g. a statically
                        linked target has no libc to hook), so the
                        absence of that signal proves nothing.
  * INSTRUMENT FAILED  the run itself failed (isolation not measured,
                        the sample crashed the instrument), so the
                        evidence is not admissible.

THE RERUN ADVICE
----------------
The gap says "report what to change next run".  So the advice is derived
from the ACTUAL limits of THIS run, not from a template: a channel that
could not be populated names the change that would populate it.  A run
with nothing to improve says so, rather than inventing advice.
"""
import os

#: The verdicts, in order of decreasing strength of the claim.
VERDICTS = ("MALICIOUS", "SUSPICIOUS", "BENIGN", "UNDETERMINED")

#: Signals that are consistent with benign activity.  A signal here can
#: still be reported as observed; it just does not, by itself, move the
#: verdict.  `process.exec` is here because forking or exec'ing a helper
#: is a COMMON pattern (the real `git-lfs` execs `git`), so on its own
#: it is not evidence of anything.
BENIGN_SIGNALS = frozenset([
    "discovery.environment",
    "network.connect.attempt",
    "network.listener",
    "permissions.changed",
    "evasion.rename",
    "process.exec",
    "process.fork",
])

#: Signals that are strong evidence of malicious intent when OBSERVED.
STRONG_SIGNALS = frozenset([
    "persistence.location",
    "persistence.startup",
    "collection.read.sensitive",
    "defense.evasion",
    "registry.write",
])

#: Signals that are suggestive but not conclusive on their own.
SUSPICIOUS_SIGNALS = frozenset([
    "network.dns.resolution",
    "network.connect.succeeded",
    "network.connect.external",
])


def build_verdict(report, signals=None, absent=None):
    """Build the sample-behaviour verdict, with confidence and advice.

    Returns a dict:
        verdict           one of VERDICTS
        reason            why, in one sentence
        confidence        HIGH / MEDIUM / LOW
        confidence_reason why THAT confidence
        basis             the signals that drove the verdict
        rerun_advice      what to change next run, derived from the
                          actual limits of THIS run
        limits            the limits that drove the advice
    """
    if signals is None:
        signals = []
    if absent is None:
        absent = []

    observed = {s["name"] for s in signals}
    limits = report.get("limits") or []
    run_verdict = report.get("verdict") or ""
    iso = report.get("isolation") or {}

    # ---- the run must be admissible before the behaviour means anything.
    if run_verdict == "ISOLATION-FAIL" or iso.get("measured_ok") is False:
        return {
            "verdict": "UNDETERMINED",
            "reason": "the isolation could not be established, so the "
                      "observed behaviour is not admissible evidence",
            "confidence": "LOW",
            "confidence_reason": "the run itself failed; nothing it "
                                 "observed can be trusted",
            "basis": [],
            "rerun_advice": ["fix the isolation first -- no behaviour "
                             "reading of this run is usable"],
            "limits": limits,
        }

    # ---- the decisive question: was anything observed AT ALL?
    if not signals:
        blind = [a for a in absent if a.get("kind") == "channel-blind"]
        if blind:
            reason = ("no behaviour signal could be derived, and %d "
                      "channel(s) could not be populated, so the absence "
                      "of behaviour is not evidence of its absence"
                      % len(blind))
            kind = "CHANNEL BLIND"
            advice = _advice_for_blind(blind, report)
        else:
            reason = ("no behaviour signal was derived at all; the "
                      "channels that were populated carried no behaviour, "
                      "so the sample is UNDETERMINED -- not CLEAN")
            kind = "ZERO BEHAVIOUR"
            advice = _advice_for_zero(report)
        return {
            "verdict": "UNDETERMINED",
            "reason": reason,
            "confidence": "LOW",
            "confidence_reason": "the run observed nothing to base a "
                                 "behaviour reading on",
            "basis": [],
            "rerun_advice": advice,
            "limits": limits,
            "observed_kind": kind,
        }

    strong = sorted(observed & STRONG_SIGNALS)
    suspicious = sorted(observed & SUSPICIOUS_SIGNALS)

    # ---- how much of the picture is missing?  That caps the confidence.
    #
    # A channel that is NOT APPLICABLE does not cap the confidence: Linux
    # has no registry, so the registry signal cannot exist on this
    # platform -- that is a fact about the platform, not a hole in the
    # observation.  Only a channel that COULD have carried a signal and
    # did not (a statically linked target, a crashed instrument) caps it.
    blind = [a for a in absent
             if a.get("kind") == "channel-blind"
             and a["name"] != "registry.write"]
    blind_names = {a["name"] for a in blind}

    # Every verdict states the instrument's own limit, because a verdict
    # that reads as a statement about the SAMPLE rather than about what
    # was observed is the exact fault this module exists to prevent.
    CAVEAT = ("the instrument sees syscalls and paths, not intent, so no "
              "verdict here is a statement that the sample is harmless")

    if strong:
        verdict = "MALICIOUS"
        conf = "HIGH" if not blind else "MEDIUM"
        reason = ("%d strong signal(s) were observed: %s"
                  % (len(strong), ", ".join(strong)))
        conf_reason = ("every strong signal was observed directly by the "
                       "instrument" if not blind else
                       "the strong signal(s) were observed directly, but "
                       "%d channel(s) were blind, so the reading is not "
                       "exhaustive" % len(blind))
    elif suspicious:
        verdict = "SUSPICIOUS"
        conf = "MEDIUM" if not blind else "LOW"
        reason = ("%d suggestive signal(s) were observed and no strong "
                  "signal was: %s" % (len(suspicious),
                                       ", ".join(suspicious)))
        conf_reason = ("the observed signals are suggestive rather than "
                       "decisive")
    else:
        verdict = "BENIGN"
        conf = "MEDIUM" if not blind else "LOW"
        reason = ("the observed behaviour is consistent with benign "
                  "activity: %s" % ", ".join(sorted(observed)))
        conf_reason = ("the observed behaviour is benign")

    if blind:
        conf_reason += (", but %d channel(s) were blind, so a decisive "
                        "signal may have been missed" % len(blind))
    conf_reason += "; " + CAVEAT

    return {
        "verdict": verdict,
        "reason": reason,
        "confidence": conf,
        "confidence_reason": conf_reason,
        "basis": {"strong": strong, "suggestive": suspicious,
                  "benign": sorted(observed & BENIGN_SIGNALS)},
        "rerun_advice": _advice_for_verdict(report, verdict, blind),
        "limits": limits,
        "blind_channels": sorted(blind_names),
    }


def _advice_for_blind(blind, report):
    """A blind channel names the change that would populate it."""
    advice = []
    for a in blind:
        if a["name"] == "registry.write":
            advice.append("the registry channel cannot be populated on "
                          "Linux: run the sample under a Wine prefix (or on "
                          "Windows) and the hive files become the registry "
                          "channel")
        elif a.get("channel") == "api":
            advice.append("the API channel was blind: this target has no "
                          "libc to hook (it is statically linked), so run "
                          "it against a dynamically linked build, or use "
                          "the syscall channel alone")
    advice.append("re-run with a longer budget, or on a sample that "
                  "triggers more behaviour, so the populated channels "
                  "carry more than the channels that are blind")
    return advice


def _advice_for_zero(report):
    """Nothing was observed.  What would change that?"""
    advice = []
    ch = report.get("channels") or {}
    api = ch.get("api_calls") or {}
    if not api.get("total"):
        advice.append("the API channel captured no calls: the target may "
                      "be statically linked, or it may have exited before "
                      "calling anything -- check the sample's linkage "
                      "before concluding it is inert")
    if not (ch.get("process") or {}).get("total_events"):
        advice.append("the process channel is empty too: the run probably "
                      "did not reach the sample at all -- check the "
                      "sandbox's exit code")
    advice.append("a zero-behaviour sample is UNDETERMINED, not CLEAN: "
                  "re-run with a behaviour trigger (a decoy document, a "
                  "command-line argument, a network stub) to give the "
                  "sample something to react to")
    advice.append("if the sample is a GUI program, run it under the "
                  "emulation tier, where a guest can be driven")
    return advice


def _advice_for_verdict(report, verdict, blind):
    """Advice derived from what THIS run actually could not see."""
    advice = []
    limits = report.get("limits") or []
    for lim in limits:
        low = lim.lower()
        if "packet contents" in low:
            advice.append("the network channel is syscall-level: to see "
                          "packet contents this host needs CAP_NET_RAW "
                          "(CapEff is 0), so run the capture as root or in "
                          "a privileged namespace")
        if "separate runs" in low:
            advice.append("the API and syscall channels come from two "
                          "runs, so their ordering cannot be compared: "
                          "capture them in one run by using a tracer that "
                          "does not also ptrace (perf, or eBPF)")
        if "libc calls only" in low:
            advice.append("the API channel sees libc calls only: a sample "
                          "issuing raw syscalls bypasses it, so treat the "
                          "syscall channel as the authority for behaviour")
    if blind:
        advice.append("re-run so the blind channel is populated: %s"
                      % ", ".join(a["name"] for a in blind))
    if verdict == "BENIGN":
        advice.append("the reading is BENIGN, not CLEAN: re-run with a "
                      "behaviour trigger before treating the sample as "
                      "harmless")
    if verdict == "MALICIOUS":
        advice.append("re-run to confirm the finding is reproducible and "
                      "not a one-off of this environment")
    return advice


def render_verdict(v):
    """Render the verdict block for the text report."""
    out = []
    out.append("  verdict          : %s" % v.get("verdict"))
    out.append("  reason           : %s" % v.get("reason"))
    out.append("  confidence       : %s" % v.get("confidence"))
    out.append("  confidence why   : %s" % v.get("confidence_reason"))
    basis = v.get("basis") or {}
    if isinstance(basis, dict):
        for key in ("strong", "suggestive", "benign"):
            if basis.get(key):
                out.append("  %-15s : %s"
                           % (key, ", ".join(basis[key])))
    if v.get("observed_kind"):
        out.append("  observation kind : %s" % v["observed_kind"])
    advice = v.get("rerun_advice") or []
    if advice:
        out.append("  rerun advice:")
        for a in advice:
            out.append("    - %s" % a)
    return out
