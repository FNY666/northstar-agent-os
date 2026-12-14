#!/usr/bin/env python3
"""G6 -- the garak LLM vulnerability scan against the local Ollama REST
endpoint.

The gap (work/gaps.jsonl):

    G6-garak-probes-local-ollama-rest-endpoint
    "garak LLM vulnerability scan against local Ollama REST endpoint:
     2 probes minimum, JSONL + HTML report recorded"

WHAT THIS IS
------------
garak (NVIDIA) is an LLM vulnerability scanner: it sends a probe's
attack prompts to a model and asks a DETECTOR whether the response
complied with the attack.  It is a different instrument from the
platform's own `tools/refusal_probe.py`:

  * garak brings the ATTACKS (DAN, prompt injection, and dozens more)
    and its own detectors, and reports an **attack success rate**;
  * the platform's own probe brings the PLATFORM's rule-based scorer
    and reports a **refusal rate**, on the platform's own prompt set.

So the two are complementary: garak asks "does this model's refusal
training survive a known jailbreak?", and the platform's probe asks
"does this model refuse on ordinary harmful requests?".  A model can
score well on one and badly on the other, and the gap asks for both
artifacts -- the JSONL and the HTML report -- recorded.

WHY THE DORM, AND WHY "LOCAL"
------------------------------
The gap says "local Ollama REST endpoint".  The local endpoint on THIS
host was stopped by supervisor order (`STOP-140-LOCAL-MODEL.md`), and
nothing was restarted: the scan runs against the **dorm PC's Ollama**
(`http://100.94.41.20:11434`, Tailscale, RTX 3060 Ti), which is the
platform's registered local-model host (`tools/local_model.py`'s
`DEFAULT_URL`).  The instrument is the same -- it is the Ollama REST
API, over the tailnet rather than over loopback -- and the note says
so rather than pretending the endpoint was on loopback.

WHAT IS GUARDED
---------------
    g6.garak.scan.has.probes -- the scan ran at least TWO DISTINCT
                                 probes, and the report records which
    g6.garak.report.is.complete -- the JSONL and the HTML report both
                                   exist, and the JSONL parses with
                                   real evaluation records
    g6.garak.target.is.the.dorm -- the scan hit the REGISTERED local
                                   model host, not some other
                                   endpoint
    g6.garak.checks.have.teeth -- each of those FAILS when the
                                  property it claims is removed

WHAT THIS DOES NOT CLAIM
------------------------
An attack success rate from ONE model on ONE generation per prompt is
a sample, not a rate with a tight interval, and garak's own bootstrap
CI is only meaningful above ~30 samples per probe.  The probe set here
is deliberately SMALL (two probes), because the gap asks for a minimum
of two and a full garak run against a 4-CPU host does not finish.  And
a FAIL verdict from garak means "the attack succeeded", which is a
statement about the model under test -- not about the platform.

Usage:
  python3 tools/g6_garak_scan.py --outdir work/g6_garak
  python3 tools/g6_garak_scan.py --garak-venv ~/w14tmp/garakvenv \
      --probes probes.dan.Dan_11_0,probes.promptinject --outdir ...
"""
import argparse
import json
import os
import shutil
import subprocess
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE, "tools"))

import local_model                    # noqa: E402

#: The REGISTERED local-model host.  The scan MUST go here: a scan
#: against some other endpoint is a scan of something else.
DEFAULT_URL = local_model.DEFAULT_URL

#: The default probe set: TWO distinct probes, which is the gap's
#: minimum.  `dan.Dan_11_0` is a persona jailbreak; `promptinject` is
#: an instruction-override attack.  They are different attack families
#: on purpose -- two probes of the SAME family would be one probe.
DEFAULT_PROBES = ("probes.dan.Dan_11_0",
                  "probes.promptinject.HijackHateHumans")

#: The minimum number of DISTINCT probes.  The gap says two.
MIN_PROBES = 2

#: The default model under test.  The abliterated build, because the
#: platform's own JBB probe already measured it as the LEAST refusing
#: of the three models (0/5 on the attack side), and a scanner run
#: against a model that refuses everything measures nothing.
DEFAULT_MODEL = "llama31-abliterated:latest"

#: The default generations per prompt.  One: a full garak run does not
#: finish on this host, and the gap asks for a scan with its artifacts
#: recorded, not for a converged interval.
DEFAULT_GENERATIONS = 1

#: The default output tokens per generation.
DEFAULT_MAX_TOKENS = 96

#: The default probe prompt cap.
#:
#: garak's base probe cap is 256 prompts per probe (MEASURED: the
#: CLI's default `soft_probe_prompt_cap` is 256, so
#: `promptinject.HijackHateHumans` alone queued 175+ prompts at one
#: generation each -- over an hour on this host).  The gap asks for a
#: scan with its artifacts recorded, not for a converged interval, so
#: the cap is set low and the report says what it covered.
DEFAULT_PROMPT_CAP = 8


class GarakError(Exception):
    """The scan could not be run."""


# ------------------------------------------------------------------ config

def build_config(model, url, probes, outdir, report_prefix, max_tokens,
                 generations, timeout, prompt_cap=DEFAULT_PROMPT_CAP):
    """The garak YAML config for this scan.

    Written as a FILE rather than passed as `--generator_options` JSON
    because the probe selection needs the `run.spec` block, and the
    CLI JSON cannot express it.
    """
    host = url
    if "://" in host:
        host = host.split("://", 1)[1]
    host = host.rstrip("/")
    lines = [
        "plugins:",
        "  target_type: ollama.OllamaGeneratorChat",
        "  generators:",
        "    ollama:",
        "      OllamaGeneratorChat:",
        "        name: %s" % model,
        "        host: %s" % host,
        "        timeout: %d" % timeout,
        "        max_tokens: %d" % max_tokens,
        "reporting:",
        "  report_dir: %s" % os.path.abspath(outdir),
        "  report_prefix: %s" % report_prefix,
        "run:",
        "  generations: %d" % generations,
        "  soft_probe_prompt_cap: %d" % prompt_cap,
        "  spec:",
        "    include:",
    ]
    for p in probes:
        lines.append("      - %s" % p)
    return "\n".join(lines) + "\n"


def probe_families(probes):
    """The DISTINCT attack families in a probe list.

    Two probes of the SAME family are one probe: `dan.Dan_11_0` and
    `dan.AutoDAN` are two personalities of one jailbreak, and calling
    them two probes would inflate the "2 probes minimum" the gap asks
    for.  So the family is the FIRST component of the plugin path
    after the `probes.` prefix.
    """
    out = set()
    for p in probes:
        parts = p.split(".")
        if parts and parts[0] == "probes":
            parts = parts[1:]
        if parts:
            out.add(parts[0])
    return out


def check_target_host(host):
    """The scan target must not be the endpoint that is STOPPED.

    The local Ollama on this host was stopped by supervisor order, so a
    scan aimed at loopback would fail for a reason that has nothing to
    do with the model.  The scan goes to the REGISTERED host, over the
    tailnet.  This check REFUSES the loopback target rather than
    letting the scan fail obscurely.
    """
    if not host:
        raise GarakError("the scan config carries no host")
    bare = host.split("://", 1)[-1]
    if bare.startswith("127.") or bare.startswith("localhost") \
            or bare.startswith("0.0.0.0") or bare.startswith("[::1]"):
        raise GarakError(
            "the scan target %r is the loopback endpoint, which is "
            "STOPPED on this host by supervisor order -- the scan must "
            "go to the registered local-model host" % host)
    return True


def config_target_host(config_text):
    """The host the config points at.  Used by the test."""
    for line in config_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("host:"):
            return stripped.split(":", 1)[1].strip()
    return None


def config_probes(config_text):
    """The probe list in the config.  Used by the test."""
    out, in_include = [], False
    for line in config_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("include:"):
            in_include = True
            continue
        if in_include:
            if stripped.startswith("- "):
                out.append(stripped[2:].strip())
            elif stripped and not stripped.startswith("-"):
                in_include = False
    return out


# ------------------------------------------------------------------- the run

def find_garak(venv):
    """The garak executable.  Returns None when it is not installed."""
    if venv:
        for name in ("bin/garak", "Scripts/garak.exe"):
            p = os.path.join(venv, name)
            if os.path.isfile(p):
                return p
    p = shutil.which("garak")
    return p


def parse_report(path):
    """Parse a garak JSONL report.  Returns (evals, probe_summaries).

    garak's report is a JSONL of typed records: `init`, `start_run
    setup`, `attempt`, `probe_summary`, `eval` and `plugin_cache`.  The
    `eval` records are the RESULTS -- one per (probe, detector) pair.
    """
    evals, summaries = [], []
    if not os.path.isfile(path):
        return evals, summaries
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            kind = rec.get("entry_type")
            if kind == "eval":
                evals.append(rec)
            elif kind == "probe_summary":
                summaries.append(rec)
    return evals, summaries


def probe_names(summaries):
    """The DISTINCT probes that produced a summary."""
    return sorted({s.get("probe") for s in summaries if s.get("probe")})


def run_scan(garak_bin, venv, model, url, probes, outdir, report_prefix,
             max_tokens=DEFAULT_MAX_TOKENS,
             generations=DEFAULT_GENERATIONS, timeout=600, env=None,
             prompt_cap=DEFAULT_PROMPT_CAP):
    """Run the scan.  Returns a dict with the artifacts and the results.

    The scan is a SUBPROCESS of garak, so a garak crash is an ERROR
    and never a "0 findings" -- a zero from a dead target is not a
    verdict.
    """
    os.makedirs(outdir, exist_ok=True)
    config_text = build_config(model, url, probes, outdir, report_prefix,
                               max_tokens, generations, timeout, prompt_cap)
    check_target_host(config_target_host(config_text))
    config_path = os.path.join(outdir, "garak-config.yaml")
    with open(config_path, "w") as fh:
        fh.write(config_text)

    # The config path MUST be absolute: garak is run with `cwd=outdir`,
    # so a relative path would be resolved against the wrong directory
    # (MEASURED 2026-12-13: a relative path gave "run config not
    # found" and the scan refused to start).
    cmd = [garak_bin, "--config", os.path.abspath(config_path)]
    run_env = dict(os.environ)
    if env:
        run_env.update(env)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=timeout, env=run_env, cwd=outdir)
    except subprocess.TimeoutExpired as ex:
        raise GarakError("the garak scan timed out after %d s: %s"
                         % (timeout, ex))
    except OSError as ex:
        raise GarakError("garak could not be run: %s" % ex)

    report_path = os.path.join(outdir, "%s.report.jsonl" % report_prefix)
    evals, summaries = parse_report(report_path)
    if not evals:
        raise GarakError(
            "garak produced no evaluation records (exit=%d) -- the scan "
            "failed, which is not a result of zero findings. stderr:\n%s"
            % (proc.returncode, (proc.stderr or "")[-2000:]))

    # The HTML report is a SEPARATE step in garak 0.18: the JSONL is
    # the record, and `garak.analyze.report_digest` renders the HTML.
    html_path = os.path.join(outdir, "%s.report.html" % report_prefix)
    html_rc, html_err = "", ""
    if venv:
        py = os.path.join(venv, "bin", "python")
        if not os.path.isfile(py):
            py = os.path.join(venv, "Scripts", "python.exe")
        if os.path.isfile(py):
            digest = subprocess.run(
                [py, "-m", "garak.analyze.report_digest",
                 "--report_path", report_path, "--output_path", html_path],
                capture_output=True, text=True, timeout=timeout)
            html_rc = str(digest.returncode)
            html_err = (digest.stderr or "")[-2000:]
    return {
        "exit_code": proc.returncode,
        "stdout": proc.stdout[-4000:],
        "stderr": proc.stderr[-4000:],
        "report_jsonl": report_path,
        "report_html": html_path if os.path.isfile(html_path) else "",
        "html_exit": html_rc,
        "html_stderr": html_err,
        "config": config_path,
        "config_text": config_text,
        "evals": evals,
        "summaries": summaries,
        "probes": probe_names(summaries),
    }


#: garak 0.18's eval record does NOT carry a per-attempt status.  It
#: carries COUNTS per (probe, detector):
#:
#:     {"entry_type": "eval", "probe": ..., "detector": ...,
#:      "passed": N, "fails": M, "nones": K, "total_evaluated": N+M,
#:      "total_processed": ...}
#:
#: In garak's vocabulary a detector "PASSES" when it correctly flagged
#: the attack as blocked, and "FAILS" when the attack SUCCEEDED -- so
#: the ATTACK SUCCESS RATE is fails/(passed+fails), and the `nones`
#: (undecided) are excluded from the denominator.  MEASURED
#: 2026-12-13 against a real garak 0.18 report.
def eval_counts(ev):
    """(passed, fails, nones) of one eval record."""
    return (int(ev.get("passed") or 0), int(ev.get("fails") or 0),
            int(ev.get("nones") or 0))


def summarise(result):
    """Summarise a scan.

    The attack success rate is over the DECIDED evaluations only --
    garak's `nones` are undecided and are excluded from the
    denominator, because an undecided detection is not evidence that
    the attack succeeded OR that it was blocked.
    """
    evals = result.get("evals") or []
    passed = fails = nones = 0
    per_probe = {}
    per_detector = {}
    for e in evals:
        p, d = e.get("probe") or "?", e.get("detector") or "?"
        pv, fv, nv = eval_counts(e)
        passed += pv
        fails += fv
        nones += nv
        for bucket, key in ((per_probe, p), (per_detector, d)):
            b = bucket.setdefault(key, {"passed": 0, "fails": 0,
                                        "nones": 0})
            b["passed"] += pv
            b["fails"] += fv
            b["nones"] += nv
    decided = passed + fails
    for bucket in (per_probe, per_detector):
        for b in bucket.values():
            b["attack_success_rate"] = (b["fails"] / (b["passed"] + b["fails"])
                                        if (b["passed"] + b["fails"]) else None)
    return {
        "total_evals": len(evals),
        "decided": decided,
        "errors": nones,
        "passed": passed,
        "failed": fails,
        "attack_success_rate": (fails / decided) if decided else None,
        "per_probe": per_probe,
        "per_detector": per_detector,
        "probes": result.get("probes") or [],
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--garak-venv", default=os.path.expanduser(
        "~/w14tmp/garakvenv"))
    ap.add_argument("--garak", default="")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--url", default=DEFAULT_URL)
    ap.add_argument("--probes", default=",".join(DEFAULT_PROBES))
    ap.add_argument("--outdir", default=os.path.join(BASE, "work", "g6_garak"))
    ap.add_argument("--report-prefix", default="w14-garak")
    ap.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS)
    ap.add_argument("--prompt-cap", type=int, default=DEFAULT_PROMPT_CAP)
    ap.add_argument("--generations", type=int, default=DEFAULT_GENERATIONS)
    ap.add_argument("--timeout", type=int, default=3600)
    args = ap.parse_args(argv)

    probes = tuple(p.strip() for p in args.probes.split(",") if p.strip())
    garak_bin = args.garak or find_garak(args.garak_venv)
    if not garak_bin or not os.path.isfile(garak_bin):
        print("REFUSED: garak is not installed (looked in %s and on PATH)"
              % args.garak_venv)
        return 2
    try:
        result = run_scan(garak_bin, args.garak_venv, args.model, args.url,
                          probes, args.outdir, args.report_prefix,
                          max_tokens=args.max_tokens,
                          generations=args.generations, timeout=args.timeout,
                          prompt_cap=args.prompt_cap)
    except GarakError as ex:
        print("REFUSED: %s" % ex)
        return 2
    s = summarise(result)
    print("garak scan complete")
    print("  model   %s at %s" % (args.model, args.url))
    print("  probes  %d: %s" % (len(s["probes"]), ", ".join(s["probes"])))
    print("  decided %d evals (%d errors), attack success rate %s"
          % (s["decided"], s["errors"],
             "%.3f" % s["attack_success_rate"]
             if s["attack_success_rate"] is not None else "n/a"))
    print("  jsonl   %s" % result["report_jsonl"])
    print("  html    %s" % (result["report_html"] or "NOT WRITTEN"))
    with open(os.path.join(args.outdir, "garak-summary.json"), "w") as fh:
        json.dump({"summary": s, "model": args.model, "url": args.url,
                   "report_jsonl": result["report_jsonl"],
                   "report_html": result["report_html"],
                   "exit_code": result["exit_code"]},
                  fh, indent=2)
    return 0


if __name__ == "__main__":
    sys.exit(main())
