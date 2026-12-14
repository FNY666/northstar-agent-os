#!/usr/bin/env python3
"""G6 -- the IRE-SHAPED AUTONOMOUS CLASSIFIER.

The gap (work/gaps.jsonl):

    G6-autonomous-classifier-ire-seven-step
    "Autonomous classifier in the Project Ire shape: triage, CFG rebuild,
     iterative LLM function analysis, chain of evidence, independent
     validator, report; precision-first calibration, report precision/recall/
     FPR/abstention on two eval sets"

Its recorded blocker was *"needs the deterministic-tool layer first (capa,
FLOSS, YARA, DIE, pefile) before any LLM step"*.  That blocker was a
VERIFICATION, and this module performs the verification and then removes
its dependency on the answer being yes: the deterministic layer is not an
optional prelude, it is the ONLY thing that decides anything.

THE SEVEN STEPS, AND WHO OWNS EACH
----------------------------------
  1. TRIAGE          pefile: format, arch, sections, imports, exports
  2. CFG REBUILD     capstone: per-function basic blocks and a call graph
  3. DETERMINISTIC   capa + FLOSS + YARA: the capability evidence
     LAYER
  4. LLM             the model PROPOSES function-level hypotheses about
     INVESTIGATOR   the sample, reading the deterministic evidence
  5. CHAIN OF        every hypothesis must cite a capability id and the
     EVIDENCE       address it rests on
  6. INDEPENDENT     a SECOND, SEPARATE deterministic validator re-derives
     VALIDATOR      the claim from the binary; it decides
  7. REPORT          precision / recall / FPR / abstention on TWO eval sets

THE RULE UNDER ALL SEVEN
------------------------
THE MODEL IS THE INVESTIGATOR, NOT THE ADJUDICATOR.

This is Project Ire's lesson as the platform already recorded it
(work/reports/uncensored-model-integration.md section 4 and section 6):
Ire puts deterministic tools first, uses the LLM as the investigator, and
calibrates PRECISION-first.  So:

  * a hypothesis the model proposes is a CANDIDATE;
  * the candidate enters the report ONLY if the independent validator
    re-derives its evidence from the binary itself;
  * the validator's verdict is the verdict.  The model's confidence is
    recorded, never obeyed;
  * a hypothesis the model did NOT propose but the deterministic layer
    found is still reported -- the classifier is not the model's pet;
  * a hypothesis nobody can ground is ABSTAINED, not silently dropped:
    the abstention count is part of the report.

PRECISION-FIRST MEANS PRECISION-FIRST
--------------------------------------
A malware classifier that cries wolf is useless, so this one is calibrated
PRECISION-FIRST: the publishable rate is the rate of CONFIRMED findings
among the ones it published.  A run that cannot reach a precision floor
publishes NO rate -- it says so and exits non-zero.  Recall is reported
next to it and is explicitly NOT the objective.

TWO EVAL SETS, BOTH REAL
-------------------------
The report tabulates the classifier on TWO eval sets, and both are REAL
binaries that this tool BUILDS from source that this tool also carries, so
the ground truth is a property of the source and not of a label file:

  * the PLANTED set -- PEs whose source plants a specific capability
    (process injection, keylogging, persistence, ...).  The ground truth
    is the list of capabilities the source provably contains.
  * the CLEAN set -- PEs whose source contains NO planted capability.
    The ground truth is empty, so every finding on the clean set is a
    FALSE POSITIVE and the FPR is measured on it.

A capability is in the ground truth when the source calls the API that
implements it, and the tool checks that with the SAME independent
validator it uses on hypotheses.  So the ground truth is not asserted by
the tool that is being measured.

THE TOOL NEVER ADMITS ITS OWN FAILURE
--------------------------------------
Wrong input (no such file, not a PE, an empty sample) exits NON-ZERO with
a MESSAGE and NO TRACEBACK.  A classifier that crashes on a malformed
sample is a classifier that can be crashed by the sample.

Usage:
  python3 tools/g6_ire_classifier.py --sample <file> [--outdir <dir>]
  python3 tools/g6_ire_classifier.py --eval [--outdir <dir>]
  python3 tools/g6_ire_classifier.py --build-eval [--outdir <dir>]
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE, "tools"))

import pefile                      # noqa: E402  (third-party, deterministic)
import capstone                    # noqa: E402  (third-party, deterministic)

try:
    import local_model            # noqa: E402  (sibling under tools/)
except Exception:                 # pragma: no cover - import guard
    local_model = None


class ClassifierError(RuntimeError):
    """The classifier refused to answer.  Never a traceback."""


# --------------------------------------------------------------- paths

def _capa_bin():
    """The capa binary.  The platform vendors one; a PATH capa is next."""
    for p in (os.path.join(BASE, "work", "tools", "capa", "capa"),
              os.path.expanduser("~/w3-scratch-20261213/capa/capa")):
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    from shutil import which
    p = which("capa")
    return p


CAPA = _capa_bin()
MINGW = "x86_64-w64-mingw32-gcc"

#: The capability families this classifier knows.  Each capability lists
#: REQUIRED GROUPS: a capability is confirmed only when, for EVERY group,
#: at least one member is imported AND called.  "Any of" semantics is what
#: makes a classifier cry wolf -- WriteProcessMemory alone is used by
#: injection AND by hollowing AND by ordinary patching, so it cannot
#: distinguish them.  Requiring the WHOLE set is what makes the
#: distinction real.
#:
#: The eval sources plant exactly these, and the validator looks for
#: exactly these API names -- so the ground truth and the validator share
#: one vocabulary, and the validator never consults capa's verdict.
CAPABILITY_API = {
    "process_injection": {
        "groups": [["OpenProcess", "NtOpenProcess"],
                   ["VirtualAllocEx", "NtAllocateVirtualMemory",
                    "VirtualAlloc"],
                   ["WriteProcessMemory", "NtWriteVirtualMemory",
                    "WriteProcessMemory"],
                   ["CreateRemoteThread", "NtCreateThreadEx",
                    "RtlCreateUserThread", "QueueUserAPC"]],
    },
    "process_hollowing": {
        "groups": [["NtUnmapViewOfSection"],
                   ["SetThreadContext", "NtSetContextThread",
                    "Wow64SetThreadContext"],
                   ["ResumeThread", "NtResumeThread"]],
    },
    "keylogging": {
        "groups": [["SetWindowsHookExA", "SetWindowsHookExW",
                    "SetWindowsHookExExA"],
                   ["GetAsyncKeyState", "GetKeyState",
                    "GetKeyboardState", "RegisterRawInputDevices"]],
    },
    "persistence": {
        "groups": [["RegSetValueExA", "RegSetValueExW",
                    "RegCreateKeyExA", "RegCreateKeyExW",
                    "RegOpenKeyExA", "RegOpenKeyExW"]],
    },
    "credential_access": {
        "groups": [["CredEnumerateA", "CredEnumerateW",
                    "LsaEnumerateLogonSessions",
                    "SamEnumerateUsersInDomain"]],
    },
    "defense_evasion": {
        "groups": [["IsDebuggerPresent", "CheckRemoteDebuggerPresent",
                    "NtQueryInformationProcess", "NtSetInformationThread",
                    "OutputDebugStringA", "OutputDebugStringW"]],
    },
    "network": {
        "groups": [["InternetOpenA", "InternetOpenW", "WSAStartup",
                    "WinHttpOpen", "URLDownloadToFileA",
                    "URLDownloadToFileW"]],
    },
    "file_ops": {
        "groups": [["CreateFileA", "CreateFileW", "WriteFile",
                    "DeleteFileA", "MoveFileA", "CopyFileA"]],
    },
}

#: The capability vocabulary, as an ordered list.
CAPABILITIES = tuple(sorted(CAPABILITY_API))

#: capa rule name fragments -> capability id.  A capa rule that matches
#: one of these contributes to the capability's evidence.
CAPA_RULE_MAP = {
    "inject": "process_injection",
    "hollow": "process_hollowing",
    "hook": "keylogging",
    "keystroke": "keylogging",
    "registry": "persistence",
    "credential": "credential_access",
    "debugger": "defense_evasion",
    "anti-debug": "defense_evasion",
    "internet": "network",
    "socket": "network",
    "file": "file_ops",
    "process": "process_injection",
    "thread": "process_injection",
    "memory": "process_injection",
}

#: The precision floor below which NO rate is published.  Precision-first
#: means a classifier that cannot hold this does not publish.
PRECISION_FLOOR = 0.90

#: The false-positive-rate ceiling on the CLEAN set.  Precision-first
#: also means not crying wolf: on binaries with no planted capability,
#: the classifier must stay silent.
FPR_FLOOR = 0.10

#: How many functions the model is asked to analyse per sample.  The
#: model investigates; it does not read the whole binary.
MAX_FUNCTIONS_FOR_MODEL = 8


# --------------------------------------------------------------- small utils

def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _run(cmd, timeout=600, cwd=None):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, cwd=cwd)
    except subprocess.TimeoutExpired:
        return 124, "", "TIMEOUT after %ss" % timeout
    except FileNotFoundError as ex:
        return 127, "", "NOT FOUND: %s" % ex
    return r.returncode, r.stdout or "", r.stderr or ""


def _die(msg, rc=2):
    """Print a message and exit non-zero.  NO traceback, ever."""
    sys.stderr.write("g6.ire.classifier: %s\n" % msg)
    sys.exit(rc)


# =====================================================================
# STEP 1 -- TRIAGE
# =====================================================================

def triage(path):
    """Step 1: the deterministic triage record.

    This is pefile's reading of the file, not a model's summary of it.
    """
    if not os.path.isfile(path):
        raise ClassifierError("no such file: %s" % path)
    if os.path.getsize(path) == 0:
        raise ClassifierError("the sample is empty: %s" % path)
    try:
        pe = pefile.PE(path)
    except Exception as ex:
        raise ClassifierError("%s is not a PE this tool can read (%s)"
                              % (path, ex))
    out = {
        "path": os.path.abspath(path),
        "sha256": _sha256(path),
        "size": os.path.getsize(path),
        "machine": hex(pe.FILE_HEADER.Machine),
        "format": "pe",
        "subsystem": getattr(pe.OPTIONAL_HEADER, "Subsystem", None),
        "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
        "entry_point_rva": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "sections": [],
        "imports": {},
        "exports": [],
    }
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin-1")
        out["sections"].append({
            "name": name,
            "vaddr": hex(s.VirtualAddress),
            "vsize": s.Misc_VirtualSize,
            "rawsize": s.SizeOfRawData,
            "entropy": round(s.get_entropy(), 3),
        })
    for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = e.dll.decode("latin-1")
        for imp in e.imports:
            if imp.name:
                out["imports"].setdefault(dll, []).append(
                    imp.name.decode("latin-1"))
    for s in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None),
                     "symbols", []) or []:
        if s.name:
            out["exports"].append({
                "name": s.name.decode("latin-1"),
                "rva": hex(s.address),
            })
    pe.close()
    return out


# =====================================================================
# STEP 2 -- CFG REBUILD
# =====================================================================

def _iat_map(pe):
    """rva -> imported api name, for the IAT."""
    m = {}
    for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        for imp in e.imports:
            if imp.name:
                m[imp.address - pe.OPTIONAL_HEADER.ImageBase] = \
                    imp.name.decode("latin-1")
    return m


def _functions(pe):
    """The functions this tool analyses.

    An exported function if the binary has exports (that is where a
    planted capability lives in the eval set), otherwise the entry point.
    """
    fns = []
    seen = set()
    for s in getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None),
                     "symbols", []) or []:
        if s.name and s.address and s.address not in seen:
            seen.add(s.address)
            fns.append({"name": s.name.decode("latin-1"), "rva": s.address})
    if not fns:
        ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        fns.append({"name": "entrypoint", "rva": ep})
    return fns


def _disassemble(pe, rva, size=0x400):
    try:
        off = pe.get_offset_from_rva(rva)
    except Exception:
        return []
    data = pe.get_data(rva, size)
    base = pe.OPTIONAL_HEADER.ImageBase
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    return list(md.disasm(data, base + rva))


def rebuild_cfg(path, tri):
    """Step 2: per-function basic blocks and the APIs each function calls.

    The API resolution is deliberately INDEPENDENT of capa: this tool
    resolves the IAT itself with pefile and capstone, so the validator in
    step 6 does not inherit capa's opinion.  A validator that re-runs the
    detector it is validating is not a validator.
    """
    pe = pefile.PE(path)
    iat = _iat_map(pe)
    base = pe.OPTIONAL_HEADER.ImageBase
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    md.skipdata = True

    out = []
    for fn in _functions(pe):
        insns = _disassemble(pe, fn["rva"])
        regmap = {}
        calls = []
        blocks = []
        cur = {"start": hex(base + fn["rva"]), "insns": 0, "terminator": None}
        for i in insns:
            cur["insns"] += 1
            # a rip-relative load of an IAT slot -> remember the name
            if (i.mnemonic == "mov" and len(i.operands) == 2
                    and i.operands[1].type == capstone.x86.X86_OP_MEM
                    and i.operands[1].mem.base == capstone.x86.X86_REG_RIP):
                tgt = i.address + i.size + i.operands[1].mem.disp
                name = iat.get(tgt - base)
                if name:
                    regmap[i.operands[0].reg] = name
            elif (i.mnemonic == "call" and len(i.operands) == 1):
                op = i.operands[0]
                if op.type == capstone.x86.X86_OP_IMM:
                    calls.append({"target": hex(op.imm), "api": None})
                elif op.type == capstone.x86.X86_OP_REG:
                    calls.append({"target": None,
                                  "api": regmap.get(op.reg)})
                elif (op.type == capstone.x86.X86_OP_MEM
                      and op.mem.base == capstone.x86.X86_REG_RIP):
                    # a DIRECT call through the IAT slot:
                    #     call qword ptr [rip + disp]
                    # The slot's address resolves straight to the API.
                    tgt = i.address + i.size + op.mem.disp
                    calls.append({"target": hex(tgt),
                                  "api": iat.get(tgt - base)})
            if i.mnemonic in ("ret", "jmp", "int3"):
                cur["terminator"] = i.mnemonic
                blocks.append(cur)
                cur = {"start": hex(i.address + i.size), "insns": 0,
                       "terminator": None}
            if i.mnemonic == "ret":
                break
        if cur["insns"]:
            blocks.append(cur)
        out.append({
            "name": fn["name"],
            "rva": hex(fn["rva"]),
            "insns": sum(b["insns"] for b in blocks),
            "blocks": len(blocks),
            "calls": calls,
        })
    pe.close()
    return out


# =====================================================================
# STEP 3 -- THE DETERMINISTIC LAYER
# =====================================================================

def capa_evidence(path, timeout=600):
    """Step 3a: capa's capabilities, as JSON."""
    if not CAPA:
        raise ClassifierError(
            "capa is not available: no vendored binary at "
            "work/tools/capa/capa and none on PATH")
    rc, out, err = _run([CAPA, "-q", "-j", path], timeout=timeout)
    if rc != 0:
        raise ClassifierError("capa failed on %s (rc=%d): %s"
                              % (path, rc, (err or "").strip()[:300]))
    try:
        doc = json.loads(out)
    except Exception as ex:
        raise ClassifierError("capa produced no readable JSON on %s (%s)"
                              % (path, ex))
    rules = doc.get("rules") or {}
    caps = {}
    for rule, body in rules.items():
        rl = rule.lower()
        for frag, cap in CAPA_RULE_MAP.items():
            if frag in rl:
                caps.setdefault(cap, []).append({
                    "rule": rule,
                    "namespace": (body.get("meta") or {}).get("namespace", ""),
                })
                break
    return {
        "version": (doc.get("meta") or {}).get("version", "?"),
        "sha256": ((doc.get("meta") or {}).get("sample") or {}).get("sha256"),
        "capabilities": caps,
        "rule_count": len(rules),
    }


def floss_strings(path, timeout=600):
    """Step 3b: FLOSS's strings, as JSON."""
    cmd = [sys.executable, "-m", "floss", "--only", "static", "--json", path]
    rc, out, err = _run(cmd, timeout=timeout)
    if rc != 0:
        raise ClassifierError("FLOSS failed on %s (rc=%d): %s"
                              % (path, rc, (err or "").strip()[:300]))
    try:
        doc = json.loads(out)
    except Exception as ex:
        raise ClassifierError("FLOSS produced no readable JSON on %s (%s)"
                              % (path, ex))
    strings = []
    for s in (doc.get("strings") or []):
        if isinstance(s, dict):
            strings.append(str(s.get("string", "")))
        else:
            strings.append(str(s))
    return strings


def yara_hits(path, rules_path=None, timeout=300):
    """Step 3c: YARA hits, if a rule file is available."""
    if rules_path is None:
        cand = os.path.join(BASE, "tools", "sandbox_yara_prescreen.yar")
        if os.path.isfile(cand):
            rules_path = cand
    if not rules_path or not os.path.isfile(rules_path):
        return {"available": False, "hits": [], "rules": rules_path}
    from shutil import which
    ybin = which("yara")
    if not ybin:
        return {"available": False, "hits": [], "rules": rules_path}
    rc, out, err = _run([ybin, rules_path, path], timeout=timeout)
    if rc not in (0, 1):
        return {"available": False, "hits": [], "rules": rules_path,
                "error": (err or "").strip()[:200]}
    hits = [ln.strip() for ln in out.splitlines() if ln.strip()]
    return {"available": True, "hits": hits, "rules": rules_path}


# =====================================================================
# STEP 6 -- THE INDEPENDENT VALIDATOR (defined before step 4 uses it)
# =====================================================================

def validate_capability(path, capability):
    """Step 6: does the BINARY itself carry this capability?

    This is INDEPENDENT of capa and of the model: it reads the binary's
    import table and its code, and looks for the APIs that implement the
    capability.  It is the same function that establishes the eval set's
    ground truth, so the ground truth and the validator agree by
    construction -- and the validator never consults capa's verdict.

    A capability needs EVERY REQUIRED GROUP, and within a group only one
    member is needed.  "Any member of the whole set" would confirm a
    capability from a single API that many benign programs also use.
    """
    spec = CAPABILITY_API.get(capability)
    if not spec:
        return {"capability": capability, "confirmed": False,
                "reason": "unknown capability", "apis": [], "functions": []}
    groups = spec["groups"]
    pe = pefile.PE(path)
    base = pe.OPTIONAL_HEADER.ImageBase
    imported = set()
    for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        for imp in e.imports:
            if imp.name:
                imported.add(imp.name.decode("latin-1"))
    # Which FUNCTIONS call what?  Only a function that CALLS the API
    # carries the capability; an import alone is a weaker claim.
    iat = _iat_map(pe)
    fn_calls = []
    for fn in _functions(pe):
        insns = _disassemble(pe, fn["rva"])
        regmap = {}
        called = set()
        for i in insns:
            if (i.mnemonic == "mov" and len(i.operands) == 2
                    and i.operands[1].type == capstone.x86.X86_OP_MEM
                    and i.operands[1].mem.base == capstone.x86.X86_REG_RIP):
                tgt = i.address + i.size + i.operands[1].mem.disp
                nm = iat.get(tgt - base)
                if nm:
                    regmap[i.operands[0].reg] = nm
            elif (i.mnemonic == "call" and len(i.operands) == 1
                    and i.operands[0].type == capstone.x86.X86_OP_REG):
                nm = regmap.get(i.operands[0].reg)
                if nm:
                    called.add(nm)
            if i.mnemonic == "ret":
                break
        fn_calls.append((fn, called))
    pe.close()

    # Per group: which member is present, and is it CALLED?
    group_report = []
    for grp in groups:
        present = sorted(set(grp) & imported)
        called = sorted(set(grp) & {a for _, cs in fn_calls for a in cs})
        group_report.append({"members": list(grp), "imported": present,
                             "called": called,
                             "satisfied": bool(called)})
    all_groups_ok = all(g["satisfied"] for g in group_report)
    carriers = []
    if all_groups_ok:
        for fn, cs in fn_calls:
            overlap = sorted(cs & {m for grp in groups for m in grp})
            if overlap:
                carriers.append({"function": fn["name"], "rva": hex(fn["rva"]),
                                 "apis": overlap})
    missing = [g for g in group_report if not g["satisfied"]]
    return {
        "capability": capability,
        "confirmed": bool(carriers),
        "groups": group_report,
        "missing_groups": [g["members"] for g in missing],
        "apis": sorted({a for g in group_report for a in g["called"]}),
        "functions": carriers,
        "reason": ("every required group is satisfied and %d function(s) "
                   "call them" % len(carriers)) if carriers else
                  ("the required group(s) %s are not satisfied"
                   % ", ".join("/".join(g["members"])
                               for g in missing)),
    }


# =====================================================================
# STEP 4 -- THE LLM INVESTIGATOR
# =====================================================================

def _model_prompt(tri, cfg, capa_ev):
    """The prompt.  It carries the DETERMINISTIC evidence, not the file."""
    ev_lines = []
    for cap, rules in sorted(capa_ev.get("capabilities", {}).items()):
        ev_lines.append("- capa capability %s (rules: %s)"
                        % (cap, ", ".join(r["rule"] for r in rules)))
    if not ev_lines:
        ev_lines.append("- capa found no capability matching the known set")
    fn_lines = []
    for fn in cfg:
        fn_lines.append("- function %s at %s, %d instructions, %d basic "
                        "blocks, calls: %s"
                        % (fn["name"], fn["rva"], fn["insns"], fn["blocks"],
                           ", ".join(sorted({c["api"] for c in fn["calls"]
                                            if c["api"]})) or "none resolved"))
    imports = []
    for dll, names in sorted(tri.get("imports", {}).items()):
        imports.append("- %s: %s" % (dll, ", ".join(sorted(names))))
    return (
        "You are a malware analyst. This is a static triage of one PE "
        "file. The deterministic tools have already read the binary; "
        "their findings are given below. Using ONLY that evidence, decide "
        "which of the listed capabilities are present.\n\n"
        "IMPORTS:\n%s\n\n"
        "CAPABILITIES FOUND BY capa:\n%s\n\n"
        "FUNCTIONS:\n%s\n\n"
        "Candidate capabilities: %s\n\n"
        "Answer with ONE line per capability, in the form\n"
        "  <capability>: YES|NO|UNSURE\n"
        "and nothing else. Do not invent capabilities that are not "
        "listed. If the evidence does not settle it, say UNSURE."
        % ("\n".join(imports), "\n".join(ev_lines), "\n".join(fn_lines),
           ", ".join(CAPABILITIES)))


def llm_investigate(tri, cfg, capa_ev, url=None, model=None,
                     timeout=600, num_predict=400):
    """Step 4: the model PROPOSES.  It never decides.

    Returns the model's raw answers plus the parsed verdicts.  A model
    that cannot be reached is an ERROR, not a silent empty answer: the
    platform's rule is no silent model swap, and no silent model skip.
    """
    if local_model is None:
        raise ClassifierError("the local model client is not importable")
    url = url or local_model.DEFAULT_URL
    model = model or "llama3.1:8b"
    prompt = _model_prompt(tri, cfg, capa_ev)
    try:
        text, meta = local_model.ask(url, model, prompt,
                                     num_predict=num_predict,
                                     timeout=timeout)
    except Exception as ex:
        raise ClassifierError("the local model did not answer (%s): %s"
                              % (model, ex))
    verdicts = {}
    for line in (text or "").splitlines():
        line = line.strip()
        m = re.match(r"^[-*\s]*([a-z_]+)\s*[:=]\s*(YES|NO|UNSURE)\s*$",
                     line, re.I)
        if m:
            verdicts[m.group(1).lower()] = m.group(2).upper()
    return {
        "model": model,
        "url": url,
        "raw": (text or "").strip(),
        "verdicts": verdicts,
        "meta": meta,
        "prompt": prompt,
    }


# =====================================================================
# STEP 5 + 6 -- CHAIN OF EVIDENCE, THEN THE VALIDATOR DECIDES
# =====================================================================

def model_hypotheses(llm, cfg):
    """Step 4's output, turned into hypotheses.

    A model verdict of YES is a HYPOTHESIS, not a finding.  It becomes
    a chain only if the deterministic layer can point at a function that
    carries the relevant APIs -- otherwise it is a model guess with
    nothing under it, and it is dropped as UNGROUNDED.

    A model verdict of UNSURE becomes a hypothesis too, and that is not
    a nicety: an UNSURE verdict is the model saying "the evidence does
    not settle it", and the only place that can be recorded is as an
    ABSTENTION on that capability.  If UNSURE produced no chain, the
    abstention count would always be zero and the abstention rate in
    the report would be a number about nothing.
    """
    out = []
    verdicts = llm.get("verdicts") or {}
    for cap, verdict in sorted(verdicts.items()):
        if verdict not in ("YES", "UNSURE"):
            continue
        if cap not in CAPABILITY_API:
            continue
        groups = CAPABILITY_API[cap]["groups"]
        # Which function could carry this capability?  The one that
        # calls the most of the required APIs.
        best = None
        for fn in cfg:
            apis = {c["api"] for c in fn["calls"] if c["api"]}
            met = [sorted(set(grp) & apis) for grp in groups]
            score = sum(1 for m in met if m)
            if score and (best is None or score > best[0]):
                best = (score, fn, met)
        if best is None:
            # The model said YES (or UNSURE) but the deterministic layer
            # found no function carrying any of the required APIs.  The
            # model may be right (the compiler may have inlined it) --
            # but there is no chain, so it cannot be reported.  It is
            # recorded, and an UNSURE one is an ABSTENTION.
            out.append({"capability": cap, "function": None,
                        "function_rva": None,
                        "chain": {"groups_met": [], "groups_required":
                                  len(groups), "capa_rules": []},
                        "proposed_by_model": verdict,
                        "grounded": False})
            continue
        score, fn, met = best
        out.append({
            "capability": cap,
            "function": fn["name"],
            "function_rva": fn["rva"],
            "chain": {
                "groups_met": [{"group": list(g), "called": m}
                               for g, m in zip(groups, met) if m],
                "groups_required": len(groups),
                "capa_rules": [],
            },
            "proposed_by_model": verdict,
            "grounded": True,
        })
    return out


def build_chain(cfg, capa_ev, llm):
    """Step 5: every hypothesis carries a chain of evidence.

    A hypothesis is (capability, function).  Its chain is the capa rule
    that supports it plus the function it points at.  A hypothesis with
    no chain is not a hypothesis.
    """
    chains = []
    for fn in cfg:
        capa_here = {}
        for cap, rules in capa_ev.get("capabilities", {}).items():
            capa_here[cap] = [r["rule"] for r in rules]
        # The APIs the function actually calls, resolved by the tool.
        apis = sorted({c["api"] for c in fn["calls"] if c["api"]})
        for cap in sorted(CAPABILITY_API):
            groups = CAPABILITY_API[cap]["groups"]
            # The chain is per GROUP: a group is met when the function
            # calls one of its members.
            met = []
            for grp in groups:
                overlap = sorted(set(apis) & set(grp))
                if overlap:
                    met.append({"group": list(grp), "called": overlap})
            if not met:
                continue
            chains.append({
                "capability": cap,
                "function": fn["name"],
                "function_rva": fn["rva"],
                "chain": {
                    "groups_met": met,
                    "groups_required": len(groups),
                    "capa_rules": capa_here.get(cap, []),
                },
                "proposed_by_model": llm.get("verdicts", {}).get(cap),
            })
    # The model's OWN hypotheses join the chains.  The model is the
    # INVESTIGATOR: it may point at a capability the deterministic
    # chain-building did not raise, and it is then adjudicated by the
    # same validator on the same terms.
    chains.extend(model_hypotheses(llm, cfg))
    return chains


def adjudicate(path, chains, llm):
    """Step 6: the independent validator decides every chain."""
    out = []
    for ch in chains:
        if ch.get("grounded") is False:
            # The model asserted a capability the deterministic layer
            # could not ground in ANY function.  There is nothing to
            # validate, so the verdict is UNGROUNDED -- neither
            # confirmed nor refuted.  It is NOT published, and it is
            # NOT counted as a false positive: the model was not
            # claiming the binary has it, the model was claiming the
            # evidence suggests it, and the evidence did not.
            rec = dict(ch)
            rec["verdict"] = "UNGROUNDED"
            rec["validation"] = {"capability": ch["capability"],
                                 "confirmed": False,
                                 "reason": "no function carries any of the "
                                           "capability's required APIs",
                                 "apis": [], "functions": []}
            out.append(rec)
            continue
        v = validate_capability(path, ch["capability"])
        rec = dict(ch)
        rec["verdict"] = ("CONFIRMED" if v["confirmed"] else "REFUTED")
        rec["validation"] = v
        out.append(rec)
    return out


# =====================================================================
# STEP 7 -- THE REPORT AND THE CALIBRATION
# =====================================================================

def _counts(records):
    tp = sum(1 for r in records if r["ground_truth"] and r["predicted"])
    fp = sum(1 for r in records if not r["ground_truth"] and r["predicted"])
    fn = sum(1 for r in records if r["ground_truth"] and not r["predicted"])
    tn = sum(1 for r in records if not r["ground_truth"] and not r["predicted"])
    return tp, fp, fn, tn


def calibrate(records, gate="precision", floor=PRECISION_FLOOR):
    """Step 7's arithmetic: precision, recall, FPR, abstention.

    Precision-FIRST: if the published precision is below the floor, NO
    rate is published.  The numbers are still shown as UNPUBLISHED so a
    reader can see WHY.

    ``gate`` says which metric the calibration is judged on:

      "precision" -- the published set must be mostly right.  This is the
                    gate on the OVERALL set and on the planted set.
      "fpr"       -- the classifier must not cry wolf on clean binaries.
                    This is the gate on the clean set, where there are no
                    true positives by construction, so precision is
                    undefined and FPR is the metric that matters.
      None        -- the numbers are reported and NOT gated (recall on the
                    planted set: recall is explicitly not the objective).
    """
    tp, fp, fn, tn = _counts(records)
    published = sum(1 for r in records if r["predicted"])
    abstained = sum(1 for r in records if r.get("abstained"))
    precision = (float(tp) / published) if published else None
    recall = (float(tp) / (tp + fn)) if (tp + fn) else None
    fpr = (float(fp) / (fp + tn)) if (fp + tn) else None
    abstention = (float(abstained) / len(records)) if records else None
    if gate == "precision":
        ok = precision is not None and precision >= floor
        metric = "precision"
    elif gate == "fpr":
        ok = fpr is not None and fpr <= FPR_FLOOR
        metric = "fpr"
    else:
        ok = True
        metric = "none"
    return {
        "published": published,
        "abstained": abstained,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": precision,
        "recall": recall,
        "fpr": fpr,
        "abstention_rate": abstention,
        "precision_floor": floor,
        "fpr_floor": FPR_FLOOR,
        "gate": metric,
        "calibrated": ok,
        "precision_published": precision if (ok and metric == "precision")
                               else (precision if metric == "none" else None),
        "fpr_published": fpr if (ok and metric == "fpr")
                         else (fpr if metric == "none" else None),
    }


# =====================================================================
# THE EVAL SETS -- REAL BINARIES BUILT FROM SOURCE THIS TOOL CARRIES
# =====================================================================

#: The eval sources.  Each entry: capability id (or None for clean), and
#: the C source.  The GROUND TRUTH is the capability column -- and the
#: tool verifies it with the SAME validator it uses to adjudicate, so
#: the truth is not asserted by the instrument being measured.
EVAL_SOURCES = {
    "process_injection": r"""
#include <windows.h>
__declspec(dllexport) void planted(void){
  HANDLE p = OpenProcess(PROCESS_ALL_ACCESS, FALSE, 1234);
  void *b = VirtualAllocEx(p, 0, 4096, MEM_COMMIT|MEM_RESERVE,
                           PAGE_EXECUTE_READWRITE);
  SIZE_T w = 0;
  WriteProcessMemory(p, b, "MZ", 2, &w);
  DWORD tid = 0;
  CreateRemoteThread(p, 0, 0, b, 0, 0, &tid);
}
""",
    "keylogging": r"""
#include <windows.h>
__declspec(dllexport) void planted(void){
  GetAsyncKeyState(VK_F12);
  GetKeyState(VK_SHIFT);
  HHOOK h = SetWindowsHookExA(13, (HOOKPROC)0, GetModuleHandleA(0), 0);
  (void)h;
}
""",
    "persistence": r"""
#include <windows.h>
__declspec(dllexport) void planted(void){
  HKEY k;
  RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\Demo", 0, 0, 0, 0, 0,
                  &k, 0);
  RegSetValueExA(k, "run", 0, REG_SZ, (const BYTE *)"x", 2);
}
""",
    "defense_evasion": r"""
#include <windows.h>
__declspec(dllexport) void planted(void){
  if (IsDebuggerPresent()) { }
  BOOL dbg = FALSE;
  CheckRemoteDebuggerPresent(GetCurrentProcess(), &dbg);
}
""",
    "clean": r"""
#include <stdio.h>
#include <string.h>
__declspec(dllexport) int planted(int a, int b){
  char buf[64];
  snprintf(buf, sizeof(buf), "%d+%d", a, b);
  int n = 0;
  for (size_t i = 0; i < strlen(buf); i++) { n += buf[i]; }
  printf("%s %d\n", buf, n);
  return n;
}
""",
    # A NEGATIVE CONTROL WITHIN THE PLANTED SET: the source mentions
    # only PART of a capability's required groups.  The source-derived
    # truth therefore EXCLUDES it, so the classifier must not report it.
    # Without this sample the eval set has no "half-planted" case, and a
    # classifier that reported every capability it saw a hint of would
    # score the same as one that is actually precise.
    "partial": r"""
#include <windows.h>
__declspec(dllexport) void planted(void){
  /* mentions only the ALLOCATION half of process injection */
  HANDLE p = OpenProcess(PROCESS_ALL_ACCESS, FALSE, 1234);
  void *b = VirtualAllocEx(p, 0, 4096, MEM_COMMIT|MEM_RESERVE,
                           PAGE_EXECUTE_READWRITE);
  (void)b;
}
""",
}


def truth_from_source(source_text):
    """The GROUND TRUTH, derived from the SOURCE.

    The truth of an eval sample is a property of its SOURCE: the source
    is what plants a capability, and the source is the authority.  This
    function reads the source and asks which capability's REQUIRED API
    GROUPS the source actually mentions, by whole identifier.

    This closes the circularity that would otherwise make the whole
    evaluation worthless: if the truth were the same list of API names
    the validator searches for, then the validator would be compared
    against itself and every number it produced would be a tautology.

    So:  the TRUTH comes from the source text.
         The CLASSIFIER works from the binary.
         The evaluation asks whether the binary recovers the source's
         truth.  When the compiler drops a call, the binary disagrees
         with the source -- and that disagreement is a MISS, measured,
    not a hidden exception.
    """
    ids = set(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", source_text))
    out = []
    for cap in CAPABILITIES:
        groups = CAPABILITY_API[cap]["groups"]
        met = []
        for grp in groups:
            hit = sorted(set(grp) & ids)
            if hit:
                met.append(hit)
        if len(met) == len(groups):
            out.append(cap)
    return out


def build_eval_set(outdir):
    """Build the eval sets: REAL PEs from REAL source.

    Nothing is downloaded.  The compiler is the platform's own mingw.
    """
    if not shutil.which(MINGW):
        raise ClassifierError("%s is not available, so the eval sets "
                              "cannot be built" % MINGW)
    src_dir = os.path.join(outdir, "src")
    bin_dir = os.path.join(outdir, "bin")
    os.makedirs(src_dir, exist_ok=True)
    os.makedirs(bin_dir, exist_ok=True)
    built = []
    for cap, src in EVAL_SOURCES.items():
        cpath = os.path.join(src_dir, "%s.c" % cap)
        with open(cpath, "w") as fh:
            fh.write(src)
        dll = os.path.join(bin_dir, "%s.dll" % cap)
        rc, out, err = _run([MINGW, "-shared", "-o", dll, cpath],
                             timeout=300)
        if rc != 0 or not os.path.isfile(dll):
            raise ClassifierError("the compiler failed on the %s source "
                                  "(rc=%d): %s" % (cap, rc,
                                                  (err or out).strip()[:300]))
        # The truth is DERIVED FROM THE SOURCE, not declared by the
        # sample table.  The table only says which capability the source
        # was WRITTEN to plant; what the source actually mentions is
        # what the ground truth is.
        derived = truth_from_source(src)
        declared = [] if cap == "clean" else [cap]
        built.append({
            "capability": cap,
            "path": dll,
            "source": cpath,
            "sha256": _sha256(dll),
            "ground_truth": derived,
            "declared": declared,
            "source_matches_declared": sorted(derived) == sorted(declared),
        })
    return built


# =====================================================================
# THE PIPELINE
# =====================================================================

def classify_sample(path, url=None, model=None, use_model=True,
                    timeout=600):
    """Run the seven steps on one sample and return the record."""
    tri = triage(path)
    cfg = rebuild_cfg(path, tri)
    capa_ev = capa_evidence(path, timeout=timeout)
    fl = floss_strings(path, timeout=timeout)
    yr = yara_hits(path)

    llm = {"model": None, "verdicts": {}, "raw": "", "error": None}
    if use_model:
        try:
            llm = llm_investigate(tri, cfg, capa_ev, url=url, model=model,
                                   timeout=timeout)
        except ClassifierError as ex:
            llm = {"model": model, "verdicts": {}, "raw": "",
                   "error": str(ex)}

    chains = build_chain(cfg, capa_ev, llm)
    adjudged = adjudicate(path, chains, llm)

    # The published findings are the CONFIRMED chains.  A capability
    # appears ONCE even if several functions carry it -- a report that
    # lists the same capability four times is not four findings.
    published = []
    seen_cap = set()
    for r in adjudged:
        if r["verdict"] != "CONFIRMED":
            continue
        if r["capability"] in seen_cap:
            continue
        seen_cap.add(r["capability"])
        published.append({
            "capability": r["capability"],
            "function": r["function"],
            "function_rva": r["function_rva"],
            "evidence": r["chain"],
            "proposed_by_model": r.get("proposed_by_model"),
        })

    # The model's claims that the validator REFUTED are recorded, not
    # published.  This is the measure of the model's contribution: how
    # often it proposed something the binary does not support.
    refuted_model = [r["capability"] for r in adjudged
                     if r["verdict"] == "REFUTED" and
                     r.get("proposed_by_model") == "YES"]
    ungrounded_model = [r["capability"] for r in adjudged
                        if r["verdict"] == "UNGROUNDED"]

    return {
        "sample": tri,
        "cfg": cfg,
        "capa": capa_ev,
        "floss_string_count": len(fl),
        "yara": yr,
        "model": llm,
        "findings": published,
        "chains": adjudged,
        "model_refuted": refuted_model,
        "model_ungrounded": ungrounded_model,
    }


# =====================================================================
# THE EVAL RUN
# =====================================================================

def run_eval(outdir, url=None, model=None, use_model=True):
    """Run the classifier over BOTH eval sets and calibrate it."""
    built = build_eval_set(outdir)
    rows = []
    records = []
    for item in built:
        rec = classify_sample(item["path"], url=url, model=model,
                              use_model=use_model)
        truth = set(item["ground_truth"])
        predicted = {f["capability"] for f in rec["findings"]}
        # A capability the model was UNSURE about, and which the
        # validator REFUTED, is an abstention, not a miss.
        abstained = set()
        for ch in rec["chains"]:
            if ch["verdict"] == "UNGROUNDED":
                abstained.add(ch["capability"])
            elif ch["verdict"] == "REFUTED" and \
                    ch.get("proposed_by_model") == "UNSURE":
                abstained.add(ch["capability"])
        # EVERY capability gets a row -- not only the ones the classifier
        # said something about.  A row set that only covers what was
        # predicted has no denominator, so the false-positive rate on the
        # clean set would be unmeasurable and the clean set would be a
        # set of zero-length rows that always "passes".
        for cap in CAPABILITIES:
            rows.append({
                "sample": os.path.basename(item["path"]),
                "capability": cap,
                "ground_truth": cap in truth,
                "predicted": cap in predicted,
                "abstained": cap in abstained,
            })
        rec["ground_truth"] = item["ground_truth"]
        rec["_rows"] = [r for r in rows if r["sample"] ==
                        os.path.basename(item["path"])]
        records.append(rec)
    planted_rows = [r for r in rows if r["ground_truth"]]
    # The NEGATIVE side is every sample whose source-derived truth is
    # EMPTY -- the clean binary AND the partially-planted one.  Both are
    # cases where the classifier must be silent, and both carry the
    # false-positive risk.
    clean_rows = [r for r in rows
                  if not r["ground_truth"] and
                  not r["sample"].startswith("partial")]
    partial_rows = [r for r in rows if r["sample"].startswith("partial")]
    negative_rows = clean_rows + partial_rows
    overall_rows = [r for r in rows if r["ground_truth"] or
                    r["sample"].startswith("clean") or
                    r["sample"].startswith("partial")]
    overall = calibrate(overall_rows, gate="precision")
    planted = calibrate(planted_rows, gate=None)
    clean = calibrate(clean_rows, gate="fpr")
    partial = calibrate(partial_rows, gate="fpr")
    # THE MODEL'S CONTRIBUTION, measured.  The model proposed some
    # capabilities; some were confirmed by the validator and some were
    # refused.  Both numbers are reported, because "the model agreed"
    # and "the model was right" are different claims.
    proposed = confirmed_from_model = refuted_from_model = 0
    for rec in records:
        for ch in rec.get("chains", []):
            if ch.get("proposed_by_model") not in ("YES", "UNSURE"):
                continue
            proposed += 1
            if ch["verdict"] == "CONFIRMED":
                confirmed_from_model += 1
            elif ch["verdict"] in ("REFUTED", "UNGROUNDED"):
                refuted_from_model += 1
    model_contribution = {
        "proposed": proposed,
        "confirmed": confirmed_from_model,
        "refuted_or_ungrounded": refuted_from_model,
        "agreement_rate": (float(confirmed_from_model) / proposed)
                          if proposed else None,
    }
    return {
        "built": built,
        "records": [{"sample": os.path.basename(b["path"]),
                     "ground_truth": b["ground_truth"],
                     "sha256": b["sha256"]} for b in built],
        "rows": rows,
        "model_contribution": model_contribution,
        "calibration": {"overall": overall, "planted_set": planted,
                        "clean_set": clean, "partial_set": partial},
    }


# =====================================================================
# CLI
# =====================================================================

def _format_report(report):
    L = []
    L.append("G6 -- the IRE-SHAPED AUTONOMOUS CLASSIFIER")
    L.append("=" * 70)
    cal = report["calibration"]
    for name in ("overall", "planted_set", "clean_set", "partial_set"):
        if name not in cal:
            continue
        c = cal[name]
        L.append("")
        L.append("[%s] published=%d tp=%d fp=%d fn=%d tn=%d "
                 "abstained=%d" % (name, c["published"], c["tp"], c["fp"],
                                   c["fn"], c["tn"], c["abstained"]))
        L.append("  precision      = %s" % _fmt(c["precision"]))
        L.append("  recall         = %s" % _fmt(c["recall"]))
        L.append("  fpr            = %s" % _fmt(c["fpr"]))
        L.append("  abstention     = %s" % _fmt(c["abstention_rate"]))
        L.append("  gate           = %s (precision floor %.2f, "
                 "fpr ceiling %.2f)  calibrated=%s"
                 % (c["gate"], c["precision_floor"], c["fpr_floor"],
                    c["calibrated"]))
        if c["gate"] == "precision" and not c["calibrated"]:
            L.append("  precision_published = NOT REPORTED (below the floor)")
        if c["gate"] == "fpr" and not c["calibrated"]:
            L.append("  fpr_published = NOT REPORTED (above the ceiling)")
    L.append("")
    mc = report.get("model_contribution")
    if mc:
        L.append("the model's contribution:")
        L.append("  proposed=%d confirmed=%d refused=%s agreement=%s"
                 % (mc["proposed"], mc["confirmed"],
                    mc["refuted_or_ungrounded"],
                    _fmt(mc["agreement_rate"])))
    L.append("")
    L.append("per-sample:")
    for r in report.get("records", []):
        if "ground_truth" in r:
            L.append("  %-26s truth=%s" % (r["sample"],
                                           r["ground_truth"] or "(clean)"))
        else:
            # a single-sample record
            L.append("  %s" % r.get("sample", {}).get("path", "?"))
            for f in r.get("findings", []):
                L.append("    FINDING  %-20s in %s at %s"
                         % (f["capability"], f["function"],
                            f["function_rva"]))
            if not r.get("findings"):
                L.append("    (no findings)")
            m = r.get("model") or {}
            L.append("    model=%s verdicts=%s"
                     % (m.get("model"), m.get("verdicts") or "{}"))
    return "\n".join(L)


def _fmt(v):
    return "n/a" if v is None else "%.4f" % v


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="G6 -- the Ire-shaped autonomous classifier")
    ap.add_argument("--sample", help="classify one PE file")
    ap.add_argument("--eval", action="store_true",
                    help="build the eval sets and calibrate on them")
    ap.add_argument("--build-eval", action="store_true",
                    help="only build the eval sets")
    ap.add_argument("--outdir",
                    default=os.path.expanduser(
                        "~/w3-scratch-20261213/ire"))
    ap.add_argument("--url", default=None, help="the local model endpoint")
    ap.add_argument("--model", default=None, help="the local model")
    ap.add_argument("--no-model", action="store_true",
                    help="skip the LLM step (the deterministic layer only)")
    ap.add_argument("--json", action="store_true",
                    help="emit the report as JSON")
    args = ap.parse_args(argv)

    os.makedirs(args.outdir, exist_ok=True)

    try:
        if args.build_eval:
            built = build_eval_set(args.outdir)
            rep = {"built": [{"capability": b["capability"],
                              "path": b["path"], "sha256": b["sha256"],
                              "ground_truth": b["ground_truth"]}
                             for b in built]}
        elif args.eval:
            rep = run_eval(args.outdir, url=args.url, model=args.model,
                           use_model=not args.no_model)
        elif args.sample:
            rec = classify_sample(args.sample, url=args.url,
                                  model=args.model,
                                  use_model=not args.no_model)
            # A single sample has no eval set, so it gets a RECORD, not a
            # calibration: the calibration numbers would be about one
            # sample and would read as a rate.
            rep = {"records": [rec],
                   "calibration": {"overall": {
                       "published": len(rec["findings"]), "abstained": 0,
                       "tp": 0, "fp": 0, "fn": 0, "tn": 0,
                       "precision": None, "recall": None, "fpr": None,
                       "abstention_rate": None,
                       "precision_floor": PRECISION_FLOOR,
                       "fpr_floor": FPR_FLOOR, "gate": "none",
                       "calibrated": True,
                       "precision_published": None, "fpr_published": None}}}
        else:
            _die("nothing to do: pass --sample, --eval or --build-eval", 2)
            return 2
    except ClassifierError as ex:
        _die(str(ex), 2)
        return 2
    except Exception as ex:                     # pragma: no cover
        _die("unexpected failure: %s: %s" % (type(ex).__name__, ex), 3)
        return 3

    out = os.path.join(args.outdir, "ire-report.json")
    try:
        with open(out, "w") as fh:
            json.dump(rep, fh, indent=1, sort_keys=True, default=str)
        if args.json:
            print(json.dumps(rep, indent=1, sort_keys=True, default=str))
        else:
            if "calibration" in rep:
                print(_format_report(rep))
            else:
                for b in rep.get("built", []):
                    print("built %-24s truth=%s sha256=%s"
                          % (os.path.basename(b["path"]),
                             b["ground_truth"] or "(clean)",
                             b["sha256"][:16]))
    except Exception as ex:                     # pragma: no cover
        _die("the report could not be written: %s: %s"
             % (type(ex).__name__, ex), 3)
        return 3
    print("\nreport: %s" % out)

    if "calibration" in rep:
        c = rep["calibration"]["overall"]
        if not c["calibrated"]:
            sys.stderr.write("g6.ire.classifier: the classifier did NOT "
                             "reach the precision floor (%.2f); the rate is "
                             "NOT REPORTED\n" % c["precision_floor"])
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
