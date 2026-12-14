#!/usr/bin/env python3
"""REGRESSION guards for the adapter contract (Window 10 round 9).

RETIRED 2026-12-13 (Window 12)
------------------------------
This file began as STRICT-XFAIL guards: the two defects below are in
`hexapi/` -- Window 12's area -- and Window 12 fixed them in round 6.
A strict xfail reports XPASS as a FAIL, so on every suite run these two
items showed RED with the note "the defect is FIXED ... delete it, or
flip it into a plain regression item".

MEASURED 2026-12-13 (targeted run, `-k wb.api.contract.xfail`):

    RESULT  2/4 passed   2 failed   0 skipped   (6.7s)
    wb.api.contract.xfail.adapter.target.path  (FAIL)  XPASS ...
    wb.api.contract.xfail.worker.error.text    (FAIL)  XPASS ...
    wb.api.contract.xfail.control.adapter       (PASS)
    wb.api.contract.xfail.control.worker        (PASS)

So the two guards are now converted into PLAIN REGRESSION items: the
contract MUST hold, and an item that reports the old defect now FAILS
for the right reason.  The NAMES are kept unchanged so that every
ledger, report and tracker row that already cites them still resolves;
only the SEMANTICS changed, from "expected to be broken" to "must hold".

THE TWO CONTRACTS
------------------
Round 8 found two defects in `hexapi/` -- Window 12's area:

  1. `adapter_g5_dex_unpack` and `adapter_g5_elf_unpack` assigned the
     target DICT (`apk = target`) instead of the target's PATH.  The
     worker calls `registry.run_adapter(tool, params, target, outdir,
     timeout=...)` with `target = {"path": ..., "sha256": ...}`, so
     `os.path.isfile(dict)` raised `TypeError: stat: path should be
     string, bytes, os.PathLike or integer, not dict` and EVERY job
     for those two tools failed in 0.006-0.015 s with no output at all.

  2. `hexapi/worker.py:140` replaced the adapter's own error text with
     the bare string "tool exited N".  The adapter's text was the ONLY
     thing that said what went wrong, so the job record said a number
     and no explanation.

WHY THESE ARE NOW PLAIN ITEMS
-----------------------------
They began as strict xfails, because at the time the defects were in a
file this window may not edit, and a RED item nobody owns gets
ignored.  A STRICT XFAIL said the opposite thing: "this is expected to
be broken; the moment it is fixed, this guard must go LOUDLY RED so
the owner knows to retire it".  Window 12 fixed both defects, the
guards reported XPASS, and on 2026-12-13 they were flipped into plain
regression items: the contract MUST hold, and a defect now FAILS.

The suite has no xfail support, and `tests/run.py` belongs to the
window that owns the shared harness, so the semantics live HERE, in
this module.

WHY THE MUTATION CONTROLS ARE HERE
----------------------------------
A strict-xfail guard is easy to write wrong: it can "pass" because it
never exercises the contract at all.  So each guard has a control that
plants the OLD defect in a COPY -- the shared tree is never mutated --
and shows the guard reporting the defect when it is there.  A control
that plants the bug and the guard still says "the contract holds" is a
vacuous guard, and the control says so.

The copies are loaded as `hexapi.registry_copy` / `hexapi.worker_copy`
so their relative imports (`from . import sandbox_exec`) still resolve
inside the `hexapi` package, and so a copied registry registers into
its OWN `_REGISTRY` and cannot disturb the live one.
"""

import importlib.util
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
REGISTRY = os.path.join(BASE, "hexapi", "registry.py")
WORKER = os.path.join(BASE, "hexapi", "worker.py")

if BASE not in sys.path:
    sys.path.insert(0, BASE)

from hexapi import registry, worker                # noqa: E402
from hexapi.store import Store                    # noqa: E402


# ------------------------------------------------------------- helpers

def _load_copy(path, module_name):
    """Load a COPY of `hexapi/<file>.py` as `hexapi.<module_name>`.

    The copy's relative imports resolve inside the `hexapi` package,
    and a copied registry registers into its OWN `_REGISTRY`, so the
    live registry is untouched.
    """
    spec = importlib.util.spec_from_file_location(
        "hexapi." + module_name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _copy_registry(dest_dir, replacements):
    """A COPY of registry.py with `replacements` applied.

    `replacements` is a list of (old, new) pairs; the first pair that
    is not found is reported, so a control that cannot find its target
    says so instead of silently doing nothing.
    """
    dest = os.path.join(dest_dir, "registry_copy.py")
    shutil.copy2(REGISTRY, dest)
    with open(dest, encoding="utf-8") as fh:
        text = fh.read()
    for old, new in replacements:
        if old not in text:
            raise AssertionError("the mutation target %r was not found in "
                                 "registry.py -- the code has been reworded "
                                 "and this control is now VACUOUS" % old)
        text = text.replace(old, new, 1)
    with open(dest, "w", encoding="utf-8") as fh:
        fh.write(text)
    return dest


def _copy_worker(dest_dir, replacements):
    """A COPY of worker.py with `replacements` applied."""
    dest = os.path.join(dest_dir, "worker_copy.py")
    shutil.copy2(WORKER, dest)
    with open(dest, encoding="utf-8") as fh:
        text = fh.read()
    for old, new in replacements:
        if old not in text:
            raise AssertionError("the mutation target %r was not found in "
                                 "worker.py -- the code has been reworded "
                                 "and this control is now VACUOUS" % old)
        text = text.replace(old, new, 1)
    with open(dest, "w", encoding="utf-8") as fh:
        fh.write(text)
    return dest


#: A target that is NOT a valid archive, so the adapter's own error is
#: distinctive.  The tool cannot open it as a zip, so the adapter
#: raises, and the raised text names `zipfile` -- a fragment that no
#: generic message would contain.
def _non_archive_target():
    return "/etc/hostname"


# ------------------------------------------------------ contract 1

def _adapter_receives_a_path(tool_id, target_path, reg=None):
    """Run the adapter the way the WORKER runs it -- with the target
    DICT -- and report what happened.

    Returns (holds, detail).  `holds` is True when the adapter used the
    target's PATH and actually RAN the tool.  It is False when the
    adapter treated the dict as a path, which shows up as a `TypeError`
    from `os.path.isfile` and no tool output at all.
    """
    reg = reg or registry
    tool = reg.get(tool_id)
    if tool is None:
        return False, "the tool %r is not registered" % tool_id
    outdir = tempfile.mkdtemp(prefix="w10-contract-")
    try:
        outcome = reg.run_adapter(tool, {}, {"path": target_path,
                                             "sha256": None}, outdir)
    finally:
        shutil.rmtree(outdir, ignore_errors=True)
    err = str(outcome.get("error") or "")
    stdout = outcome.get("stdout") or ""
    stderr = outcome.get("stderr") or ""
    # The signature of the defect: the dict was used as a path.
    if "should be string, bytes, os.PathLike" in err:
        return False, ("the adapter used the target DICT as a path: %s"
                       % err)
    # The adapter must have actually RUN something.
    if not (stdout or stderr):
        return False, ("the adapter produced no output at all "
                       "(exit_code=%r, error=%r) -- it never ran the tool"
                       % (outcome.get("exit_code"), err[:120]))
    return True, ("the adapter used the target's PATH and ran the tool "
                  "(exit_code=%r, %d stdout byte(s), %d stderr byte(s))"
                  % (outcome.get("exit_code"), len(stdout), len(stderr)))


def _contract_adapter_target_path(reg=None):
    """CONTRACT 1: an adapter receives a PATH STRING and runs.

    Two adapters are checked -- the two that carried the defect.  Both
    are driven the way the worker drives them: with the target DICT.

    RETIRED FROM STRICT XFAIL 2026-12-13: the contract MUST hold now,
    so a defect is a FAIL, not an expected pass.

    `reg` lets the control drive THIS FUNCTION against a mutated copy
    of the registry -- the control must call the instrument, not a
    re-implementation of the rule.
    """
    reg = reg or registry
    lines = []
    problems = []
    for tool_id, target_path in (("g5.dex_unpack", _non_archive_target()),
                                 ("g5.elf_unpack", _non_archive_target())):
        try:
            holds, detail = _adapter_receives_a_path(tool_id, target_path,
                                                      reg=reg)
        except Exception as ex:
            holds, detail = False, "%s: %s" % (type(ex).__name__, ex)
        lines.append("  %s: %s" % (tool_id, detail))
        if not holds:
            problems.append("%s does not honour the contract: %s"
                            % (tool_id, detail))
    if problems:
        return False, ("the adapter contract is BROKEN -- this was the "
                       "round-8 defect and it must not come back:\n%s\n%s"
                       % ("\n".join(lines), "\n".join(problems)))
    return True, ("the adapter contract HOLDS for every adapter checked:\n%s"
                  % "\n".join(lines))


# ------------------------------------------------------ contract 2

def _worker_error_text(store, job, wkr=None):
    """Run a job through the worker and return (state, error)."""
    wkr = wkr or worker
    state, result, _arts = wkr.run_job(store, job,
                                        os.path.join(
                                            os.path.dirname(store.path),
                                            "artifacts"))
    return state, str(result.get("error") or "")


def _contract_worker_surfaces_adapter_error(wkr=None):
    """CONTRACT 2: the worker surfaces the ADAPTER's own error text.

    The job's failure message must be more than "tool exited N": it
    must contain what the adapter said.  The check is a REGEX, not a
    substring, because "tool exited 2" and "tool exited 2: <detail>"
    share the prefix -- and a substring check on "exited" would pass
    against the OLD worker too, which is exactly the mistake this
    guard exists to prevent.

    RETIRED FROM STRICT XFAIL 2026-12-13: the worker MUST surface the
    adapter's own error text now, so a bare "tool exited N" is a FAIL.

    `wkr` lets the control drive THIS FUNCTION against a mutated copy
    of the worker -- the control must call the instrument, not a
    re-implementation of the rule.
    """
    import re
    workdir = tempfile.mkdtemp(prefix="w10-worker-")
    try:
        db = os.path.join(workdir, "hex.db")
        store = Store(db)
        case = store.create_case("w10 contract probe",
                                  target={"kind": "file",
                                          "path": _non_archive_target()})
        job, _created = store.submit_job("w10-contract-worker",
                                         case["id"], "g5.dex_unpack", {})
        job = store.claim_job("w10-contract-probe")
        try:
            state, error = _worker_error_text(store, job, wkr=wkr)
        except Exception as ex:
            state, error = "EXC", "%s: %s" % (type(ex).__name__, ex)
        detail = re.match(r"^tool exited (\S+): (.+)$", error)
        if detail:
            return True, ("the worker surfaces the adapter's own error "
                          "text: the job failed with %r (state=%r)"
                          % (error[:200], state))
        return False, ("the worker's failure message carries NO adapter "
                       "detail -- it is exactly %r (state=%r), which is the "
                       "round-8 defect and must not come back."
                       % (error[:200], state))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


# ------------------------------------------------- the mutation controls

def _control_adapter_contract():
    """CONTROL: with the OLD defect planted in a COPY of registry.py,
    contract 1 must report the defect.

    A strict-xfail guard that cannot tell "broken" from "fixed" is a
    guard that proves nothing -- and the XPASS is exactly the case a
    careless guard would get wrong, because the fixed code is the code
    the guard is written against.
    """
    workdir = tempfile.mkdtemp(prefix="w10-registry-mut-")
    try:
        try:
            copy = _copy_registry(workdir, [
                ('    apk = (target or {}).get("path")',
                 '    apk = target   # MUTATION: the dict as a path'),
            ])
        except AssertionError as ex:
            return False, str(ex)
        reg = _load_copy(copy, "registry_copy")
        # The control calls THE INSTRUMENT -- this very function --
        # against the mutated registry.  A control that re-implements
        # the rule can disagree with the item it is meant to defend.
        holds, detail = _contract_adapter_target_path(reg=reg)
        if holds:
            return False, ("the planted defect was NOT detected -- the "
                           "contract guard cannot tell a broken adapter "
                           "from a fixed one, so it is VACUOUS")
        return True, ("the planted defect was detected: %s" % detail)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _control_worker_error_text():
    """CONTROL: with the OLD worker planted in a COPY of worker.py,
    contract 2 must report the defect.

    The planted copy replaces the adapter's detail with the bare
    "tool exited N" -- the round-8 behaviour.
    """
    import re
    workdir = tempfile.mkdtemp(prefix="w10-worker-mut-")
    try:
        try:
            copy = _copy_worker(workdir, [
                ('            result["error"] = ("tool exited %s" % exit_code\n'
                 '                               if not detail\n'
                 '                               else "tool exited %s: %s"\n'
                 '                               % (exit_code, _bounded(detail)))',
                 '            result["error"] = ("tool exited %s" % exit_code)'
                 '   # MUTATION: the adapter detail is dropped'),
            ])
        except AssertionError as ex:
            return False, str(ex)
        wkr = _load_copy(copy, "worker_copy")
        # The control calls THE INSTRUMENT -- this very function --
        # against the mutated worker.
        holds, detail = _contract_worker_surfaces_adapter_error(wkr=wkr)
        if holds:
            return False, ("the planted OLD worker still surfaced a "
                           "detail -- the control is measuring nothing: %s"
                           % detail[:200])
        return True, ("the planted OLD worker produced no adapter detail "
                      "-- so the contract guard can tell the old behaviour "
                      "from the new one: %s" % detail[:200])
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


# ---------------------------------------------------------------- items

def register(item):
    item("wb.api.contract.xfail.adapter.target.path", "Hex workbench",
         "REGRESSION (retired from strict xfail 2026-12-13): an adapter "
         "must receive a PATH STRING and run; the round-8 defect must "
         "not come back",
         _contract_adapter_target_path)
    item("wb.api.contract.xfail.worker.error.text", "Hex workbench",
         "REGRESSION (retired from strict xfail 2026-12-13): the worker "
         "must surface the adapter's own error text; the round-8 defect "
         "must not come back",
         _contract_worker_surfaces_adapter_error)
    item("wb.api.contract.xfail.control.adapter", "Hex workbench",
         "CONTROL: with the OLD adapter defect planted in a COPY, the "
         "contract guard must report the defect",
         _control_adapter_contract)
    item("wb.api.contract.xfail.control.worker", "Hex workbench",
         "CONTROL: with the OLD worker planted in a COPY, the contract "
         "guard must report the defect",
         _control_worker_error_text)
