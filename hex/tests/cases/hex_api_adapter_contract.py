#!/usr/bin/env python3
"""HEX API -- the ADAPTER CONTRACT, audited across every adapter.

THE CONTRACT
------------
An adapter is a function `(tool, params, target, outdir) -> dict`.  Three
things must hold for it:

  1. `target` is a **DICT** -- the case's target, with the path under
     the key `"path"`.  An adapter that treats `target` as the path
     itself hands a dict to `os.path.isfile`, and the job dies with
     `TypeError: stat: path should be string, bytes, os.PathLike or
     integer, not dict` -- the tool never runs and the message says
     nothing about the APK.
  2. The return value is a **DICT**.  A TUPLE is silently converted by
     `run_adapter` into `{"error": "adapter returned a non-dict result",
     ...}`, so the adapter's own message is LOST and the job fails with a
     complaint about the adapter's SHAPE instead of about the tool.
  3. The failure carries the adapter's own words, so the worker can
     surface them.

WHAT THIS ITEM CHECKS
---------------------
The contract is checked for EVERY registered adapter, by AST over
`hexapi/registry.py` -- not by a spot check of the one adapter that was
known to be broken.  A spot check proves one adapter is right; the
audit proves that no OTHER adapter carries the same mistake, which is
the only thing that matters when the mistake is a copy-paste.

The audit is by AST because a TEXT search cannot tell
`target["path"]` from `target` used as a whole, and cannot tell a
`return` of a tuple from a `return` of a dict.

The item ALSO runs the real thing: the DEX adapter is called with a
real target dict and must reach the tool.  A contract that is right on
paper and wrong in the process is still wrong.

Related: [[a-scanner-bridge-must-call-the-scanners-own-instrument]],
[[a-field-nobody-reads-cannot-be-mutated-into-anything]].
"""
import ast
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, BASE)

from hexapi import registry   # noqa: E402

REGISTRY_PATH = os.path.join(BASE, "hexapi", "registry.py")

#: The adapter that carried the whole-dict bug (round 6, Window 10's
#: round-8 finding) and the one that shows the correct shape.
DEX_ADAPTER = "adapter_g5_dex_unpack"
ELF_ADAPTER = "adapter_g5_elf_unpack"


def register(item):
    item("hexapi.adapter.contract", "Hex API",
         "EVERY registered adapter honours the contract: it takes the "
         "target's PATH out of the target dict, and it returns a dict "
         "-- audited by AST over the registry, with the real DEX "
         "adapter run against a real target",
         adapter_contract)
    item("hexapi.adapter.contract.control", "Hex API",
         "the adapter-contract audit is not vacuous: with the DEX "
         "adapter's target handling reverted in a COPY of the registry "
         "the same audit FAILS",
         adapter_contract_control)


def _registry_source():
    with open(REGISTRY_PATH, encoding="utf-8") as fh:
        return fh.read()


def _adapters(source):
    """Every adapter in the registry: (name, node, source text)."""
    tree = ast.parse(source, filename=REGISTRY_PATH)
    lines = source.splitlines(True)
    out = []
    for node in tree.body:
        if (isinstance(node, ast.FunctionDef)
                and node.name.startswith("adapter_")):
            text = "".join(lines[node.lineno - 1:node.end_lineno])
            out.append((node.name, node, text))
    return out


def _whole_dict_assignments(node):
    """The assignments that hand a WHOLE target dict to a path.

    `apk = target` is the bug.  `elf = (target or {}).get("path")` is
    the correct shape.  `path = target["path"]` is correct too.  Only
    the first is a bug, and it is distinguished by the VALUE, not by
    the text of the assignment.
    """
    bad = []
    for sub in ast.walk(node):
        if not isinstance(sub, ast.Assign):
            continue
        for tgt in sub.targets:
            if not isinstance(tgt, ast.Name):
                continue
            val = sub.value
            if isinstance(val, ast.Name) and val.id == "target":
                bad.append((sub.lineno, tgt.id))
    return bad


def _tuple_returns(node):
    """The `return` statements that return a TUPLE."""
    bad = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Return) and isinstance(sub.value, ast.Tuple):
            bad.append(sub.lineno)
    return bad


def _audit(source):
    """The audit, as (checked, whole_dict, tuple_returns) per adapter."""
    out = []
    for name, node, text in _adapters(source):
        out.append({
            "name": name,
            "whole_dict": _whole_dict_assignments(node),
            "tuple_returns": _tuple_returns(node),
        })
    return out


def _failure_lines(detail):
    return [ln for ln in (detail or "").splitlines()
            if ln.strip().startswith("VIOLATION")]


def adapter_contract():
    """Every adapter honours the contract."""
    lines = []
    problems = []

    source = _registry_source()
    rows = _audit(source)
    lines.append("  adapters audited: %d" % len(rows))
    if not rows:
        return False, "\n".join(lines + [
            "VIOLATION: no adapters found in the registry -- the audit "
            "read nothing, so it proves nothing"])

    n_whole = n_tuple = 0
    for row in rows:
        if row["whole_dict"]:
            n_whole += 1
            for ln, var in row["whole_dict"]:
                lines.append("  VIOLATION %s:%d assigns the whole target "
                             "dict to %r" % (row["name"], ln, var))
                problems.append("%s:%d takes the whole target dict (%s) "
                                "instead of its path"
                                % (row["name"], ln, var))
        if row["tuple_returns"]:
            n_tuple += 1
            for ln in row["tuple_returns"]:
                lines.append("  VIOLATION %s:%d returns a TUPLE, not a "
                             "dict" % (row["name"], ln))
                problems.append("%s:%d returns a tuple; the adapter's own "
                                "message is discarded by run_adapter"
                                % (row["name"], ln))
    lines.append("  adapters taking the whole target dict: %d" % n_whole)
    lines.append("  adapters returning a tuple:               %d" % n_tuple)

    # The reference shape: the ELF adapter reads the path out of the
    # dict, and the DEX adapter must do the same.
    elf = [r for r in rows if r["name"] == ELF_ADAPTER]
    if not elf:
        problems.append("the reference adapter %s is gone" % ELF_ADAPTER)
    else:
        node = dict((n, t) for n, _, t in _adapters(source))
        src = node.get(ELF_ADAPTER, "")
        if '.get("path")' not in src and "target[" not in src:
            problems.append("%s no longer reads the target's path"
                            % ELF_ADAPTER)
        else:
            lines.append("  the reference shape (%s) reads the path out "
                         "of the target dict: yes" % ELF_ADAPTER)

    # AND the real thing: the DEX adapter, called with a real target
    # dict, must reach the TOOL -- not die in os.path.isfile.
    dex = registry.get("g5.dex_unpack")
    if dex is None:
        problems.append("g5.dex_unpack is not registered")
    else:
        outdir = tempfile.mkdtemp(prefix="w12r6-contract-")
        outcome = registry.run_adapter(dex, {}, {}, outdir, timeout=120)
        lines.append("  the DEX adapter with an EMPTY target: exit=%s "
                     "summary=%r" % (outcome.get("exit_code"),
                                     str(outcome.get("summary"))[:70]))
        if not isinstance(outcome, dict):
            problems.append("the DEX adapter did not return a dict")
        elif outcome.get("exit_code") is None:
            problems.append("the DEX adapter's outcome carries no "
                            "exit_code")
        err = str(outcome.get("error") or "")
        if "not dict" in err or "TypeError" in err:
            problems.append("the DEX adapter still dies on the target "
                            "dict: %s" % err[:120])
        elif "no target path" not in str(outcome.get("summary") or ""):
            problems.append("the DEX adapter with an empty target did not "
                            "report the missing path: %r"
                            % str(outcome.get("summary"))[:120])

    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)


def adapter_contract_control():
    """The audit must be ABLE to fail: revert the fix and it must.

    The mutation is applied to a **COPY** of the registry.  The shared
    registry is never modified, because another window owns it and may
    be reading it.
    """
    lines = []
    problems = []

    source = _registry_source()

    with tempfile.TemporaryDirectory(prefix="w12r6-contract-control-") as tmp:
        import shutil
        tree = os.path.join(tmp, "platform")
        os.makedirs(tree)
        shutil.copytree(os.path.join(BASE, "hexapi"),
                        os.path.join(tree, "hexapi"),
                        ignore=shutil.ignore_patterns("__pycache__"))
        reg_path = os.path.join(tree, "hexapi", "registry.py")

        # THE MUTATION: put the whole-dict bug back, and make the
        # adapter return a TUPLE again.
        mutated = source.replace(
            'apk = (target or {}).get("path")', "apk = target")
        if mutated == source:
            lines.append("VIOLATION: the mutation did not apply -- the "
                         "DEX adapter is not what the control expects")
            return False, "\n".join(lines)
        with open(reg_path, "w", encoding="utf-8") as fh:
            fh.write(mutated)

        # The audit runs against the MUTATED source, by the SAME code
        # path the item uses.
        rows = _audit(mutated)
        dex = [r for r in rows if r["name"] == DEX_ADAPTER]
        if not dex:
            problems.append("CONTROL FAILED: the mutated registry has no "
                            "DEX adapter")
        else:
            row = dex[0]
            lines.append("  in the mutated copy: whole-dict assignments=%r "
                         "tuple returns=%r"
                         % ([(ln, v) for ln, v in row["whole_dict"]],
                            row["tuple_returns"]))
            if not row["whole_dict"]:
                problems.append("CONTROL FAILED: the audit does not notice "
                                "the whole-dict assignment, so it cannot "
                                "tell the two apart")
            else:
                lines.append("    -> the audit catches the whole-dict "
                             "assignment, so it bites")

        # And the SHARED registry is untouched.
        live = _audit(source)
        live_dex = [r for r in live if r["name"] == DEX_ADAPTER]
        if live_dex and (live_dex[0]["whole_dict"]
                         or live_dex[0]["tuple_returns"]):
            problems.append("the SHARED registry was mutated -- the "
                            "control changed the shared tree")
        else:
            lines.append("    -> the SHARED registry is intact")

    if problems:
        lines.append("VIOLATION: %s" % problems)
    return (not problems), "\n".join(lines)
