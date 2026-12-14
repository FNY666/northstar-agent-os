#!/usr/bin/env python3
"""The catalogue's registered-count guard must be shown ABLE TO FAIL.

The guard in wb_browser's `wb.browser.catalogue` item says: the set of
tool ids the catalogue calls "registered" is exactly the set of tool
ids the server serves, once the tools that dispatch a script outside
tools/ are taken out.

A guard nobody has seen fail is not a guard.  This module proves the
guard is load-bearing by breaking it in a COPY and showing it goes
RED.  Two mutations, for the two ways the guard can be wrong:

  1. `unname` -- the workbench stops NAMING the tools that have no
     catalogue row.  The "the panel names the tools that have no
     catalogue row" check must FAIL: a registered tool with no row and
     no explanation looks like a missing tool.

  2. `miscount` -- the audit endpoint reports a registered count that
     is not the count of its own rows (one is added).  The "the audit's
     registered count is the table's registered count" check must FAIL:
     the catalogue then claims a tool the table has no row for.

The shared tree is NEVER mutated: the copy is what gets broken, and the
workbench path is read at CALL time (see wb_browser._workbench_dir) so
the copy is really the one under test.

The checks are the REAL ones -- this module calls wb_browser's own
check code, so what is proven here is what the suite proves.
"""
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))       # tests/cases/
BASE = os.path.dirname(os.path.dirname(HERE))           # platform-improve/

sys.path.insert(0, HERE)
import wb_browser  # noqa: E402


def _workbench_dir():
    """The workbench under test, read at CALL time."""
    return os.environ.get("HEX_WORKBENCH_DIR",
                          os.path.join(BASE, "workbench"))


def _results():
    """Run the real browser pass and return its lines."""
    return wb_browser._run_all()


def _apply_mutation(dst, which):
    """Break ONE thing in the copy.  Returns (ok, detail)."""
    js = os.path.join(dst, "assets", "workbench.js")
    with open(js, encoding="utf-8") as fh:
        text = fh.read()

    if which == "unname":
        old = ('    const outside = (audit && audit.not_catalogue_backed_tool_ids) || [];\n'
               '    if (outside.length) {\n')
        new = ('    const outside = [];   /* MUTATION: the non-catalogue tools are not named */\n'
               '    if (outside.length) {\n')
        if old not in text:
            return False, ("the mutation target was not found in %s -- the "
                           "panel has been reworded and this control is now "
                           "VACUOUS" % js)
        text = text.replace(old, new)
        with open(js, "w", encoding="utf-8") as fh:
            fh.write(text)
        return True, "the panel no longer names the tools with no row"

    if which == "miscount":
        # The audit endpoint's registered_count is the number of rows
        # the table calls registered.  Report one more than that and
        # the catalogue claims a tool the server does not serve.
        py = os.path.join(dst, "serve.py")
        with open(py, encoding="utf-8") as fh:
            text = fh.read()
        old = '            "registered_count": registered_rows,\n'
        new = ('            "registered_count": registered_rows + 1,'
               '   # MUTATION\n')
        if old not in text:
            return False, ("the mutation target was not found in %s -- the "
                           "audit has been reworded and this control is now "
                           "VACUOUS" % py)
        text = text.replace(old, new)
        with open(py, "w", encoding="utf-8") as fh:
            fh.write(text)
        return True, "the audit reports one registered tool too many"

    return False, "unknown mutation %r" % which


def _one(which):
    """Run one mutation against a copy and report whether it went RED."""
    tmp = tempfile.mkdtemp(prefix="hexwb-catmut-")
    dst = os.path.join(tmp, "workbench")
    shutil.copytree(_workbench_dir(), dst)
    applied, why = _apply_mutation(dst, which)
    if not applied:
        shutil.rmtree(tmp, ignore_errors=True)
        return False, why

    old = os.environ.get("HEX_WORKBENCH_DIR")
    os.environ["HEX_WORKBENCH_DIR"] = dst
    try:
        lines = _results()
    finally:
        if old is None:
            os.environ.pop("HEX_WORKBENCH_DIR", None)
        else:
            os.environ["HEX_WORKBENCH_DIR"] = old
        shutil.rmtree(tmp, ignore_errors=True)

    hit = [n for ok, n, _ in lines if not ok]
    out = ["MUTATION: %s" % why]
    for ok, name, detail in lines:
        if not ok or "registered" in name or "no catalogue row" in name:
            out.append("  %s %s" % ("PASS" if ok else "FAIL", name))
            out.append("      %s" % (detail or "")[:220])
    # The check that must go red depends on the mutation.
    #   unname  -> the panel stops naming the tools with no row.
    #   miscount-> the audit's count stops matching its own rows.
    # NOTE: the miscount mutation is caught by the ROW-AGREEMENT check,
    # not by the set-equality check.  The set comparison is between the
    # catalogue's catalogue-backed tool ids and the server's, and a
    # count that is one too high does not change the set -- that is
    # exactly why a count needs its own agreement check.
    if which == "unname":
        want = any("names the tools that have no catalogue row" in n
                   for n in hit)
    else:
        want = any("registered count is the table's registered count" in n
                   for n in hit)
    out.append("RESULT the guard %s"
               % ("FAILED as expected" if want
                  else "DID NOT FAIL -- the guard is vacuous"))
    return want, "\n".join(out)


def register(item):
    item("wb.browser.catalogue.mutation", "Hex workbench",
         "the catalogue's registered-count guard can actually FAIL: with "
         "the panel no longer naming the tools that have no catalogue row, "
         "and with the audit reporting one registered tool too many, the "
         "guard must go RED -- a guard nobody has seen fail is not a guard",
         lambda: _one("unname"))
    item("wb.browser.catalogue.mutation.count", "Hex workbench",
         "the catalogue's registered COUNT is derived from its own rows: "
         "with the audit reporting one registered tool too many, the "
         "registry check must go RED",
         lambda: _one("miscount"))
