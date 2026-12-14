"""The suite's SKIP verdict -- ONE sentinel, shared by everyone.

WHY THIS MODULE EXISTS
-----------------------
The suite has two modules that used to define their own idea of "this
item was skipped":

    tests/run.py            SKIP = object()
    tests/cases/_common.py  SKIP = object()

They were DIFFERENT objects.  `run.py` compares the verdict with
`verdict is SKIP`, so a `_common.skipped()` verdict was never recognised.
MEASURED 2026-12-12: with `/usr/sbin` removed from `PATH` the item
`kali.john.crack` returned `RESULT 1/1 passed` -- it had SKIPPED, and the
skip was recorded as a PASS.

There was a SECOND defect in the same place, in `run.py` itself.
`skipped()` returns the TUPLE `(SKIP, reason)`, but the loop tested
`verdict is SKIP` -- the bare object.  A tuple is never the sentinel, so
`run.py`'s OWN `skipped()` was also mis-recorded.  And when the tuple
fell through to `ok, detail = verdict`, `ok` was the sentinel OBJECT,
which is TRUTHY, so the item was recorded as **PASS**.  MEASURED:
`run.py`'s own `skipped("because")` unpacks to a truthy `ok`, so it
reports PASS.

So a skip could be recorded as a PASS by EITHER of two independent
mechanisms, and both of them were live.

THE FIX
-------
One sentinel, defined HERE, imported by both.  The comparison is by
identity against that one object -- but the verdict that travels is a
TUPLE `(SKIP, reason)`, so the receiver must recognise the tuple.

Two ways to recognise it, and both are needed:

  * `is_skip(verdict)` -- the canonical predicate.  It accepts the
    tuple form `(SKIP, reason)` AND the bare sentinel, so a case module
    can return either.
  * `skip_reason(verdict)` -- the reason string.

`run.py` uses both, so it no longer depends on a sentinel's identity
being unique to itself; it depends on it being THE sentinel.

THE RULE
--------
A skipped item proves NOTHING.  It is not a pass, and it is not a fail:
the capability was not exercised.  The gap tracker already refuses to
close a gap on a skipped evidence test; with this fix the suite stops
claiming the skip was a pass in the first place.

Related: [[a-verification-that-stops-at-the-first-failure-establishes-nothing]],
[[a-failed-gate-is-not-a-measurement]].
"""

#: The one and only skip sentinel.  Both `tests/run.py` and
#: `tests/cases/_common.py` import THIS object, so a verdict produced by
#: either is recognised by the other.
SKIP = object()


def skipped(reason):
    """Return the verdict a test fn must return to be recorded as SKIPPED."""
    return (SKIP, reason)


def is_skip(verdict):
    """Is this verdict a skip?  True for `(SKIP, reason)` and for `SKIP`.

    The tuple form is what `skipped()` returns; the bare form is
    accepted so a case module that returns the sentinel on its own is
    also recognised -- and, more importantly, so that a FOREIGN
    sentinel is NOT mistaken for a skip.
    """
    if verdict is SKIP:
        return True
    if isinstance(verdict, tuple) and len(verdict) == 2:
        return verdict[0] is SKIP
    return False


def skip_reason(verdict):
    """The reason string of a skip verdict, or None if it is not a skip."""
    if not is_skip(verdict):
        return None
    if isinstance(verdict, tuple) and len(verdict) == 2:
        return verdict[1]
    return ""
