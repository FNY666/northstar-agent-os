"""The PRE-FIX supervisor verify(), kept verbatim as a mutant.

This is the implementation that was live until 2026-12-10, the one that
returned at the FIRST failing check.  It is kept here so the regression
item can plant it and prove that the property under test can actually be
LOST -- a check that cannot fail is not a check.

It is pasted over the live supervisor's verify() in a COPY of the module;
the live supervisor is never modified.
"""
def verify(gap, before, final_path, log_path, run_full_suite=True, baseline=None):
    """Verify one finished step. Returns (ok, reasons, info)."""
    reasons = []
    info = {}
    gid = gap["id"]

    try:
        final_text = open(final_path, encoding="utf-8", errors="replace").read()
    except OSError:
        return False, ["final report missing: " + final_path], info
    if not final_text.strip():
        return False, ["final report empty: " + final_path], info

    after = snapshot_gaps()
    changed = []
    for gid2, (st, cb) in after["by_id"].items():
        b = before["by_id"].get(gid2)
        if b is None or b != (st, cb):
            changed.append(gid2)
    for gid2 in before["by_id"]:
        if gid2 not in after["by_id"]:
            changed.append(gid2 + " (removed)")
    if len(changed) != 1 or changed[0] != gid:
        return False, ["gaps.jsonl changed %s, expected only [%s]" % (changed, gid)], info
    new = [r for r in after["rows"] if r["id"] == gid][0]
    if new.get("status") != "CLOSED" or not new.get("closed_by"):
        return False, ["target gap not CLOSED with an evidence id (status=%s, closed_by=%r)"
                       % (new.get("status"), new.get("closed_by"))], info
    if after["open_count"] != before["open_count"] - 1:
        return False, ["OPEN count did not decrease by exactly 1 (%d -> %d)"
                       % (before["open_count"], after["open_count"])], info
    closed_by = new["closed_by"]
    info["closed_by"] = closed_by

    res = run_regression(closed_by)
    if res.get("error"):
        return False, ["new-test run error: " + res["error"]], info
    if res["failed"] != 0 or res["passed"] < 1:
        return False, ["new test %r: %d/%d passed, %d failed"
                       % (closed_by, res["passed"], res["total"], res["failed"])], info
    info["new_test"] = "%d/%d passed" % (res["passed"], res["total"])

    gate = gap.get("gate", "").lower()
    res = run_regression(gate)
    if res.get("error"):
        return False, ["gate-group run error: " + res["error"]], info
    if res["failed"] != 0:
        return False, ["gate group %r: %d failed" % (gate, res["failed"])], info
    info["gate_test"] = "%d/%d passed" % (res["passed"], res["total"])

    if run_full_suite:
        res = run_regression(None, timeout=FULL_SUITE_TIMEOUT)
        if res.get("error"):
            return False, ["full-suite run error: " + res["error"]], info
        failing = set(res.get("failing", []))
        base = baseline or set()
        new_failures = failing - base
        fixed = base - failing
        info["full_suite"] = ("%d/%d passed, %d failed (baseline %d)"
                              % (res["passed"], res["total"], res["failed"], len(base)))
        if fixed:
            info["full_suite_fixed"] = sorted(fixed)
        if new_failures:
            return False, ["full suite: NEW failures not in baseline: %s"
                           % sorted(new_failures)], info

    m = re.search(r"work/reports/[\w\-.]+\.md", final_text)
    if m:
        rp = os.path.join(PLATFORM, m.group(0))
        if not os.path.isfile(rp):
            return False, ["referenced report missing: " + m.group(0)], info
        info["report"] = m.group(0)
    else:
        reasons.append("warning: final does not reference a work/reports/*.md file")

    try:
        log_text = open(log_path, encoding="utf-8", errors="replace").read()
    except OSError:
        return False, ["codex log missing: " + log_path], info
    nums = extract_numbers(final_text)
    work = working_log(log_text, final_text).replace(",", "")
    missing = [n for n in nums if not re.search(r"\b" + str(n) + r"\b", work)]
    info["numbers_checked"] = nums
    if missing:
        return False, ["numbers in final not found in working log: %s" % missing], info

    return True, reasons, info
