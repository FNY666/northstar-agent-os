#!/usr/bin/env python3
"""HEX -- REPORT GEN: evidence-traceable report from a pipeline run.

Fusion slice 19 (2026-12-16): commercial platforms ship finished
reports; Hex reports were hand-written.  This generates the report
from run data only: every claim cites its evidence (traffic hash,
audit verification, frontier counts, retest verdicts), and anything
not in the run data is marked owed, never invented.
"""
import json
import sys


def generate(run, title="Hex run report"):
    lines = ["# %s" % title, ""]
    lines.append("## 执行")
    lines.append("- 已执行步骤：%s" % (", ".join(run.get("executed", []))
                                        or "无"))
    lines.append("- 终态：%s" % run.get("terminal", "owed"))
    for blocked in run.get("blocked", []):
        lines.append("- 被拦：%s（%s）" % (blocked["step"],
                                           blocked["decision"]))
    lines.append("")
    lines.append("## 证据")
    lines.append("- 流量流数：%s，导出验证：%s" % (
        run.get("traffic_flows", "owed"), run.get("traffic_verify", "owed")))
    lines.append("- 审计链验证：%s" % run.get("audit_verify", "owed"))
    lines.append("- 双图完整性：%s" % run.get("graph_ok", "owed"))
    frontier = run.get("frontier", {})
    lines.append("")
    lines.append("## 覆盖")
    ratio = frontier.get("coverage_ratio", frontier.get("ratio", "owed"))
    lines.append("- 覆盖率：%s（分母含豁免）" % ratio)
    untested = []
    for item in frontier.get("top_untested", []):
        if isinstance(item, dict):
            untested.append("%s:%s" % (item.get("kind", "?"),
                                       item.get("value", "?")))
        else:
            untested.append(str(item))
    lines.append("- 未测优先：%s" % (", ".join(untested) or "无"))
    lines.append("")
    lines.append("## 复测")
    if not run.get("retests"):
        lines.append("- 无复测记录（owed）")
    for retest in run.get("retests", []):
        lines.append("- %s：%s，处置 %s" % (
            retest.get("finding_id", "?"), retest.get("verdict", "owed"),
            retest.get("disposition", "owed")))
    lines.append("")
    lines.append("## 未验证")
    lines.append("- 本报告只含本次运行数据，未运行项一律 owed，不推断。")
    return "\n".join(lines) + "\n"


def main(argv):
    if len(argv) < 2:
        print("usage: report_gen.py run.json", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as fh:
        sys.stdout.write(generate(json.load(fh)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))


def write_report(run, path, allowed_root=None, title="Hex run report"):
    """Runtime caller: report lands only via write_gate acceptance."""
    import os as _os, sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    from write_gate import write_verified
    return write_verified(path, generate(run, title), allowed_root)
