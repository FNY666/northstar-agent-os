#!/usr/bin/env python3
"""Check that every rule in .semgrep/northstar-security.yml can FIRE.

A rule that cannot fire on a planted defect proves nothing: it passes the
scan whether the repository is sound or broken. Each rule therefore gets a
small file carrying the defect it is written to catch, and the rule must
report it.

The plants live here, not in the repository, and the scan runs over them in a
temporary directory. Nothing is written into the tree.

Run: python3 scripts/check-semgrep-rules-can-fire.py
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
RULES = REPO / ".semgrep" / "northstar-security.yml"
SEMGREP = shutil.which("semgrep") or "/tmp/auditvenv/bin/semgrep"

# rule id -> (plant source, the line the finding must land on)
PLANTS: dict[str, tuple[str, int | tuple[int, ...]]] = {
    # The rule fires on a control assigned the DISABLING STRING. Every
    # shape that has to be caught is planted, because a rule that covers
    # only some of its own shapes is a rule that measures part of what it
    # claims: a plain assignment, an annotated default, and the attribute
    # form (`self.x = 'off'`), which is what the AST form matched and what
    # a naive regex would silently drop.
    "northstar-sandbox-guard-default-off": (
        "def check():\n"
        "    isolation_enforced = 'off'\n"
        "    return isolation_enforced\n"
        "class Config:\n"
        "    shell_seccomp: str = 'off'\n"
        "class Guard:\n"
        "    def disable(self):\n"
        "        self.mandatory_mediation = 'off'\n",
        (2, 5, 8),
    ),
    "northstar-os-sandbox-allow-all": (
        "def build():\n"
        "    return SandboxedOS(allow_all=True, verbose=False)\n",
        2,
    ),
    "northstar-landlock-disabled": (
        "def build():\n"
        "    return {'landlock': 'off'}\n"
        "def build_request(argv):\n"
        "    return SandboxRequest(argv=argv, landlock='off')\n",
        (2, 4),
    ),
    "northstar-revocation-check-bypassed": (
        "def admit(check):\n"
        "    verify_authority()\n"
        "    return True\n",
        2,
    ),
    "northstar-fail-open-on-authorization-error": (
        "def admit():\n"
        "    try:\n"
        "        read_authority()\n"
        "    except OSError:\n"
        "        return ALLOW\n",
        4,
    ),
    "northstar-effect-accepted-without-record": (
        "def accept(record):\n"
        "    record.status = 'EXTERNAL_ACCEPTED'\n",
        2,
    ),
    "northstar-shell-true": (
        "def run(argv):\n"
        "    return subprocess.run(argv, shell=True)\n",
        2,
    ),
    "northstar-delete-outside-workspace": (
        "def purge(path):\n"
        "    shutil.rmtree(path)\n",
        2,
    ),
    "northstar-hardcoded-secret": (
        "KEY = 'sk-abcdefghijklmnopqrstuvwxyz0123456789'\n",
        1,
    ),
}


def main() -> int:
    if not SEMGREP or not Path(SEMGREP).exists():
        print("semgrep is not installed; cannot check the rules", file=sys.stderr)
        return 2
    rules = json.loads(
        subprocess.run(
            ["python3", "-c",
             "import sys,yaml,json;print(json.dumps(yaml.safe_load(open(sys.argv[1]))))",
             str(RULES)],
            capture_output=True, text=True, check=True,
        ).stdout
    )["rules"]
    rule_ids = {r["id"] for r in rules}
    missing = rule_ids - set(PLANTS)
    if missing:
        print(f"rules with no plant: {sorted(missing)}", file=sys.stderr)
        return 1

    failures: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        # Every plant goes into the SAME directory under a per-rule file name,
        # and the whole directory is scanned ONCE. One scan instead of nine:
        # the ruleset is compiled once and the attribution is by file name, so
        # a rule cannot be credited with another rule's plant.
        planted: dict[str, tuple[int, ...]] = {}
        for rule_id, (source, want_line) in PLANTS.items():
            want_lines = want_line if isinstance(want_line, tuple) else (want_line,)
            plant = workdir / f"plant_{rule_id}.py"
            plant.write_text(source, encoding="utf-8")
            planted[plant.name] = (rule_id, want_lines)
        proc = subprocess.run(
            [SEMGREP, "--quiet", "--json", "--no-git-ignore",
             "--config", str(RULES), str(workdir)],
            capture_output=True, text=True,
        )
        if proc.returncode not in (0, 1):
            print(f"semgrep failed to run: {proc.stderr[:400]}", file=sys.stderr)
            return 2
        try:
            report = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            print("semgrep produced no parseable report", file=sys.stderr)
            return 2
        # rule id -> the line numbers it fired on, per plant file
        fired: dict[tuple[str, str], set[int]] = {}
        for r in report.get("results", []):
            # Semgrep namespaces the check id with the config's path
            # ("semgrep.<rule-id>" for a local file), so the id is matched
            # on its last dotted segment.
            check = (r.get("check_id") or "").split(".")[-1]
            path = Path(r.get("path") or "").name
            fired.setdefault((path, check), set()).add(r["start"]["line"])
        for plant_name, (rule_id, want_lines) in planted.items():
            lines = fired.get((plant_name, rule_id), set())
            if not lines:
                failures.append(
                    f"{rule_id}: DID NOT FIRE on its planted defect -- the rule cannot "
                    f"detect the thing it is written for"
                )
                continue
            for want in want_lines:
                if want not in lines:
                    failures.append(
                        f"{rule_id}: did NOT fire on its planted defect at line {want} "
                        f"(fired on {sorted(lines)}) -- the rule catches only part of "
                        f"the shape it is written for"
                    )
    if failures:
        print("RULES THAT CANNOT FIRE:", file=sys.stderr)
        for line in failures:
            print(f"  - {line}", file=sys.stderr)
        return 1
    print(f"all {len(PLANTS)} rules fire on every line of their planted defect")
    return 0


if __name__ == "__main__":
    sys.exit(main())
