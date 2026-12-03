#!/usr/bin/env python3
"""Check that a frozen SWE-bench sample can carry a measurement.

For every instance in the sample this runs two probe patches through the
upstream harness: the human-written reference patch, which must be graded
as solved, and the empty patch, which must be graded as unsolved. A task
that passes both probes separates a fix from a no-op, so the score it
contributes means something; a task that fails either probe does not.

The verdicts are written per instance and summarised. An instance whose
probe produced no verdict at all -- a crashed machine, a timeout -- is
reported as inconclusive rather than counted against the sample.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import replace
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.run_swe_bench_eval import (  # noqa: E402
    _pull_image,
    _upstream_instance,
    load_sample,
)
from scripts.swe_bench_infra import probe_infra_failure  # noqa: E402
from scripts.swe_bench_integrity import (  # noqa: E402
    CheckStore,
    _test_lists,
    environment_summary,
    judge_instance,
)


def _conditions(arguments) -> dict:
    """The conditions the probes are graded under.

    The harness version decides how a patch is graded, so a verdict cannot
    be read without it. The platform matters as well: the evaluation images
    are built for one architecture, and on another one they run under
    emulation, which is a different environment in every way that shows.
    """
    import platform

    conditions = {
        "harness": "swebench",
        "timeout": arguments.timeout,
        "probes": ["gold", "empty"],
        "run_id": arguments.run_id,
        "host_platform": platform.machine(),
    }
    try:
        import swebench

        version = getattr(swebench, "__version__", None)
        if version:
            conditions["harness_version"] = version
    except Exception:  # noqa: BLE001
        pass
    return conditions


try:
    from swebench.harness.utils import make_test_spec
    from swebench.harness.run_evaluation import run_instance
    from swebench.harness.grading import get_resolution_status
except ImportError:  # noqa: BLE001 - the upstream harness is optional here
    make_test_spec = None
    run_instance = None
    get_resolution_status = None


def _run_probes(client, spec, instance_id, patches, run_id, timeout, workdir):
    """Run the two probes of a task and report what each of them said."""
    outcomes = {}
    test_lists = {}
    infra_failures = {}
    raw = {}
    for name, patch in patches:
        pred = {
            "model_name_or_path": f"integrity-{name}",
            "model_patch": patch,
            "instance_id": instance_id,
        }
        try:
            result = run_instance(
                spec, pred, client, run_id, timeout=timeout,
                skip_patch=(name == "empty"),
            )
        except Exception as exc:  # noqa: BLE001
            # A probe that died is not a task that failed. Saying so
            # silently would turn a broken machine into a verdict.
            print(
                f"{instance_id}: the {name} probe did not finish: {exc}",
                file=sys.stderr,
                flush=True,
            )
            raw[name] = {"error": str(exc)[:600]}
            outcomes[name] = None
            continue
        if result is None:
            raw[name] = {"error": "timeout"}
            outcomes[name] = None
            continue
        _, entry = result
        report = entry.get(instance_id, entry)
        raw[name] = report
        outcomes[name] = _outcome_of(report, get_resolution_status, instance_id)
        test_lists[name] = _test_lists(report)
        # A probe that died of a segmentation fault says nothing about
        # the task. The evaluation images run under emulation on this
        # architecture, and the compiled extensions of numpy and pandas
        # crash the test process there.
        broken = probe_infra_failure(
            workdir, run_id, f"integrity-{name}", instance_id
        )
        if broken:
            infra_failures[name] = broken
            outcomes[name] = None
    return outcomes, test_lists, infra_failures, raw


def _repair_and_retry(client, upstream, instance_id, probes, run_id, timeout, workdir,
                      infra_failures):
    """Evaluate a task again in an environment that can run it.

    Returns None when the task cannot be repaired -- in which case the
    caller keeps the original verdict, which is the honest one: the
    machine broke, and nothing was learned about the task.
    """
    from scripts.swe_bench_repair import build_derived_image, crashing_module, is_removable
    from scripts.swe_bench_repair_attempt import RepairAttempt

    crash_output = ""
    for name in infra_failures:
        # The upstream runner writes the log under the probe's own name, not
        # under the bare kind of probe, so the file lives in a directory
        # named after the probe and the instance.
        for probe_dir in (f"integrity-{name}", name):
            for candidate in ("run_instance.log", "test_output.txt"):
                path = (
                    workdir / "logs" / "run_evaluation" / run_id / probe_dir
                    / instance_id / candidate
                )
                try:
                    crash_output += path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
    module = crashing_module(crash_output)
    if not module or not is_removable(module):
        return None
    try:
        derived = build_derived_image(upstream["image"], [module], client=client)
    except Exception as exc:  # noqa: BLE001 - a repair that fails is not a verdict
        # The reason is reported rather than swallowed: a repair that was
        # tried and failed is not the same as a repair that was never
        # possible, and the two look the same in the verdict otherwise.
        print(
            f"{instance_id}: the repair did not go through: {exc}",
            file=sys.stderr,
            flush=True,
        )
        return None
    repaired = dict(upstream)
    repaired["image"] = derived
    spec = make_test_spec(repaired)
    # The rerun writes its own logs. Sharing the run id would have it
    # overwrite the logs of the run that broke, and the evidence of the
    # repair would then be indistinguishable from the evidence of the
    # failure -- which is exactly what has to be read apart afterwards.
    repaired_run_id = f"{run_id}-repaired"
    outcomes, test_lists, failures, raw = _run_probes(
        client, spec, instance_id, probes, repaired_run_id, timeout, workdir,
    )
    if failures:
        # The repair did not help. The machine is still broken, and the
        # original verdict remains the honest one -- but the reason it did
        # not help is reported. A repair that was tried and failed reads
        # the same as a repair that was never possible otherwise, and the
        # two need different work.
        print(
            f"{instance_id}: the repair did not help: "
            + "; ".join(f"{k}: {v}" for k, v in sorted(failures.items())),
            file=sys.stderr,
            flush=True,
        )
        return None
    attempt = RepairAttempt(
        instance_id=instance_id,
        image=upstream["image"],
        repaired_image=derived,
        removed=[module],
        reason=f"the interpreter crashed while importing {module}",
        applied=True,
    )
    return outcomes, test_lists, failures, raw, attempt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--task", action="append", default=[])
    parser.add_argument("--run-id", default="northstar-integrity")
    parser.add_argument("--timeout", type=int, default=5400)
    parser.add_argument("--gold-patches", default="",
                        help="a JSON file mapping instance_id to the reference patch")
    arguments = parser.parse_args(argv)

    # The docker client is only needed to talk to a daemon. A run that
    # reads back what an earlier run stored does not need one, and the
    # import must not be what stops that.
    try:
        import docker
    except ImportError:
        docker = None

    client = docker.from_env() if docker is not None else None
    # The docker client reads with a 60 second timeout by default. Under
    # emulation a test run takes many minutes, and a read that times out
    # looks like a task that produced no verdict -- which is a different
    # and much less useful statement than the machine being slow.
    if client is not None:
        client.api.timeout = 3600
    sample = load_sample(Path(arguments.sample))

    # The conditions under which the probes are graded. They go into the
    # payload so that the stored verdicts say which harness produced them.
    conditions = _conditions(arguments)
    gold_patches = {}
    if arguments.gold_patches:
        gold_patches = json.loads(Path(arguments.gold_patches).read_text(encoding="utf-8"))

    wanted = set(arguments.task)
    tasks = [t for t in sample["tasks"] if not wanted or t["instance_id"] in wanted]

    workdir = Path(f"/tmp/swe-integrity-{os.getpid()}")
    workdir.mkdir(parents=True, exist_ok=True)
    os.chdir(workdir)

    # The store keeps the verdicts on disk as they arrive, so a run that
    # takes days can be resumed and a machine that dies loses nothing.
    store = CheckStore(arguments.output)
    store.conditions = conditions
    raw: dict[str, dict] = store.raw

    for task in tasks:
        instance_id = task["instance_id"]
        upstream = _upstream_instance(task)
        try:
            _pull_image(client, upstream["image"])
        except Exception as exc:  # noqa: BLE001
            raw[instance_id] = {"error": f"could not obtain the image: {exc}"[:600]}
            item = judge_instance(instance_id, None, None)
            store.add(item, raw.get(instance_id))
            store.flush(arguments.sample)
            print(f"{instance_id}: {item.verdict} -- {item.detail}")
            continue
            continue
        spec = make_test_spec(upstream)

        if store.done(instance_id):
            print(f"{instance_id}: already checked, skipping")
            continue
        probes = (("gold", gold_patches.get(instance_id, "")), ("empty", ""))
        outcomes, test_lists, infra_failures, probe_raw = _run_probes(
            client, spec, instance_id, probes, arguments.run_id,
            arguments.timeout, workdir,
        )
        raw.setdefault(instance_id, {}).update(probe_raw)

        repair = None
        if infra_failures:
            # The run broke, not the task. Recording it as a rejected
            # reference patch would condemn a sound task.
            item = replace(
                judge_instance(instance_id, None, None),
                detail="the run broke -- "
                + "; ".join(f"{k}: {v}" for k, v in sorted(infra_failures.items())),
            )
            raw.setdefault(instance_id, {})["infra_failure"] = infra_failures
            # A crash in an optional module can be repaired: the task is
            # evaluated again in an environment that leaves it out. The
            # repair is recorded, because a result from a repaired image
            # must not be read as if the official image had produced it.
            repair = _repair_and_retry(
                client, upstream, instance_id, probes, arguments.run_id,
                arguments.timeout, workdir, infra_failures,
            )
            if repair is not None:
                outcomes, test_lists, infra_failures, probe_raw, attempt = repair
                raw.setdefault(instance_id, {}).update(probe_raw)
                raw.setdefault(instance_id, {})["environment_repair"] = attempt.to_json()
                item = judge_instance(
                    instance_id,
                    outcomes.get("gold"),
                    outcomes.get("empty"),
                    test_lists.get("gold"),
                    test_lists.get("empty"),
                    environment_repair=attempt.to_json(),
                )
        else:
            item = judge_instance(
                instance_id,
                outcomes.get("gold"),
                outcomes.get("empty"),
                test_lists.get("gold"),
                test_lists.get("empty"),
            )
        store.add(item, raw.get(instance_id))
        # The verdicts are written after every instance: a full run takes
        # days, and a machine that dies must not throw away the work that
        # already succeeded.
        store.flush(arguments.sample)
        print(f"{instance_id}: {item.verdict} -- {item.detail}")

    report = store.report()
    payload = {
        "sample": arguments.sample,
        "conditions": store.conditions,
        "summary": report.summary(),
        "instances": [item.to_json() for item in report.instances],
        "raw": raw,
    }
    # The conditions say which environment the verdicts came from, so the
    # verdicts can be traced back to the image that produced them.  The
    # store computes it from the repairs the instances carry.
    payload["conditions"].update(environment_summary(report.instances))
    Path(arguments.output).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(payload["summary"], indent=2))
    for item in report.instances:
        if not item.is_trustworthy:
            print(f"{item.instance_id}: {item.verdict} -- {item.detail}")
    return 0


def _outcome_of(report: dict, get_resolution_status, instance_id: str) -> str | None:
    """The resolution status of one probe, or None when there is no verdict.

    ``resolved`` is False for a probe that ran and did not fix the issue, and
    that False is a verdict. Treating it as "no verdict" turns every failing
    probe into an inconclusive one.
    """
    if not isinstance(report, dict):
        return None
    # The upstream helper reads FAIL_TO_PASS and PASS_TO_PASS at the top level
    # of the report; run_instance nests them under "tests_status".
    graded = dict(report)
    tests_status = graded.pop("tests_status", None)
    if isinstance(tests_status, dict):
        graded.update(tests_status)
    try:
        # The upstream helper reads one report, not a mapping of ids.
        status = get_resolution_status(graded)
    except Exception:  # noqa: BLE001
        status = None
    if status:
        return str(status)
    resolved = report.get("resolved")
    if resolved is not None:
        return "True" if resolved else "False"
    return None


if __name__ == "__main__":
    raise SystemExit(main())
