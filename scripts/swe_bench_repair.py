"""Make an evaluation image runnable on a host it was not built for.

The evaluation images are built for one architecture and run under
emulation on another one. Some compiled extensions crash the interpreter
on import there, and the run dies before a single test is collected --
which says nothing about the task and nothing about the model.

When the crash comes from an optional dependency, the environment can be
told to leave it out: the package that wanted it imports it behind a
guard, and the guarded path is simply not taken. This builds a derived
image with that one module removed, so the task can be evaluated after
all.

The derived image keeps a record of what was removed and why, so a result
produced with it can be read correctly: it was produced in an environment
that differs from the official one in exactly one stated way.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from scripts.swe_bench_stub import stub_payload, stub_plan


#: The modules whose import has been observed to crash the interpreter
#: under emulation. Each is optional for the package that pulls it in.
KNOWN_CRASHING_OPTIONAL = ("pyarrow",)

#: Packages that put a removed module back. ``pyarrow-hotfix`` installs a
#: working pyarrow when it is imported, so removing pyarrow alone leaves
#: the environment ready to bring the crash back.
REINSTALLERS = ("pyarrow-hotfix",)


@dataclass
class EmulationRepair:
    """What was removed from an image, and why."""

    image: str
    derived_image: str
    removed: list[str] = field(default_factory=list)
    reason: str = ""
    verified: bool = False

    def to_json(self) -> dict[str, Any]:
        return {
            "image": self.image,
            "derived_image": self.derived_image,
            "removed": self.removed,
            "reason": self.reason,
            "verified": self.verified,
        }


def removal_set(modules: list[str]) -> list[str]:
    """The packages that have to be removed to take a module out.

    The reinstallers go with it, and they go first: removing them last
    would let them put the crashing module back.
    """
    extra = [
        name
        for name in REINSTALLERS
        if any(module.startswith(name.split("-")[0]) for module in modules)
    ]
    return list(dict.fromkeys(extra + list(modules)))


def shell_command(payload: str) -> str:
    """A payload wrapped so that it reaches the container as written.

    The docker daemon hands a command string to a shell. The payload runs
    under a login shell, because the environment lives in a conda
    installation that a plain shell does not put on the path -- the
    interpreter that has the packages is not the one a plain shell finds.

    The payload carries no single quote of its own, so the wrapping needs
    only one level of quoting and nothing inside it can break out.
    """
    if "'" in payload:
        raise ValueError("the payload must not contain a single quote")
    return f"/bin/bash -lc '{payload}'"


def crashing_module(output: str) -> str:
    """The module whose import crashed the interpreter.

    The traceback of a fatal error names the files it passed through, from
    the inside out. The module that crashed is therefore the first one
    under ``site-packages`` in the stack, not the last -- the last one is
    the module that happened to start the process.
    """
    for line in output.splitlines():
        line = line.strip()
        if not line.startswith('File "') or "/site-packages/" not in line:
            continue
        tail = line.split('"')[1].split("/site-packages/")[-1]
        return tail.split("/")[0]
    return ""


def is_removable(module: str) -> bool:
    """Whether a module is known to be optional in the image."""
    return module in KNOWN_CRASHING_OPTIONAL


def derived_image_name(image: str, removed: list[str]) -> str:
    """The name of the derived image, which states what was removed."""
    tag = "-".join(removed) or "repaired"
    base = image.replace(":", "-").replace("/", "_")
    return f"{base}-{tag}"


def verify_derived_image(name: str, client: Any = None, platform: str = "linux/amd64") -> bool:
    """Whether the interpreter starts in the derived image.

    The point of the repair is that the interpreter survives, so this is
    checked rather than assumed. The packages that were there before are
    the ones imported: if the module is still in place, the import of
    the package that wants it crashes again.
    """
    import docker

    client = client or docker.from_env()
    client.api.timeout = 3600
    try:
        client.containers.run(
            name,
            shell_command('python -c "import pandas, xarray"'),
            platform=platform,
            user="root",
            remove=True,
            detach=False,
        )
    except Exception:  # noqa: BLE001 - a crash is a failed verification
        # The client raises when the command it ran failed, which is what
        # a crash in the image looks like from here.
        return False
    return True


def build_derived_image(
    image: str,
    removed: list[str],
    client: Any = None,
    platform: str = "linux/amd64",
) -> str:
    """Build an image with the named modules removed.

    The removal happens in a container of the original image, and the
    result is committed as a new image. The original is left untouched, so
    the official environment stays available for comparison.

    An image that was built before is used as it is: the cost of the
    removal is paid once per image, not once per task.
    """
    import docker

    client = client or docker.from_env()
    client.api.timeout = 3600
    removals = removal_set(removed)
    name = derived_image_name(image, removals)
    try:
        client.images.get(name)
        return name
    except Exception:  # noqa: BLE001 - a missing image is the normal case
        pass

    # Uninstalling is not enough: the evaluation installs the project under
    # test afterwards, and the resolver puts the wheel back. The package is
    # replaced by a stub instead -- the distribution metadata stays, so the
    # resolver sees the dependency as satisfied and leaves the stub alone.
    payload = stub_payload(stub_plan(package=removals[0]))
    container = client.containers.run(
        image,
        shell_command(payload),
        platform=platform,
        user="root",
        detach=True,
    )
    try:
        container.wait(timeout=3600)
        container.commit(
            repository=name.split(":")[0],
            tag=name.split(":")[-1] if ":" in name else "latest",
        )
    finally:
        try:
            container.remove(force=True)
        except Exception:  # noqa: BLE001
            pass

    # The removal is checked on the derived image, by importing what
    # crashed. If the module is still there the import crashes, and the
    # image is thrown away rather than left behind as something that works.
    if not verify_derived_image(name, client=client, platform=platform):
        try:
            client.images.remove(name, force=True)
        except Exception:  # noqa: BLE001
            pass
        raise RuntimeError(
            f"the removal of {removals} did not take: "
            f"the derived image {name} still crashes on import"
        )
    return name


def plan_repair(output: str) -> dict[str, Any]:
    """What to remove, given the output of a run that crashed."""
    module = crashing_module(output)
    return {
        "crashing_module": module,
        "removable": is_removable(module),
        "action": (
            f"derive an image without {module}, which the package that wants "
            "it imports behind a guard"
        )
        if is_removable(module)
        else "",
    }


def main() -> int:
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="the test output with the crash")
    parser.add_argument("--json", action="store_true", help="print as JSON")
    arguments = parser.parse_args()

    text = Path(arguments.output).read_text(encoding="utf-8", errors="replace")
    result = plan_repair(text)
    if arguments.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"crashing module: {result['crashing_module']}")
        print(f"removable: {result['removable']}")
        print(f"action: {result['action']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
