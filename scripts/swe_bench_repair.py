"""Make an evaluation image runnable on a host it was not built for.

The evaluation images are built for one architecture and run under emulation
on another one. Some compiled extensions crash the interpreter on import
there, and the run dies before a single test is collected -- which says
nothing about the task and nothing about the model.

When the crash comes from an optional dependency, the environment can be
told to leave it out: the package that wanted it imports it behind a guard,
and the guarded path is simply not taken. This builds a derived image with
that one module removed, so the task can be evaluated after all.

The derived image keeps a record of what was removed and why, so a result
produced with it can be read correctly: it was produced in an environment
that differs from the official one in exactly one stated way.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from typing import Any


#: The modules whose import has been observed to crash the interpreter
#: under emulation. Each is optional for the package that pulls it in.
KNOWN_CRASHING_OPTIONAL = ("pyarrow",)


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


def crashing_module(output: str) -> str:
    """The module whose import crashed the interpreter.

    The traceback of a fatal error names the files it passed through; the
    last of them under ``site-packages`` is the module that failed.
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


def build_derived_image(
    image: str,
    removed: list[str],
    client: Any = None,
    platform: str = "linux/amd64",
) -> str:
    """Build an image with the named modules removed.

    The removal happens in a container of the original image, and the result
    is committed as a new image. The original is left untouched, so the
    official environment stays available for comparison.
    """
    import docker

    client = client or docker.from_env()
    name = derived_image_name(image, removed)
    container = client.containers.run(
        image,
        "/bin/bash",
        "-lc",
        " && ".join(f"pip uninstall -y {module}" for module in removed)
        + " && rm -rf /root/.cache/pip",
        platform=platform,
        user="root",
        detach=True,
    )
    try:
        container.wait()
        container.commit(
            repository=name.split(":")[0],
            tag=name.split(":")[-1] if ":" in name else "latest",
        )
    finally:
        try:
            container.remove(force=True)
        except Exception:  # noqa: BLE001
            pass
    return name


def verify_derived_image(name: str, client: Any = None, platform: str = "linux/amd64") -> bool:
    """Whether the interpreter starts in the derived image.

    The point of the repair is that the interpreter survives, so this is
    checked rather than assumed.
    """
    import docker

    client = client or docker.from_env()
    result = client.containers.run(
        name,
        "/bin/bash",
        "-lc",
        "python -c 'import pandas, xarray' ",
        platform=platform,
        user="root",
        remove=True,
        detach=False,
    )
    return getattr(result, "exit_code", 1) == 0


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
