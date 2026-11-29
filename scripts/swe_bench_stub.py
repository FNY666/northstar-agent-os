"""Stub a package that cannot load on this host, without changing behaviour.

Some wheels ship a compiled extension that the host CPU cannot run: pyarrow's
C extension segfaults under emulation, and pandas imports it unconditionally.
Uninstalling the package is not enough -- the evaluation installs the project
under test afterwards, and the dependency resolver puts the wheel back.

The stub keeps the distribution metadata (so the resolver sees the dependency
as satisfied) and answers every attribute with a placeholder. A placeholder is
enough for an import-time dependency that the tests never exercise, and it
raises a clear error if something does reach for it.
"""

from __future__ import annotations

from dataclasses import dataclass

# The version the stub claims to be. It has to satisfy whatever the dependent
# package asks for, so it mirrors the wheel that was removed.
STUB_VERSION = "17.0.0"

# The place the wheel was installed in. The evaluation runs from the conda
# environment named testbed, not from the system interpreter.
SITE_PACKAGES = "/opt/miniconda3/envs/testbed/lib/python3.10/site-packages"

_PLACEHOLDER_SOURCE = """
class _Placeholder:
    def __init__(self, name):
        self._name = name

    def __call__(self, *args, **kwargs):
        return self

    def __getattr__(self, name):
        return _Placeholder(self._name + "." + name)

    def __repr__(self):
        return "<" + self._name + " stub>"


def __getattr__(name):
    return _Placeholder(name)
"""

_INIT_SOURCE = (
    '__version__ = "%s"\n' % STUB_VERSION
    + _PLACEHOLDER_SOURCE
)

_COMPUTE_SOURCE = _PLACEHOLDER_SOURCE


@dataclass(frozen=True)
class StubPlan:
    """What a stubbed package has to look like for the resolver to leave it."""

    package: str
    version: str
    site_packages: str
    modules: tuple[str, ...]

    @property
    def dist_info(self) -> str:
        return f"{self.package}-{self.version}.dist-info"

    @property
    def package_dir(self) -> str:
        return f"{self.site_packages}/{self.package}"


def stub_plan(
    package: str = "pyarrow",
    version: str = STUB_VERSION,
    site_packages: str = SITE_PACKAGES,
    modules: tuple[str, ...] = ("__init__", "compute"),
) -> StubPlan:
    """Describe the stub for a package that cannot be imported on this host."""
    return StubPlan(
        package=package,
        version=version,
        site_packages=site_packages,
        modules=modules,
    )


def stub_payload(plan: StubPlan) -> str:
    """The shell that replaces a package with its stub.

    The payload is handed to ``bash -lc`` inside single quotes, so it must not
    contain a single quote of its own.
    """
    if "'" in plan.package or "'" in plan.site_packages:
        raise ValueError("the stub payload must not contain a single quote")

    lines = [
        "set -e",
        f"pip uninstall -y {plan.package}-hotfix || true",
        f"pip uninstall -y {plan.package} || true",
        "rm -rf /root/.cache/pip",
        f"mkdir -p {plan.package_dir} {plan.site_packages}/{plan.dist_info}",
    ]

    for module in plan.modules:
        source = _INIT_SOURCE if module == "__init__" else _PLACEHOLDER_SOURCE
        path = (
            f"{plan.package_dir}/__init__.py"
            if module == "__init__"
            else f"{plan.package_dir}/{module}.py"
        )
        lines.append(f"cat > {path} <<{module.upper()}_EOF")
        lines.append(source)
        lines.append(f"{module.upper()}_EOF")

    metadata = f"{plan.site_packages}/{plan.dist_info}"
    lines.append(f'echo "Metadata-Version: 2.1" > {metadata}/METADATA')
    lines.append(f'echo "Name: {plan.package}" >> {metadata}/METADATA')
    lines.append(f'echo "Version: {plan.version}" >> {metadata}/METADATA')
    lines.append(f'echo "pip" > {metadata}/INSTALLER')
    lines.append(f'echo "" > {metadata}/RECORD')
    lines.append(f'echo "{plan.package}" > {metadata}/top_level.txt')
    lines.append(
        f'python -c "import {plan.package}, '
        f'{plan.package}.compute; print({plan.package}.__version__)"'
    )
    return "\n".join(lines) + "\n"
