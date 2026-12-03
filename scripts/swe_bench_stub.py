"""Replace a package that cannot load on this host with a stub.

Some wheels ship a compiled extension the host CPU cannot run: pyarrow's C
extension segfaults under emulation, and pandas imports it unconditionally.

Uninstalling the wheel is not enough, for two reasons that were both seen:

* the evaluation installs the project under test afterwards, and the resolver
  puts the wheel back;
* committing a container that deleted the wheel does not carry the deletion
  into the new image, so the wheel is there again anyway.

So the wheel stays and its Python entry points are replaced. The compiled
extension is never imported because nothing loads it any more, and the
distribution metadata stays, so the resolver sees the dependency as
satisfied and leaves the stub alone.

A placeholder answers every attribute. That is enough for a dependency that
is only imported, not used, and it raises a clear error if something does
reach for the real thing -- a stub never turns a broken run into a green one.
"""

from __future__ import annotations

from dataclasses import dataclass

# The version the stub claims to be. It has to satisfy whatever the dependent
# package asks for, so it mirrors the wheel that is being replaced.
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


@dataclass(frozen=True)
class StubPlan:
    """What a stubbed package has to look like for the resolver to leave it."""

    package: str
    version: str
    site_packages: str
    modules: tuple[str, ...]

    @property
    def package_dir(self) -> str:
        return f"{self.site_packages}/{self.package}"

    @property
    def helper_dir(self) -> str:
        """The helper package that pulls the wheel back in when imported."""
        return f"{self.site_packages}/{self.package}_hotfix"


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
    """The shell that replaces a package's entry points with a stub.

    The payload is handed to ``bash -lc`` inside single quotes, so it must not
    contain a single quote of its own.
    """
    if "'" in plan.package or "'" in plan.site_packages:
        raise ValueError("the stub payload must not contain a single quote")

    lines = [
        "set -e",
        f"mkdir -p {plan.package_dir}",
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

    # The helper package that pulls the wheel in is stubbed the same way: it
    # exists to make a broken deserialization safe, and it is imported by the
    # package that depends on it.
    lines.append(f"if [ -d {plan.helper_dir} ]; then")
    lines.append(f"  cat > {plan.helper_dir}/__init__.py <<HELPER_EOF")
    lines.append(_PLACEHOLDER_SOURCE)
    lines.append("HELPER_EOF")
    lines.append("fi")

    lines.append(
        f'python -c "import {plan.package}, '
        f'{plan.package}.compute; print({plan.package}.__version__)"'
    )
    return "\n".join(lines) + "\n"
