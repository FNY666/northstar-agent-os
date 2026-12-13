"""Linux Landlock unprivileged self-sandbox for the process backend.

Landlock (Linux 5.13+) lets an *unprivileged* process restrict its own
filesystem and network access — no root, no capabilities, no user namespaces.
The ritual, per ``docs.kernel.org/userspace-api/landlock``:

1. ``landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`` —
   returns the kernel ABI version (negative = unsupported: degrade gracefully);
2. build the ruleset, masking handled rights against the running ABI
   (best-effort pattern from the same document);
3. ``landlock_add_rule`` — one ``LANDLOCK_RULE_PATH_BENEATH`` per whitelisted
   hierarchy (opened ``O_PATH``), plus optional ``LANDLOCK_RULE_NET_PORT``
   rules;
4. ``prctl(PR_SET_NO_NEW_PRIVS, 1)`` (required for unprivileged use below
   ABI 11), then ``landlock_restrict_self(ruleset_fd, flags)``.

Three properties make it the right complement to ``tools/seccomp.py``:

* **Irreversible** — once landlocked, a thread can only *add* restrictions,
  never remove them. A compromised tool subprocess cannot un-sandbox itself.
* **Inherited** — the domain covers the process and all its future children.
* **Stackable** — each ``restrict_self`` merges a new layer over the parent
  domain; layers only ever tighten.

So Landlock is the *path* layer and seccomp-BPF is the *syscall* layer: a
tool-effect subprocess on the process backend gets both. The two wrappers
compose as nested ``python3 -c`` loaders (Landlock outside, seccomp inside),
exactly like the existing prctl loader — fresh single-threaded interpreters,
so there is no ``Popen(preexec_fn=...)`` fork-in-threads hazard.

Access-right bit values below were verified against
``/usr/include/linux/landlock.h`` on the build host and behaviorally (a
whitelist denying ``/tmp`` writes really denies them with ``EACCES``), not
taken from memory. Rights that arrived after an ABI are masked out when the
running kernel is older (docs.kernel.org compatibility switch):

* ``REFER`` — ABI 2+; ``TRUNCATE`` — ABI 3+; TCP ``BIND``/``CONNECT`` — ABI 4+;
  ``IOCTL_DEV`` — ABI 5+; ``RESOLVE_UNIX`` — ABI 9+; UDP rights — ABI 10+.
* ``LANDLOCK_RESTRICT_SELF_TSYNC`` — ABI 8+ (without it, ``restrict_self``
  only covers the calling thread; our loader is single-threaded either way).

Graceful degradation: when the kernel lacks Landlock, mode ``auto`` emits an
explicit stderr warning and continues with the seccomp layer alone
(fail-closed *to* seccomp — never to nothing). Mode ``on`` refuses to run
without Landlock, mirroring ``seccomp="on"`` semantics.

**The contract, and why a warning is not enough.**  A sandbox is a promise
about what the child cannot do.  When the loader cannot keep that promise,
the caller must be able to find out — not infer it from the absence of a
complaint on a stream it may not be reading.  So:

* mode ``on`` is a HARD requirement.  Every failure point — the ABI probe,
  ``landlock_create_ruleset``, a rule that cannot be added, a path that
  cannot be opened, ``PR_SET_NO_NEW_PRIVS``, ``landlock_restrict_self`` —
  exits 126 with the failing step named on stderr.  The child never runs
  with less isolation than was demanded.
* mode ``auto`` is a PROBE, and may degrade.  It still reports: the loader
  writes one line of JSON to the report fd the spec names
  (``report_fd``), on every path — established, degraded, or failed — with
  the failing step named.  A caller reads it with :func:`landlock_report`
  and learns whether the filesystem boundary was actually established.
  A degraded outcome is reported, not merely warned about.
* mode ``off`` applies no Landlock layer at all, and says so.

The rule that makes this checkable: **"restricted" and "unrestricted" must
be distinguishable by a program, not by a human reading stderr.**  A
missing report is not evidence of a restriction either, so
:func:`landlock_report` treats an absent or unreadable report as NOT
established.
"""
from __future__ import annotations

import base64
import json
import sys
from typing import Mapping, Sequence

#: Operator-facing modes, mirroring tools/seccomp.py. ``auto`` applies the
#: allowlist whenever the kernel supports Landlock and degrades (with a loud
#: warning) to seccomp-only otherwise; ``on`` requires Landlock and refuses
#: to run without it; ``off`` disables it.
LANDLOCK_MODES = ("auto", "on", "off")

_STRICTNESS = {"off": 0, "auto": 1, "on": 2}

# landlock(2) numbers, x86_64 — verified against
# /usr/include/x86_64-linux-gnu/asm/unistd_64.h on the build host.
_NR_CREATE_RULESET = 444
_NR_ADD_RULE = 445
_NR_RESTRICT_SELF = 446
_CREATE_RULESET_VERSION = 1  # LANDLOCK_CREATE_RULESET_VERSION

_RULE_PATH_BENEATH = 1
_RULE_NET_PORT = 2

# Filesystem access rights, bit positions from include/uapi/linux/landlock.h.
# Rights introduced after an ABI are listed with their minimum ABI; the loader
# masks them out on older kernels.
_FS_RIGHTS: tuple[tuple[str, int, int], ...] = (
    ("EXECUTE", 1 << 0, 1),
    ("WRITE_FILE", 1 << 1, 1),
    ("READ_FILE", 1 << 2, 1),
    ("READ_DIR", 1 << 3, 1),
    ("REMOVE_DIR", 1 << 4, 1),
    ("REMOVE_FILE", 1 << 5, 1),
    ("MAKE_CHAR", 1 << 6, 1),
    ("MAKE_DIR", 1 << 7, 1),
    ("MAKE_REG", 1 << 8, 1),
    ("MAKE_SOCK", 1 << 9, 1),
    ("MAKE_FIFO", 1 << 10, 1),
    ("MAKE_BLOCK", 1 << 11, 1),
    ("MAKE_SYM", 1 << 12, 1),
    ("REFER", 1 << 13, 2),
    ("TRUNCATE", 1 << 14, 3),
    ("IOCTL_DEV", 1 << 15, 5),
    ("RESOLVE_UNIX", 1 << 16, 9),
)

_NET_RIGHTS: tuple[tuple[str, int, int], ...] = (
    ("BIND_TCP", 1 << 0, 4),
    ("CONNECT_TCP", 1 << 1, 4),
    ("BIND_UDP", 1 << 2, 10),
    ("CONNECT_SEND_UDP", 1 << 3, 10),
)

#: Filesystem rights handled by the default deny-by-default ruleset: every
#: access a tool subprocess needs is granted explicitly per path; anything
#: else is denied.
_DEFAULT_HANDLED_FS = (
    "EXECUTE",
    "WRITE_FILE",
    "READ_FILE",
    "READ_DIR",
    "REMOVE_DIR",
    "REMOVE_FILE",
    "MAKE_CHAR",
    "MAKE_DIR",
    "MAKE_REG",
    "MAKE_SOCK",
    "MAKE_FIFO",
    "MAKE_BLOCK",
    "MAKE_SYM",
    "REFER",
    "TRUNCATE",
    "IOCTL_DEV",
)

#: Rights granted on system binary/library hierarchies (read + execute).
_BIN_RIGHTS = ("EXECUTE", "READ_FILE", "READ_DIR")

#: Rights granted on /etc and /proc (read-only data).
_DATA_RIGHTS = ("READ_FILE", "READ_DIR")

#: Keep the process backend's /dev access file-specific. A recursive /dev
#: grant would also expose shared-memory and pseudo-terminal subtrees.
_DEV_NODE_RIGHTS = {
    "/dev/null": ("READ_FILE", "WRITE_FILE"),
    "/dev/zero": ("READ_FILE",),
    "/dev/random": ("READ_FILE",),
    "/dev/urandom": ("READ_FILE",),
}

#: Rights granted on the workspace: full read/write/execute, minus device
#: and socket creation (no MAKE_CHAR/MAKE_BLOCK/MAKE_SOCK).
_WORKSPACE_RIGHTS = (
    "EXECUTE",
    "WRITE_FILE",
    "READ_FILE",
    "READ_DIR",
    "REMOVE_DIR",
    "REMOVE_FILE",
    "MAKE_DIR",
    "MAKE_REG",
    "MAKE_FIFO",
    "MAKE_SYM",
    "REFER",
    "TRUNCATE",
)

#: System hierarchies a tool subprocess may always see (filtered to those
#: that actually exist on the host at spec-build time).
_SYSTEM_READ_PATHS = ("/usr", "/bin", "/lib", "/lib64", "/sbin")


def _runtime_read_paths() -> tuple[str, ...]:
    """Existing runtime directories only; never widen to their /opt/home parents.

    Every path returned here is one that exists on this host.  That is not
    cosmetic: the pledge loader opens each root with ``O_PATH|O_DIRECTORY``
    to attach a Landlock rule, and an ``open()`` of a directory that is not
    there raises ``FileNotFoundError`` and kills the loader with exit 126.
    A host without ``/lib64`` -- a 32-bit host, or one whose distribution
    does not provide it -- would therefore fail every pledged subprocess
    rather than run one.

    The filter lives HERE rather than at each consumer, because the helper's
    own name and docstring promise "existing runtime directories only" and
    one consumer (``tools.pledge.filesystem_rules``) does not filter.
    """
    import os
    import sysconfig

    candidates = [os.path.dirname(os.path.realpath(sys.executable))]
    for prefix in {sys.prefix, sys.base_prefix}:
        candidates.extend(os.path.join(prefix, part) for part in ("bin", "lib", "lib64"))
    candidates.extend(sysconfig.get_path(key) for key in ("stdlib", "platstdlib"))
    extra = [os.path.realpath(path) for path in candidates if path and os.path.isdir(path)]
    existing = [path for path in (*_SYSTEM_READ_PATHS, *extra) if os.path.isdir(path)]
    return tuple(dict.fromkeys(existing))


class LandlockError(ValueError):
    """Invalid Landlock mode or an unsatisfiable Landlock requirement."""


def validate_mode(mode: str) -> str:
    """Normalise an operator/model Landlock mode; raise on unknown values."""
    if not isinstance(mode, str):
        raise LandlockError(
            f"landlock mode must be a string, got {type(mode).__name__}; "
            f"choose one of {', '.join(LANDLOCK_MODES)}"
        )
    name = mode.strip().lower() or "auto"
    if name not in LANDLOCK_MODES:
        raise LandlockError(
            f"unknown landlock mode {mode!r}; choose one of {', '.join(LANDLOCK_MODES)}"
        )
    return name


def resolve_mode(payload_value: str | None, service_value: str | None) -> str:
    """Merge a per-call payload value with the operator-configured service value.

    Tighten-only: the call may move toward ``on`` but never away from what the
    operator configured. ``service="on"`` + ``payload="off"`` stays ``on``.
    """
    service = validate_mode(service_value or "auto")
    requested = validate_mode(payload_value if payload_value is not None else service)
    if _STRICTNESS[requested] >= _STRICTNESS[service]:
        return requested
    return service


def rights_mask(names: Sequence[str], table: Sequence[tuple[str, int, int]], abi: int) -> int:
    """OR the bit values of ``names`` that the running ABI actually supports."""
    bits = {name: (bit, min_abi) for name, bit, min_abi in table}
    mask = 0
    for name in names:
        bit, min_abi = bits[name]
        if abi >= min_abi:
            mask |= bit
    return mask


_ABI_CACHE: int | None = None


def landlock_abi_version() -> int:
    """Kernel Landlock ABI version, or 0 when the kernel lacks Landlock.

    The probe is ``landlock_create_ruleset(NULL, 0,
    LANDLOCK_CREATE_RULESET_VERSION)`` — the exact query the kernel
    documentation prescribes. Cached after the first call.
    """
    global _ABI_CACHE
    if _ABI_CACHE is not None:
        return _ABI_CACHE
    if not sys.platform.startswith("linux"):
        _ABI_CACHE = 0
        return 0
    try:
        import ctypes

        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        version = libc.syscall(_NR_CREATE_RULESET, None, 0, _CREATE_RULESET_VERSION)
        _ABI_CACHE = int(version) if int(version) > 0 else 0
    except Exception:
        _ABI_CACHE = 0
    return _ABI_CACHE


def reset_abi_cache() -> None:
    """Tests only: drop the cached ABI probe so a fixture can re-run it."""
    global _ABI_CACHE
    _ABI_CACHE = None


def landlock_supported() -> bool:
    """True when this kernel can enforce a Landlock ruleset."""
    return landlock_abi_version() > 0


def probe_landlock() -> dict:
    """Operator-facing capability report: supported / ABI / detail."""
    abi = landlock_abi_version()
    if abi > 0:
        return {
            "supported": True,
            "abi": abi,
            "detail": f"Landlock ABI v{abi} available (unprivileged self-sandbox)",
        }
    return {
        "supported": False,
        "abi": 0,
        "detail": "Landlock not supported by this kernel (needs Linux 5.13+ with CONFIG_SECURITY_LANDLOCK)",
    }


def build_landlock_spec(
    *,
    paths_read: Sequence[str],
    paths_write: Sequence[str],
    network: bool = False,
    tcp_ports: Sequence[int] = (),
    mode: str = "auto",
) -> dict:
    """Build an offline-testable Landlock policy spec.

    ``paths_read``/``paths_write`` are absolute directories; missing paths
    raise :class:`LandlockError` (fail-closed at build time — a whitelist
    that silently drops an entry would be a lie). ``network=False`` denies
    all TCP (the process backend's answer to bwrap's ``--unshare-net``);
    ``network=True`` opens exactly ``tcp_ports``.
    """
    mode = validate_mode(mode)
    if not isinstance(network, bool):
        raise LandlockError("network must be a bool")
    rules: list[dict] = []
    for path in paths_read:
        _check_dir(path, "paths_read")
        rules.append({"path": path, "rights": list(_BIN_RIGHTS)})
    for path in paths_write:
        _check_dir(path, "paths_write")
        rules.append({"path": path, "rights": list(_WORKSPACE_RIGHTS)})
    ports = []
    for port in tcp_ports:
        if not isinstance(port, int) or not (0 <= port <= 65535):
            raise LandlockError(f"tcp port must be an int in 0..65535, got {port!r}")
        ports.append(port)
    return {
        "mode": mode,
        "rules": rules,
        "network": network,
        "tcp_ports": ports,
    }


def _check_dir(path: str, field: str) -> None:
    import os

    if not isinstance(path, str) or not path.startswith("/"):
        raise LandlockError(f"{field} entries must be absolute paths, got {path!r}")
    if not os.path.isdir(path):
        raise LandlockError(f"{field} entry is not an existing directory: {path!r}")


def default_profile(workspace: str) -> dict:
    """The standard tool-effect profile: system read paths + writable workspace.

    ``/etc`` and ``/proc`` are read-only data. Device access is file-specific:
    ``/dev/null`` is readable/writable; ``zero``, ``random`` and ``urandom``
    are readable when present. Shared-memory and pseudo-terminal subtrees are
    not granted. TCP is denied outright on
    Landlock ABI 4+ (UDP on ABI 10+) — the process backend's equivalent of
    bwrap's always-unshared network. Below ABI 4 no network confinement
    applies; see the module docstring's fail-closed discussion.
    """
    import os

    read_paths = [path for path in _runtime_read_paths() if os.path.isdir(path)]
    spec = build_landlock_spec(
        paths_read=read_paths,
        paths_write=[workspace],
        network=False,
    )
    # Narrow /etc and /proc from binary rights to read-only data. Grant only
    # the small set of conventional character devices tools need; a recursive
    # /dev rule would also grant access to host /dev/shm and /dev/pts trees.
    narrow = {
        "/etc": _DATA_RIGHTS,
        "/proc": _DATA_RIGHTS,
    }
    extra = []
    for path, rights in narrow.items():
        if os.path.isdir(path):
            extra.append({"path": path, "rights": list(rights)})
    import stat

    for path, rights in _DEV_NODE_RIGHTS.items():
        try:
            # Do not follow a host-side replacement symlink for a device node.
            if stat.S_ISCHR(os.lstat(path).st_mode):
                extra.append({"path": path, "rights": list(rights)})
        except OSError:
            continue
    spec["rules"].extend(extra)
    return spec


def network_deny_profile() -> dict:
    """Network and cross-domain Unix-socket denial without FS confinement.

    Grants the whole tree the workspace rights (full read/write/execute,
    minus device and socket creation) and denies TCP outright (plus UDP on
    Landlock ABI 10+ kernels). The filesystem posture is unchanged from
    running unconfined -- the profile takes away IP egress and cross-domain Unix socket access.
    For MCP servers: they are third-party binaries living anywhere
    on disk (npm/pip installs, fixture scripts outside any workspace), so
    the tool-effect path allowlist would break them for reasons unrelated
    to the gap being closed. The gap is egress; this closes exactly the gap.

    Where supported, the policy also denies path-based Unix socket resolution
    (ABI 9+) and connections to abstract Unix sockets outside this Landlock
    domain (ABI 6+). MCP's stdio pipes are unaffected.
    """
    spec = build_landlock_spec(
        paths_read=[],
        paths_write=["/"],
        network=False,
    )
    spec["deny_unix_sockets"] = True
    spec["scoped"] = ["ABSTRACT_UNIX_SOCKET"]
    return spec


#: A ``python3 -c`` loader that installs the Landlock allowlist and then
#: execs the inner argv (normally the seccomp prctl wrapper). Layout:
#: ``python3 -c <LOADER> <base64-spec> <inner argv...>``.
#:
#: Failure semantics: mode ``on`` exits 126 with a stderr note (fail-closed —
#: the tool never runs unsandboxed when the operator demanded Landlock).
#: Mode ``auto`` writes an explicit WARNING to stderr and execs the inner
#: argv anyway, so the seccomp layer still applies: graceful degradation
#: that fails closed *to seccomp*, never to nothing.
#:
#: **A stderr warning is not an outcome.**  A caller that asked for a
#: filesystem boundary must be able to tell, programmatically, whether it
#: got one.  So the loader writes a JSON report to the report fd the spec
#: names (``report_fd``), in EVERY mode and on EVERY path — established,
#: degraded, or failed.  The report names the step that failed, so
#: "degraded" is not a shrug but a fact with a reason.  See
#: :func:`landlock_report` for the reader and the contract it enforces.
_LANDLOCK_LOADER = r"""
import base64 as _b, ctypes as _c, json as _j, os as _o, struct as _st, sys as _s
_spec = _j.loads(_b.b64decode(_s.argv[1]).decode())
_mode = _spec.get("mode", "auto")
_inner = _s.argv[2:]
#: The outcome, as data.  The loader never lets a caller infer "restricted"
#: from the absence of a warning: it reports what it did.
_rep = {"established": False, "status": "failed", "mode": _mode, "abi": 0, "step": "",
        "detail": "", "rules_added": 0, "rules_dropped": [], "errors": []}
def _report():
    # Write the outcome to the report fd, if the spec names one.
    _fd = _spec.get("report_fd")
    if _fd is None:
        return
    try:
        _o.write(_fd, (_j.dumps(_rep) + "\n").encode())
        _o.close(_fd)
    except (OSError, ValueError):
        pass
def _fail_step(step, detail):
    # The FIRST failure is the one that matters: it is the step where the
    # policy stopped being the policy that was asked for.  Later steps are
    # consequences of it.
    if not _rep["step"]:
        _rep["step"] = step
        _rep["detail"] = detail
        _rep["status"] = "degraded"
    _rep["errors"].append(step + ": " + detail)
def _die(_m):
    _rep["status"] = "failed"
    _o.write(2, ("northstar: landlock: " + _m + "\n").encode())
    _report()
    _o._exit(126)
def _warn(_m):
    _o.write(2, ("northstar: landlock WARNING: " + _m + " (seccomp layer still applies)\n").encode())
_lib = _c.CDLL("libc.so.6", use_errno=True)
_abi = _lib.syscall(444, None, 0, 1)
if _abi <= 0:
    _fail_step("probe", "kernel does not support Landlock")
    if _mode == "on":
        _die("kernel does not support Landlock")
    _warn("kernel does not support Landlock")
    _report()
    _o.execvp(_inner[0], _inner)
_rep["abi"] = int(_abi)
_FSR = {"EXECUTE":(1,1),"WRITE_FILE":(2,1),"READ_FILE":(4,1),"READ_DIR":(8,1),"REMOVE_DIR":(16,1),"REMOVE_FILE":(32,1),"MAKE_CHAR":(64,1),"MAKE_DIR":(128,1),"MAKE_REG":(256,1),"MAKE_SOCK":(512,1),"MAKE_FIFO":(1024,1),"MAKE_BLOCK":(2048,1),"MAKE_SYM":(4096,1),"REFER":(8192,2),"TRUNCATE":(16384,3),"IOCTL_DEV":(32768,5),"RESOLVE_UNIX":(65536,9)}
_NETR = {"BIND_TCP":(1,4),"CONNECT_TCP":(2,4),"BIND_UDP":(4,10),"CONNECT_SEND_UDP":(8,10)}
_SCOPE = {"ABSTRACT_UNIX_SOCKET":(1,6)}
def _mask(_names, _tab):
    _m = 0
    for _n in _names:
        _bit, _min = _tab[_n]
        if _abi >= _min:
            _m |= _bit
    return _m
_handled_fs_names = ("EXECUTE","WRITE_FILE","READ_FILE","READ_DIR","REMOVE_DIR","REMOVE_FILE","MAKE_CHAR","MAKE_DIR","MAKE_REG","MAKE_SOCK","MAKE_FIFO","MAKE_BLOCK","MAKE_SYM","REFER","TRUNCATE","IOCTL_DEV")
if _spec.get("deny_unix_sockets"):
    _handled_fs_names += ("RESOLVE_UNIX",)
_handled_fs = _mask(_handled_fs_names, _FSR)
_handled_net = _mask(("BIND_TCP","CONNECT_TCP","BIND_UDP","CONNECT_SEND_UDP"), _NETR)
_handled_scope = _mask(_spec.get("scoped", ()), _SCOPE)
if _abi >= 6:
    _attr = _st.pack("<QQQ", _handled_fs, _handled_net, _handled_scope)
elif _abi >= 4:
    _attr = _st.pack("<QQ", _handled_fs, _handled_net)
else:
    _attr = _st.pack("<Q", _handled_fs)
class _RA(_c.Structure):
    _fields_ = [("attr", _c.c_char_p), ("size", _c.c_size_t), ("flags", _c.c_uint32)]
_buf = _c.create_string_buffer(_attr)
_rs = _lib.syscall(444, _c.cast(_buf, _c.c_void_p), len(_attr), 0)
if _rs < 0:
    _fail_step("create_ruleset", "landlock_create_ruleset failed, errno %d" % _c.get_errno())
    if _mode == "on":
        _die("landlock_create_ruleset failed")
    _warn("landlock_create_ruleset failed")
    _report()
    _o.execvp(_inner[0], _inner)
class _PB(_c.Structure):
    _fields_ = [("allowed", _c.c_uint64), ("parent_fd", _c.c_int32)]
def _add_path(_path, _rights):
    _rights &= _handled_fs
    if not _rights:
        return
    _fd = _o.open(_path, _o.O_PATH | _o.O_CLOEXEC)
    try:
        _rule = _PB(_rights, _fd)
        if _lib.syscall(445, _rs, 1, _c.byref(_rule), 0) != 0:
            # A rule that could not be added is a GRANT that did not happen,
            # so the path is denied rather than allowed: the deviation
            # makes the sandbox STRICTER, not weaker.  It is still a
            # deviation from the policy that was asked for, so it is
            # reported by name rather than dropped in silence.
            _fail_step("add_rule", "landlock_add_rule failed for " + _path)
            _rep["rules_dropped"].append(_path)
            _warn("landlock_add_rule failed for " + _path)
        else:
            _rep["rules_added"] += 1
    finally:
        _o.close(_fd)
for _r in _spec.get("rules", []):
    try:
        _add_path(_r["path"], _mask(_r["rights"], _FSR))
    except (OSError, KeyError) as _e:
        _fail_step("add_rule", "skipping rule for %s: %s" % (_r.get("path"), _e))
        _rep["rules_dropped"].append(_r.get("path"))
        _warn("skipping rule for %s: %s" % (_r.get("path"), _e))
if _abi >= 4 and _spec.get("network"):
    class _NP(_c.Structure):
        _fields_ = [("allowed", _c.c_uint64), ("port", _c.c_uint16)]
    for _p in _spec.get("tcp_ports", []):
        for _rn in ("BIND_TCP", "CONNECT_TCP"):
            _rule = _NP(_mask((_rn,), _NETR), _p)
            if _lib.syscall(445, _rs, 2, _c.byref(_rule), 0) != 0:
                # A network rule that could not be added is a port that was
                # NOT allowed -- the strict direction again, like a dropped
                # path rule.  It is still a deviation from the policy that
                # was written down, so it is reported by name.
                _fail_step("add_rule", "landlock_add_rule failed for TCP port %d" % _p)
                _rep["rules_dropped"].append("tcp:%d" % _p)
                _warn("landlock_add_rule failed for TCP port %d" % _p)
if _mode == "on" and _rep["rules_dropped"]:
    # The policy that was asked for could not be applied in full.  The
    # deviation is in the STRICT direction (a grant that did not happen
    # means the path is denied), so running is safe -- but the caller asked
    # for a specific policy, and a policy that is not the one they asked
    # for is a policy they did not review.  Mode "on" means exactly: run
    # what I asked for, or not at all.  The check sits AFTER every rule
    # has been attempted, so a dropped TCP rule counts too.
    _die("landlock rules could not be added in full: " + ", ".join(str(p) for p in _rep["rules_dropped"]))
if _lib.prctl(38, 1, 0, 0, 0) != 0:
    _lib.close(_rs)
    _fail_step("no_new_privs", "PR_SET_NO_NEW_PRIVS failed, errno %d" % _c.get_errno())
    if _mode == "on":
        _die("PR_SET_NO_NEW_PRIVS failed")
    _warn("PR_SET_NO_NEW_PRIVS failed")
    _report()
    _o.execvp(_inner[0], _inner)
_flags = 1 if _abi >= 8 else 0
if _lib.syscall(446, _rs, _flags) != 0:
    _e = _c.get_errno()
    _lib.close(_rs)
    _fail_step("restrict_self", "landlock_restrict_self failed, errno %d" % _e)
    if _mode == "on":
        _die("landlock_restrict_self failed, errno %d" % _e)
    _warn("landlock_restrict_self failed, errno %d" % _e)
    _report()
    _o.execvp(_inner[0], _inner)
_lib.close(_rs)
# The ruleset is installed and the process is restricted.  Say so, as data.
# A rule that was dropped is a deviation from the policy, but in the STRICT
# direction (a grant that did not happen means the path is denied), so the
# boundary IS established -- just not exactly the one that was written
# down.  The report says both: ``status`` is the verdict, ``step`` is the
# first thing that went wrong (or "established" if nothing did).
_rep["established"] = True
if not _rep["step"]:
    _rep["status"] = "established"
    _rep["step"] = "established"
elif _rep["status"] != "failed":
    _rep["status"] = "established_with_deviation"
_report()
_o.execvp(_inner[0], _inner)
""".strip()


def landlock_loader_argv(
    inner_argv: Sequence[str],
    spec: Mapping[str, object],
    *,
    python: str = "python3",
    report_fd: int | None = None,
) -> list[str]:
    """Wrap ``inner_argv`` so the Landlock allowlist is installed before exec.

    Returns ``[python, "-c", LOADER, b64(spec), *inner_argv]``. ``inner_argv``
    is normally the seccomp prctl wrapper's argv, giving the syscall layer
    (seccomp denylist) inside the path layer (Landlock allowlist). A Landlock
    failure exits 126 in mode ``on``; in mode ``auto`` it warns and execs the
    inner argv so seccomp still applies.

    ``report_fd`` names a file descriptor the loader writes its outcome to as
    one line of JSON, in every mode and on every path -- established,
    degraded, or failed.  The report is what lets a caller tell "restricted"
    from "unrestricted" programmatically; a stderr warning does not.  The
    descriptor is closed by the loader, and the caller reads it after the
    child is reaped (the same pattern ``tools/capdrop.py`` uses).
    """
    if not inner_argv:
        raise LandlockError("inner_argv must not be empty")
    payload = dict(spec)
    if report_fd is not None:
        payload["report_fd"] = int(report_fd)
    encoded = base64.b64encode(json.dumps(payload, sort_keys=True).encode("utf-8")).decode("ascii")
    return [python, "-c", _LANDLOCK_LOADER, encoded, *inner_argv]


def landlock_report(raw: str) -> dict:
    """Parse the loader's JSON outcome line.

    A line that does not parse is not a pass: it means the loader never
    reported, so the outcome is UNKNOWN, not "restricted".  The returned
    dictionary always has ``established``, and ``established`` is True only
    when the loader said the ruleset was installed and the process was
    restricted.
    """
    text = (raw or "").strip()
    if not text:
        return {
            "established": False,
            "step": "no_report",
            "detail": "the loader wrote no outcome report",
            "errors": ["no_report"],
        }
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return {
            "established": False,
            "step": "unreadable_report",
            "detail": "the loader's outcome report is not JSON",
            "errors": ["unreadable_report"],
        }
    if not isinstance(parsed, dict):
        return {
            "established": False,
            "step": "unreadable_report",
            "detail": "the loader's outcome report is not an object",
            "errors": ["unreadable_report"],
        }
    parsed.setdefault("established", False)
    parsed.setdefault("step", "")
    parsed.setdefault("detail", "")
    parsed.setdefault("errors", [])
    parsed.setdefault("rules_dropped", [])
    return parsed


__all__ = [
    "LANDLOCK_MODES",
    "LandlockError",
    "build_landlock_spec",
    "default_profile",
    "landlock_abi_version",
    "landlock_loader_argv",
    "landlock_report",
    "landlock_supported",
    "network_deny_profile",
    "probe_landlock",
    "reset_abi_cache",
    "resolve_mode",
    "rights_mask",
    "validate_mode",
]
