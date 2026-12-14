#!/usr/bin/env python3
"""Parse a `strace` trace into the behaviour channels G4 needs.

The four channels the platform's G4 asks for are: **API calls**, **file**,
**registry** and **network** activity, plus the **process tree**.  On a
Linux target the mapping is:

  | channel      | Linux source                                | instrument |
  |--------------|---------------------------------------------|------------|
  | API calls    | libc entry points (open/connect/socket/...)  | Frida      |
  | file         | openat/read/write/unlink/rename/mkdir/...    | strace     |
  | network      | socket/connect/sendto/recvfrom/bind/listen   | strace     |
  | process tree | clone/fork/vfork/execve/exit                 | strace     |
  | registry     | Wine's registry hives (Windows targets only)  | strace     |

WHY SYSCALL-LEVEL FOR NETWORK, NOT PCAP

  Measured on this host: the analyst process has `CapEff: 0000000000000000`,
  so `AF_PACKET` cannot be opened -- neither in bubblewrap (even with
  `--cap-add CAP_NET_RAW`) nor in a Docker container.  Packet capture is
  therefore unavailable here, and a report that claimed a pcap would be
  claiming an artefact that does not exist.  The syscall channel sees the
  same events (every socket operation *is* a syscall) with one real loss:
  the packets' contents are not visible, only the endpoints and the byte
  counts.  `g4_report.py` states this loss explicitly rather than hiding it.

THE PARSER'S RULE

  A trace is EVIDENCE.  So every record keeps the syscall, the argument
  text and the raw return value, and nothing is inferred beyond what the
  line says.  Where a channel cannot be populated, the channel is present
  and EMPTY -- never absent, never fabricated.
"""
import json
import os
import re
import sys

# ---------------------------------------------------------------- lexing

# A strace line looks like:
#   1234  openat(AT_FDCWD</cwd>, "/etc/passwd", O_RDONLY|O_CLOEXEC) = 3</etc/passwd>
#   1234  <... connect resumed>)       = -1 ENETUNREACH (Network is unreachable)
#   1234  exit_group(0)                     = ?
_TID_RE = re.compile(r"^(\d+)\s+")
# `pid` or `1234  5678 ` -- strace prefixes with the pid when -f is on.
_LINE_RE = re.compile(r"^(?:(\d+)\s+)?(\d+)\s+(.*)$")


def _find_call_end(argtext):
    """Return the index of the closing paren of a syscall's argument list.

    MEASURED 2026-12-10: the first version counted parentheses without
    tracking strings, so an argument containing `inet_addr("1.1.1.1")`
    closed the argument list at the `(` of `inet_addr(` -- and the
    sockaddr was cut in half.  The result was a network report that showed
    `connect None -> inet_addr("1.1.1.1")}, 16) = -1 ENETUNREACH`: a
    decoder that returned the text it failed to parse.  So the scanner
    tracks string state, exactly like the argument splitter.

    The depth starts at 1, not 0: the argument text is the INSIDE of the
    syscall's own parenthesis, so the caller's parens are already open.
    Starting at 0 meant that a nested call like `htons(80)` brought the
    depth back to 0 and closed the argument list early -- which is the
    same class of bug, found the same day, in the same function.
    """
    depth = 1
    in_str = False
    esc = False
    for i, ch in enumerate(argtext):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
    return len(argtext)


def _split_args(argtext):
    """Split a syscall's argument text on top-level commas.

    A naive split on "," breaks on `sendto(3, {sa_family=AF_INET, ...}, 16)`,
    so the splitter tracks brace/bracket/paren depth and quoting.
    """
    parts, depth, cur, in_str, esc = [], 0, [], False, False
    for ch in argtext:
        if in_str:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            cur.append(ch)
            continue
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
            continue
        cur.append(ch)
    if cur:
        parts.append("".join(cur).strip())
    return parts


def _unquote(s):
    """Pull the first quoted string out of an argument."""
    m = re.search(r'"((?:[^"\\]|\\.)*)"', s)
    if not m:
        return None
    try:
        return json.loads('"' + m.group(1) + '"')
    except ValueError:
        return m.group(1)


def _int_arg(s):
    """Pull the leading integer out of an argument, or None."""
    m = re.match(r"^\s*(-?\d+)", s)
    return int(m.group(1)) if m else None


# ---------------------------------------------------------------- channels

#: Syscalls that mean "the sample touched a file", and whether the touch is
#: a read, a write, or a metadata change.  The direction matters: a report
#: that says "touched 200 files" hides whether the sample READ them or
#: WROTE them.
FILE_SYSCALLS = {
    "open": "read", "openat": "read", "openat2": "read", "creat": "write",
    "fopen": "read", "fopen64": "read", "open64": "read",
    "read": "read", "pread64": "read", "readv": "read",
    "write": "write", "pwrite64": "write", "writev": "write",
    "unlink": "delete", "unlinkat": "delete", "rename": "rename",
    "renameat": "rename", "renameat2": "rename",
    "mkdir": "create", "mkdirat": "create", "rmdir": "delete",
    "chmod": "metadata", "fchmod": "metadata", "fchmodat": "metadata",
    "chown": "metadata", "fchown": "metadata", "lchown": "metadata",
    "truncate": "metadata", "ftruncate": "metadata",
    "link": "create", "symlink": "create", "symlinkat": "create",
    "stat": "read", "lstat": "read", "newfstatat": "read", "fstat": "read",
    "statx": "read", "access": "read", "faccessat": "read",
    "getxattr": "read", "lgetxattr": "read",
    "setxattr": "metadata", "lsetxattr": "metadata",
}

#: Syscalls that mean "the sample did something to the network".
NETWORK_SYSCALLS = {
    "socket": "create", "socketpair": "create", "bind": "bind",
    "listen": "listen", "accept": "accept", "accept4": "accept",
    "connect": "connect", "sendto": "send", "sendmsg": "send",
    "sendmmsg": "send", "recvfrom": "recv", "recvmsg": "recv",
    "recvmmsg": "recv", "shutdown": "shutdown", "setsockopt": "option",
}

#: Syscalls that mean "the sample did something to a process".
PROCESS_SYSCALLS = {
    "clone": "clone", "clone3": "clone", "fork": "fork", "vfork": "vfork",
    "execve": "exec", "execveat": "exec", "exit": "exit",
    "exit_group": "exit", "wait4": "wait", "waitid": "wait",
    "kill": "signal", "tgkill": "signal", "tkill": "signal",
    "prctl": "prctl", "setuid": "prctl", "setgid": "prctl",
    "unshare": "prctl", "ptrace": "ptrace",
}

#: The syscall families that read or write a REGISTRY.  On Linux there is no
#: registry; on a Wine-hosted Windows target the registry IS a set of files
#: under the prefix, so those writes are registry writes.
REGISTRY_HINTS = ("/registry", "*.reg", "/drive_c/windows/system32/config",
                  "software\\", "hklm\\", "hkcu\\", "hkey_")

#: The Wine prefix layout: a Windows registry hive lives here.
WINE_HIVE_DIRS = ("drive_c/windows/system32/config",)


def _is_registry_path(path):
    if not path:
        return False
    low = path.lower()
    return any(h in low for h in REGISTRY_HINTS)


# ---------------------------------------------------------------- parsing


class Trace:
    """A parsed strace trace.

    Every record keeps the raw syscall text, so a reader can check the
    report against the trace without re-running anything.
    """

    def __init__(self):
        self.file_events = []
        self.network_events = []
        self.process_events = []
        self.registry_events = []
        self.exec_chain = []      # (pid, argv) in order
        self.syscalls = {}        # name -> count
        self.parse_errors = []
        self.lines_seen = 0
        self.lines_parsed = 0
        self.pids = set()

    # ------------------------------------------------------------ accessors

    def summary(self):
        return {
            "lines_seen": self.lines_seen,
            "lines_parsed": self.lines_parsed,
            "pids": sorted(self.pids),
            "file_events": len(self.file_events),
            "network_events": len(self.network_events),
            "process_events": len(self.process_events),
            "registry_events": len(self.registry_events),
            "exec_count": len(self.exec_chain),
            "syscall_histogram": dict(sorted(self.syscalls.items(),
                                             key=lambda kv: -kv[1])[:40]),
        }

    def unique_paths(self, kinds=None):
        seen = []
        for ev in self.file_events:
            if kinds and ev["kind"] not in kinds:
                continue
            p = ev["path"]
            if p and p not in seen:
                seen.append(p)
        return seen

    def network_endpoints(self):
        out = []
        for ev in self.network_events:
            for key in ("peer", "local"):
                v = ev.get(key)
                if v and v not in out:
                    out.append(v)
        return out


_RETVAL_RE = re.compile(r"=\s*(.+)$")


def filter_to_sample_subtree(trace_path, sample_exec_substring):
    """Keep only the lines belonging to the SAMPLE's process subtree.

    WHY THIS EXISTS

    MEASURED 2026-12-10: the strace runs on the HOST, around bubblewrap,
    so the trace is written outside the sandbox and the sample cannot
    alter it (with the in-sandbox strace the sample could overwrite the
    trace with "TAMPERED").  The cost of that safety is that the trace
    also contains bubblewrap's OWN setup syscalls -- the namespace and
    mount work -- because strace follows the whole process tree.

    So the trace is filtered to the subtree rooted at the process that
    exec'd the sample.  The filter is stated in the report, because a
    silently-filtered trace would understate what the instrument saw.

    PARENTAGE ACROSS THE PID NAMESPACE -- THE MEASURED TRAP

    The sandbox unshares the pid namespace, so the pid a `clone` RETURNS
    is the pid INSIDE the namespace, while the pid strace prefixes its
    lines with is the pid in the HOST's namespace.  They are different
    numbers for the same process:

        1853718 clone(...) = 3          <- the namespace pid (3)
        1853720 execve("/bin/sh", ...)  <- the host pid of that child

    So the clone's return value CANNOT be used to find the child's lines.
    The pairing used here is ORDER-BASED and VERIFIED: strace writes the
    parent's clone line before any of the child's lines, and a child's
    first line is the only new tid to appear between that clone line and
    the next clone line.  Where that pairing is not unique, the parent is
    left UNKNOWN rather than guessed -- a guessed parent is a wrong
    process tree.

    Returns (filtered_path, stats).
    """
    lines = []
    parent = {}
    ns_pid = {}
    child_of = {}
    thread_tids = set()
    thread_count = [0]
    sample_tid = None
    seen_tid = set()
    clone_events = []      # (line_index, issuer_tid, namespace_pid)
    first_seen = {}        # tid -> line_index of its first line
    with open(trace_path, "r", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            lines.append(line)
            m = _LINE_RE.match(line)
            if not m:
                continue
            tid = int(m.group(2))
            idx = len(lines) - 1
            rest = m.group(3).strip()
            if tid not in seen_tid:
                seen_tid.add(tid)
                first_seen[tid] = idx
            if sample_tid is None:
                dq = 'execve("%s' % sample_exec_substring
                sq = "execve('%s" % sample_exec_substring
                if dq in rest or sq in rest:
                    sample_tid = tid
            # A clone appears in TWO lines: the START
            #   1905976 clone(child_stack=NULL, flags=...) <unfinished ...>
            # and the RESUMED
            #   1905976 <... clone resumed>, parent_tid=[11<pid:1905983>]) = 8
            # The RETURN value (the pid INSIDE the namespace) is on the
            # resumed line, and so is the only annotation that carries the
            # child's HOST pid.  Both forms are collected.
            #
            # A clone with CLONE_THREAD creates a THREAD, not a process.
            # MEASURED 2026-12-10 on the real `git-lfs` binary: its Go
            # runtime creates several CLONE_THREAD workers, and linking
            # them as children made the process tree show threads as
            # separate processes.
            is_thread = "CLONE_THREAD" in rest
            if re.search(r"<\.\.\.\s*(clone3?|fork|vfork)\s+resumed>", rest):
                rm = re.search(r"=\s*(-?\d+)\s*$", rest)
                child_ns = int(rm.group(1)) if rm else None
                pm = re.search(r"parent_tid=\[\d+<pid:(\d+)>\]", rest)
                host_child = int(pm.group(1)) if pm else None
                clone_events.append((idx, tid, child_ns, host_child,
                                     is_thread))
            else:
                cm = re.match(r"^(clone3?|fork|vfork)\((.*)$", rest)
                if cm:
                    rm = re.search(r"=\s*(-?\d+)\s*$", rest)
                    child_ns = int(rm.group(1)) if rm else None
                    pm = re.search(r"parent_tid=\[\d+<pid:(\d+)>\]", rest)
                    host_child = int(pm.group(1)) if pm else None
                    clone_events.append((idx, tid, child_ns, host_child,
                                         is_thread))

    # --- pair each clone with the new tid that appeared just after it.
    #
    # The pairing must be UNIQUE to be used: the child's first line must
    # fall between this clone line and the next clone line, and it must be
    # the only new tid to do so.
    for i, (idx, issuer, child_ns, host_child, is_thread) in \
            enumerate(clone_events):
        next_idx = clone_events[i + 1][0] if i + 1 < len(clone_events) \
            else len(lines)
        if is_thread:
            # A thread is not a process-tree node.  MEASURED 2026-12-10 on
            # the real `git-lfs` binary: its Go runtime creates five
            # CLONE_THREAD workers, and their syscalls are attributed by
            # strace to the PROCESS's tid -- so a thread produces NO
            # separate trace lines and there is no tid to record.
            #
            # The clone's return value for a CLONE_THREAD is the thread's
            # tid INSIDE the namespace, and it is NOT a process.  So it is
            # counted (so the reader knows the sample was multithreaded)
            # and otherwise dropped.
            thread_count[0] += 1
            continue
        if host_child is not None:
            # strace told us the child's host pid directly.
            child = host_child
        else:
            # Fall back to the ORDER-BASED pairing: the child's first line
            # falls between this clone line and the next clone line, and it
            # is the only new tid to do so.  Where that is not unique, the
            # parent is left UNKNOWN rather than guessed.
            candidates = [t for t, first in first_seen.items()
                          if idx < first < next_idx]
            if len(candidates) != 1:
                continue
            child = candidates[0]
        parent[child] = issuer
        if child_ns is not None:
            ns_pid[child] = child_ns
        # The precise pairing: (issuer, namespace pid) -> host pid.  This
        # is what the tree builder needs, because a namespace pid is
        # REUSED after a child exits, so a namespace pid alone cannot
        # identify a child across the whole run.
        child_of[(issuer, child_ns)] = child

    if sample_tid is None:
        # The sample's exec was not found -- do NOT silently return
        # everything, and do NOT silently return nothing.  Return the
        # whole trace and say so.
        return trace_path, {"filtered": False, "reason":
                            "the sample's execve was not found in the trace",
                            "total_lines": len(lines), "kept_lines": len(lines),
                            "sample_tid": None}

    def in_subtree(tid):
        seen = set()
        while tid is not None and tid not in seen:
            if tid == sample_tid:
                return True
            seen.add(tid)
            tid = parent.get(tid)
        return False

    kept = []
    for l in lines:
        m = _LINE_RE.match(l)
        if not m:
            continue
        if in_subtree(int(m.group(2))):
            kept.append(l)
    filtered_path = trace_path + ".sample"
    with open(filtered_path, "w") as fh:
        fh.write("\n".join(kept) + ("\n" if kept else ""))
    return filtered_path, {
        "filtered": True,
        "sample_tid": sample_tid,
        "sample_pid_in_sandbox": ns_pid.get(sample_tid),
        "namespace_pids": {str(k): v for k, v in ns_pid.items()},
        "parent_map": {str(k): v for k, v in parent.items()},
        "child_of": {"%d/%s" % (k[0], k[1]): v
                     for k, v in child_of.items()},
        "thread_tids": sorted(thread_tids),
        "thread_clones": thread_count[0],
        "total_lines": len(lines),
        "kept_lines": len(kept),
        "dropped_lines": len(lines) - len(kept),
        "reason": "the host-side strace also traced bubblewrap's own setup; "
                  "only the sample's process subtree is kept",
    }


def parse_trace(path):
    """Parse a strace text file into a Trace."""
    tr = Trace()
    if not os.path.exists(path):
        tr.parse_errors.append("trace file not found: %s" % path)
        return tr
    with open(path, "r", errors="replace") as fh:
        for raw in fh:
            tr.lines_seen += 1
            line = raw.rstrip("\n")
            if not line.strip():
                continue
            m = _LINE_RE.match(line)
            if not m:
                continue
            pid = int(m.group(2))
            rest = m.group(3).strip()
            if rest.startswith("<..."):
                # A resumed syscall: the call was started on an earlier line.
                #
                # MEASURED 2026-12-10 on the real `git-lfs` sample: the
                # RESUMED line is the only place a clone's RETURN VALUE
                # and its child's HOST pid appear:
                #
                #   1914846 <... clone resumed>, parent_tid=[12<pid:1914853>]) = 8
                #
                # The return value is the pid INSIDE the namespace, and
                # `parent_tid=[N<pid:HOST>]` is the host pid of the child.
                # So the resumed line must be PARSED, not counted and
                # discarded -- counting it and throwing the rest away is
                # what left the tree with orphans.
                #
                # The syscall's NAME comes out of the `<... NAME resumed>`
                # marker.  The first version took the first
                # space-separated token and stripped "<." from it, which
                # for the token "<..." yields the EMPTY STRING -- so every
                # resumed line was counted under no name at all, and the
                # clone's return value was lost.
                nm = re.search(r"<\.\.\.\s*([a-zA-Z0-9_]+)\s+resumed>", rest)
                name = nm.group(1) if nm else ""
                if not name:
                    name = rest.split(" ", 1)[0].lstrip("<.")
                    name = name.replace("resumed>", "")
                tr.syscalls[name] = tr.syscalls.get(name, 0) + 1
                tr.lines_parsed += 1
                tr.pids.add(pid)
                _parse_resumed(tr, pid, name, rest)
                continue
            cm = re.match(r"^([a-zA-Z0-9_]+)\((.*)$", rest)
            if not cm:
                continue
            name = cm.group(1)
            tr.syscalls[name] = tr.syscalls.get(name, 0) + 1
            tr.lines_parsed += 1
            tr.pids.add(pid)
            _parse_syscall(tr, pid, name, cm.group(2), rest)
    return tr


def _parse_resumed(tr, pid, name, rest):
    """Parse the tail of a RESUMED syscall line.

    Two families need the resumed line.

    THE CLONE FAMILY
    Only the syscalls whose resumed line carries information the start
    line did not are handled here -- and that is exactly the clone
    family, for the reason documented in `parse_trace`.

    EVERY SPLIT SYSCALL
    MEASURED 2026-12-10: strace SPLITS a syscall across two lines when
    it is interrupted or slow:

        2666374 connect(3<TCP:[...]>, {...inet_addr("1.1.1.1")}, 16 <unfinished ...>
        2666374 <... connect resumed>)          = -1 ENETUNREACH (Network is unreachable)

    The RETURN VALUE is on the RESUMED line, and the resumed line was
    being counted and discarded -- so the connect's OUTCOME was lost and
    the network channel reported an attempt with no result.  That is
    not a cosmetic gap: "attempted to connect" and "attempted to
    connect and was refused" are different findings, and the sandbox's
    isolation is exactly what makes the second one true.

    So the resumed line is now MERGED back into the start event: the
    start event's `ret` and `errno` are filled in from it.
    """
    if name in ("clone", "clone3", "fork", "vfork"):
        # "<... clone resumed>, parent_tid=[12<pid:1914853>]) = 8"
        ret_m = re.search(r"=\s*(-?\d+)\s*$", rest)
        child_ns = int(ret_m.group(1)) if ret_m else None
        host_m = re.search(r"parent_tid=\[\d+<pid:(\d+)>\]", rest)
        ev = {"pid": pid, "syscall": name, "kind": name,
              "ret": ret_m.group(1) if ret_m else "",
              "errno": None, "raw": rest[:400],
              "child_pid": child_ns,
              "child_pid_in_namespace": child_ns,
              "child_host_pid": int(host_m.group(1)) if host_m else None,
              "parent_tid": pid}
        tr.process_events.append(ev)
        return

    # A split syscall: fill in the start event's outcome.
    ret_m = re.search(r"=\s*(-?\d+)\s*(.*)$", rest)
    if not ret_m:
        return
    ret = ret_m.group(1)
    errno = None
    if ret.startswith("-"):
        # "= -1 ENETUNREACH (Network is unreachable)" -- the errno NAME
        # is what a reader needs, not the number.
        em = re.search(r"([A-Z][A-Z0-9_]+)\b", ret_m.group(2))
        errno = em.group(1) if em else "E?"
    _fill_outcome(tr, pid, name, ret, errno, rest)


def _fill_outcome(tr, pid, name, ret, errno, rest):
    """Attach a resumed syscall's outcome to its start event."""
    for ev in reversed(tr.network_events):
        if ev.get("pid") == pid and ev.get("syscall") == name \
                and not ev.get("ret"):
            ev["ret"] = ret
            ev["errno"] = errno
            ev["resumed"] = rest[:200]
            return
    for ev in reversed(tr.file_events):
        if ev.get("pid") == pid and ev.get("syscall") == name \
                and not ev.get("ret"):
            ev["ret"] = ret
            ev["errno"] = errno
            ev["resumed"] = rest[:200]
            return
    for ev in reversed(tr.process_events):
        if ev.get("pid") == pid and ev.get("syscall") == name \
                and not ev.get("ret"):
            ev["ret"] = ret
            ev["errno"] = errno
            ev["resumed"] = rest[:200]
            return


def _parse_syscall(tr, pid, name, argtext, rest):
    # Split "args) = retval" -- the return value is after the closing paren
    # of the argument list, which may itself be inside a nested paren.
    cut = _find_call_end(argtext)
    args_text = argtext[:cut]
    tail = argtext[cut + 1:] if cut < len(argtext) else ""
    args = _split_args(args_text)

    rv_m = _RETVAL_RE.search(tail)
    ret = rv_m.group(1).strip() if rv_m else ""
    ret_code = _int_arg(ret)
    err = None
    if ret_code is not None and ret_code < 0:
        em = re.match(r"^-\d+\s+([A-Z0-9]+)", ret)
        err = em.group(1) if em else "E?"

    base = {"pid": pid, "syscall": name, "ret": ret, "errno": err,
            "raw": rest[:400]}

    # ---- process
    if name in PROCESS_SYSCALLS:
        ev = dict(base)
        ev["kind"] = PROCESS_SYSCALLS[name]
        if name in ("execve", "execveat"):
            argv = None
            if len(args) >= 2:
                argv = _unquote(args[1])
            prog = _unquote(args[0]) if args else None
            ev["program"] = prog
            ev["argv"] = argv
            tr.exec_chain.append({"pid": pid, "program": prog, "argv": argv})
        elif name in ("clone", "clone3"):
            ev["child_pid"] = ret_code
            tm = re.search(r"parent_tid=\[(\d+)\]", rest)
            if tm:
                ev["parent_tid"] = int(tm.group(1))
        elif name in ("kill", "tgkill", "tkill") and len(args) >= 1:
            ev["target_pid"] = _int_arg(args[0])
        elif name == "ptrace":
            ev["request"] = args[0] if args else None
        tr.process_events.append(ev)
        return

    # ---- file
    if name in FILE_SYSCALLS:
        path = None
        # The path argument position differs per syscall.
        #
        # MEASURED 2026-12-10: `openat` was read from args[0], which is
        # the DIRFD, not the path.  `_unquote("AT_FDCWD</sample>")`
        # returns None, so the early `if path is None: return` dropped
        # EVERY openat event -- and openat is the syscall modern Linux
        # uses for almost every file open.  The file channel therefore
        # could not see the sample's opens at all, only the later
        # read/write on the descriptor.  A channel with a blind spot is
        # invisible until it is exercised, so this is a real defect, not
        # a cosmetic one.
        if name in ("openat", "openat2"):
            # openat(dirfd, path, flags, mode)
            path = _unquote(args[1]) if len(args) > 1 else None
        elif name in ("open", "open64", "creat", "fopen",
                      "fopen64", "stat", "lstat", "access", "getxattr",
                      "lgetxattr", "unlink", "mkdir", "rmdir", "chmod",
                      "chown", "lchown", "truncate"):
            path = _unquote(args[0]) if args else None
        elif name in ("read", "write", "pread64", "pwrite64", "readv",
                      "writev", "fstat", "fchmod", "fchown", "ftruncate"):
            # The path comes from the fd, which strace -yy annotates as
            # 3</etc/passwd> -- recover it from the annotation.
            path = _fd_path(args[0]) if args else None
        elif name in ("newfstatat", "faccessat", "faccessat2"):
            path = _unquote(args[1]) if len(args) > 1 else None
        elif name in ("statx",):
            path = _unquote(args[1]) if len(args) > 1 else None
        elif name in ("rename", "renameat", "renameat2"):
            # rename(old, new) -- both paths are arguments 0 and 1.
            # renameat(dirfd, old, dirfd, new) -- the paths are 1 and 3.
            if name == "rename":
                path = _unquote(args[0]) if args else None
                path2 = _unquote(args[1]) if len(args) > 1 else None
            else:
                path = _unquote(args[1]) if len(args) > 1 else None
                path2 = _unquote(args[3]) if len(args) > 3 else None
            ev = dict(base)
            ev["kind"] = FILE_SYSCALLS[name]
            ev["path"] = path
            ev["path2"] = path2
            if _is_registry_path(path) or _is_registry_path(path2):
                ev["registry"] = True
                tr.registry_events.append(ev)
            tr.file_events.append(ev)
            return
        elif name in ("unlinkat", "mkdirat", "symlinkat", "fchmodat",
                      "fchownat", "faccessat", "faccessat2", "newfstatat",
                      "fstatat64", "statx"):
            # The *at family: the path is argument 1, after the dirfd.
            path = _unquote(args[1]) if len(args) > 1 else None
        elif name in ("link", "symlink"):
            path = _unquote(args[0]) if args else None
        if path is None:
            return
        ev = dict(base)
        ev["kind"] = FILE_SYSCALLS[name]
        ev["path"] = path
        if name in ("write", "pwrite64", "writev"):
            ev["bytes"] = _int_arg(args[2]) if len(args) > 2 else None
        if name in ("read", "pread64", "readv"):
            ev["bytes"] = _int_arg(args[1]) if len(args) > 1 else None
        # An open() is a READ or a WRITE depending on its flags.
        # MEASURED 2026-12-10: the first version classified every open as
        # a read, so a sample that CREATED a file showed up in the report
        # as having read it.  "Read 200 files" and "wrote 3 files" are
        # different findings, and a report that conflates them is wrong
        # about the sample.
        if name in ("open", "open64", "openat", "openat2", "creat",
                    "fopen", "fopen64"):
            if name in ("open", "open64", "fopen", "fopen64"):
                # open(path, flags) / fopen(path, mode)
                flag_arg = args[1] if len(args) > 1 else ""
            elif name == "creat":
                # creat(path, mode) -- the mode is not a flag set, but
                # creat always creates, so it is a write either way.
                flag_arg = args[1] if len(args) > 1 else ""
            else:
                # openat(dirfd, path, flags, mode) -- the flags are
                # args[2], not args[1].  Reading args[1] here found the
                # PATH, so an openat with O_WRONLY was classified as a
                # READ -- a write reported as a read.
                flag_arg = args[2] if len(args) > 2 else ""
            flags = flag_arg or ""
            if name == "creat" or re.search(r"O_WRONLY|O_RDWR|O_CREAT|"
                                            r"O_APPEND|O_TRUNC", flags):
                ev["kind"] = "write"
                ev["flags"] = flags.strip()
            elif flags:
                ev["flags"] = flags.strip()
        if _is_registry_path(path):
            ev["registry"] = True
            tr.registry_events.append(ev)
        tr.file_events.append(ev)
        return

    # ---- network
    if name in NETWORK_SYSCALLS:
        ev = dict(base)
        ev["kind"] = NETWORK_SYSCALLS[name]
        if name == "socket":
            ev["domain"] = _unquote(args[0]) if args else None
            ev["type"] = _unquote(args[1]) if len(args) > 1 else None
            ev["proto"] = _unquote(args[2]) if len(args) > 2 else None
        elif name == "connect" and len(args) >= 2:
            ev["peer"] = _decode_sockaddr(args[1])
        elif name == "bind" and len(args) >= 2:
            ev["local"] = _decode_sockaddr(args[1])
        elif name in ("sendto", "recvfrom") and len(args) >= 2:
            ev["peer"] = _decode_sockaddr(args[1])
        elif name in ("sendmsg", "recvmsg"):
            ev["peer"] = None
        if name in ("sendto", "sendmsg", "sendmmsg"):
            ev["bytes"] = _int_arg(args[1]) if len(args) > 1 else None
        if name in ("recvfrom", "recvmsg", "recvmmsg"):
            ev["bytes"] = _int_arg(args[1]) if len(args) > 1 else None
        if name in ("accept", "accept4"):
            ev["peer"] = _decode_sockaddr(args[2]) if len(args) > 2 else None
        tr.network_events.append(ev)
        return


_FD_PATH_RE = re.compile(r"^(\d+)<([^>]*)>")


def _fd_path(arg):
    """Recover the path strace -yy attached to a file descriptor.

    MEASURED 2026-12-10: the first version of this used a regex anchored
    at the start of the argument (`^(\\d+)<...>`), but strace writes the
    fd and its path as TWO separate arguments for `write(3</tmp/x>, ...)`:
    the fd is the first argument and the annotation is glued onto it.
    The pattern is therefore `^(\\d+)<...>` on the ARGUMENT -- which does
    match -- but the bug was that the caller passed `args[0]` for a
    `write` whose annotation is glued to the fd, and the file-events
    branch for write/read looked up args[0] as a PATH.  Both fd-based
    calls now go through this one function.
    """
    m = _FD_PATH_RE.match(arg.strip())
    if m:
        p = m.group(2)
        if p and not p.startswith(("socket:", "pipe:", "anon_inode:",
                                   "unknown", "/dev/pts", "memfd:")):
            return p
        return None
    return None


_ADDR_RE = re.compile(
    r"(?:inet_addr|inet_pton)\(\s*(?:AF_INET6\s*,\s*)?\"?([0-9a-fA-F.:]+)\"?\s*\)")


def _decode_sockaddr(argtext):
    """Turn `{sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("1.1.1.1")}`
    into a readable endpoint.  Returns None when the address is not an
    INET address (e.g. AF_UNIX), because a Unix socket is not a network
    endpoint and pretending otherwise would inflate the network channel.

    MEASURED 2026-12-10: the first version of this decoder returned the
    WHOLE remaining argument text as the "peer", so the report showed
    `connect None -> inet_addr("1.1.1.1")}, 16) = -1 ENETUNREACH ...`.
    A decoder that returns the text it failed to parse is worse than one
    that returns nothing, because it looks like a value.  So the decoder
    now matches the address and the port SEPARATELY and returns None if
    either is missing.
    """
    if "AF_INET6" in argtext:
        fam = "inet6"
    elif "AF_INET" in argtext:
        fam = "inet"
    else:
        return None
    pm = re.search(r"sin_port=htons\((\d+)\)", argtext)
    port = int(pm.group(1)) if pm else None
    am = _ADDR_RE.search(argtext)
    addr = am.group(1) if am else None
    if addr is None or port is None:
        return None
    return "%s://%s:%d" % (fam, addr, port)


# ---------------------------------------------------------------- tree


def _is_descendant(nodes, candidate, ancestor):
    """True if `candidate` is already a descendant of `ancestor`.

    Used to refuse a parent inference that would close a cycle.  A tree
    with a cycle renders as an EMPTY tree, which is the worst possible
    failure for a process tree: it looks like "nothing ran".
    """
    seen = set()
    cur = candidate
    while cur is not None and cur not in seen:
        seen.add(cur)
        node = nodes.get(cur)
        if node is None:
            return False
        cur = node.get("parent")
        if cur == ancestor:
            return True
    return False


def build_process_tree(tr, ns_pid_map=None, parent_map=None, child_of=None,
                       thread_tids=None, thread_clones=None):
    """Build a process tree from the trace.

    The tree is built from the *syscalls*, not from the host's /proc: the
    host's process table does not know about the sandbox's pid namespace, so
    a /proc-based tree would show the wrong processes (or none).

    `ns_pid_map` is {host_pid: namespace_pid} as measured by the filter.
    It is needed because a `clone` RETURNS the pid INSIDE the namespace
    (MEASURED 2026-12-10: `clone(...) = 3` while strace prefixes the
    child's lines with the HOST pid 1853720).  Without the mapping, the
    clone's return value names a pid that does not exist in the trace at
    all, and the tree grows a phantom node ("pid 3 (no exec recorded)")
    while the real child is orphaned.

    `parent_map` is {host_pid: host_pid_of_parent}, also measured by the
    filter.  When it is supplied, the parent/child relation is taken from
    the MEASUREMENT and the order-based inference is not used at all -- an
    inferred parent that disagrees with the measurement would be a guess
    presented as a fact.
    """
    ns_to_host = {}
    for host_pid, ns_pid in (ns_pid_map or {}).items():
        # The map is serialised as JSON, so its keys may arrive as
        # strings; normalise back to ints.
        try:
            host_pid = int(host_pid)
            ns_pid = int(ns_pid)
        except (TypeError, ValueError):
            continue
        # One host pid per namespace pid; the FIRST wins if duplicated,
        # because a later duplicate is a pid REUSED after the child
        # exited, and the first is the live pairing.
        ns_to_host.setdefault(ns_pid, host_pid)

    measured_parent = {}
    for child, parent in (parent_map or {}).items():
        try:
            measured_parent[int(child)] = int(parent)
        except (TypeError, ValueError):
            continue

    # The precise clone pairing, keyed by "<issuer host pid>/<namespace
    # pid>".  A namespace pid alone cannot identify a child across a whole
    # run, because it is REUSED after the child exits -- and the real
    # `git-lfs` sample forks many children (MEASURED 2026-12-10: pids 2, 3,
    # 4, 7, 8, 9, 10, 11, 12 all appear as clone return values).
    measured_child = {}
    for key, child in (child_of or {}).items():
        try:
            issuer_s, ns_s = str(key).rsplit("/", 1)
            measured_child[(int(issuer_s), int(ns_s))] = int(child)
        except (TypeError, ValueError):
            continue

    # The tids that are THREADS, not processes.  MEASURED 2026-12-10 on the
    # real `git-lfs` binary: its Go runtime creates several CLONE_THREAD
    # workers, and they are not process-tree nodes.  They are reported in
    # the tree's output as a separate section, so they are not silently
    # dropped either.
    thread_tids = set(int(t) for t in (thread_tids or []))

    nodes = {}
    for pid in tr.pids:
        if pid in thread_tids:
            continue
        nodes[pid] = {"pid": pid, "children": [], "parent": None,
                      "exec": None, "exited": False}

    # execve gives the program name for a pid.
    for ev in tr.exec_chain:
        pid = ev["pid"]
        node = nodes.setdefault(pid, {"pid": pid, "children": [],
                                      "parent": None, "exec": None,
                                      "exited": False})
        node["exec"] = ev.get("program")
        node["argv"] = ev.get("argv")

    # clone/fork give the parent/child relation.
    for ev in tr.process_events:
        if ev["kind"] not in ("clone", "clone3", "fork", "vfork"):
            continue
        child = ev.get("child_pid")
        parent = ev.get("parent_tid", ev["pid"])
        if child is None or child < 0:
            continue
        # The clone's return value is the NAMESPACE pid.  Translate it to
        # the host pid that strace prefixes the child's lines with.  The
        # precise pairing (issuer, namespace pid) is preferred; the bare
        # namespace->host map is a fallback; and if neither is known, the
        # child is NOT linked -- a link to a pid that does not exist in the
        # trace is a phantom.
        host_child = ev.get("child_host_pid")
        if host_child is None:
            host_child = measured_child.get((ev["pid"], child))
        if host_child is None:
            host_child = ns_to_host.get(child)
        if host_child is None and child in nodes:
            host_child = child
        if host_child is None:
            ev["child_unresolved"] = True
            continue
        ev["child_pid_in_namespace"] = child
        ev["child_pid"] = host_child
        child = host_child
        # The MEASURED parent wins over the clone event's own issuer: the
        # clone's return value is the namespace pid, and strace's
        # `parent_tid` annotation is the authoritative host pid.
        mparent = measured_parent.get(child, parent)
        cnode = nodes.setdefault(child, {"pid": child, "children": [],
                                         "parent": None, "exec": None,
                                         "exited": False})
        pnode = nodes.setdefault(mparent, {"pid": mparent, "children": [],
                                           "parent": None, "exec": None,
                                           "exited": False})
        cnode["parent"] = mparent
        if child not in pnode["children"]:
            pnode["children"].append(child)

    # A child that execs is sometimes recorded WITHOUT a clone event whose
    # return value we saw (strace's "<... clone resumed>" form hides it).
    # MEASURED 2026-12-10: the beacon's forked child appeared as a root
    # with no parent, so the tree showed two unrelated processes instead of
    # a parent and a child.
    #
    # The inference is order-sensitive: a pid's parent is the pid that was
    # ALREADY executing when this pid first appeared, i.e. the last pid
    # seen BEFORE it in the exec order.  The first version took the LAST
    # exec in the file, which made the parent and the child each other --
    # a cycle -- and produced an empty tree, which is exactly the failure
    # mode this inference must not have.  So: take the predecessor, and
    # refuse to create a cycle.
    exec_order = [e["pid"] for e in tr.exec_chain
                  if e["pid"] not in thread_tids]
    for idx, pid in enumerate(exec_order):
        if nodes.get(pid, {}).get("parent") is not None:
            continue
        candidates = exec_order[:idx]
        if not candidates:
            continue
        parent = candidates[-1]
        if parent == pid:
            continue
        # Refuse a cycle: the parent must not already be a descendant.
        if _is_descendant(nodes, parent, pid):
            continue
        nodes[pid]["parent"] = parent
        nodes[pid]["parent_inferred"] = True
        pnode = nodes.setdefault(parent, {"pid": parent, "children": [],
                                          "parent": None, "exec": None,
                                          "exited": False})
        if pid not in pnode["children"]:
            pnode["children"].append(pid)

    for ev in tr.process_events:
        if ev["kind"] == "exit":
            node = nodes.setdefault(ev["pid"], {"pid": ev["pid"], "children": [],
                                                "parent": None, "exec": None,
                                                "exited": False})
            node["exited"] = True

    roots = [p for p in nodes if nodes[p]["parent"] is None]
    roots.sort()
    return {"roots": roots, "nodes": {str(k): v for k, v in nodes.items()},
            "threads": sorted(thread_tids),
            "thread_clones": thread_clones}


def render_tree(tree):
    """Render the process tree as indented text, for a human reader."""
    lines = []

    def walk(pid, depth):
        node = tree["nodes"].get(str(pid))
        if node is None:
            return
        label = node.get("exec") or "(no exec recorded)"
        argv = node.get("argv")
        lines.append("%s- pid %d %s%s%s%s" % (
            "  " * depth, pid, label,
            "  argv=" + argv if argv else "",
            "  [exited]" if node.get("exited") else "",
            "  [parent inferred]" if node.get("parent_inferred") else ""))
        for c in node["children"]:
            walk(c, depth + 1)

    for r in tree["roots"]:
        walk(r, 0)
    threads = tree.get("threads") or []
    clones = tree.get("thread_clones") or 0
    if threads or clones:
        lines.append("(the sample also created %d THREAD(s); a thread is "
                     "not a process-tree node, and strace attributes a "
                     "thread's syscalls to the process's tid)"
                     % (len(threads) or clones))
    return "\n".join(lines)


# ---------------------------------------------------------------- cli

def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("trace")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    tr = parse_trace(a.trace)
    tree = build_process_tree(tr)
    if a.json:
        print(json.dumps({"summary": tr.summary(),
                          "file_events": tr.file_events,
                          "network_events": tr.network_events,
                          "process_events": tr.process_events,
                          "registry_events": tr.registry_events,
                          "process_tree": tree}, indent=2))
        return 0
    s = tr.summary()
    print("lines seen=%d parsed=%d pids=%d" %
          (s["lines_seen"], s["lines_parsed"], len(s["pids"])))
    print("file=%d network=%d process=%d registry=%d exec=%d" %
          (s["file_events"], s["network_events"], s["process_events"],
           s["registry_events"], s["exec_count"]))
    print("--- process tree ---")
    print(render_tree(tree))
    print("--- unique file paths (%d) ---" % len(tr.unique_paths()))
    for p in tr.unique_paths()[:60]:
        print("  ", p)
    print("--- network endpoints ---")
    for e in tr.network_endpoints():
        print("  ", e)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
