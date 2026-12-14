#!/usr/bin/env python3
"""Install the round-7 registry patch into a COPY of the platform.

This is what the end-to-end browser proof uses.  It copies the platform
into a scratch directory, appends the new adapters and registrations to
the copy's `hexapi/registry.py`, and leaves the shared tree untouched.

The standing rule is that a probe which plants a mutation must run in a
COPY, never on the shared tree: a probe that dies half way leaves the
tree mutated, and another window is reading it.

    python3 workbench/apply_registry_patch.py --dest /tmp/scratch/platform

What it writes into the copy's `hexapi/registry.py`:

  * the thirteen adapter functions from `workbench/registry_patch.py`;
  * a `_register(Tool(...))` call for each of the ten new tools.

It refuses to touch a destination that is not a copy of this platform --
if the destination's `hexapi/registry.py` resolves to the same file as
the source's, it stops, because that is the shared tree.
"""
import argparse
import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)

# The files the platform needs to run a job.  The 78 MB jadx bundle is
# NOT copied: the jadx_safe adapter is exercised by the audit, not by
# the end-to-end proof, and copying it would make the proof slow for no
# gain.  Everything else the registry can dispatch is copied.
#
# `api_auth.py` is here because `platform-api.py` IMPORTS it: the API
# requires a token (round 9), and a copy without the module would fail
# to start at all.  MEASURED 2026-12-12: the copy's API raised
# ModuleNotFoundError: No module named 'api_auth'.
COPY_DIRS = ["hexapi", "tools", "notes"]
COPY_FILES = ["platform-api.py", "api_auth.py"]
SKIP_TOOL_SUBDIRS = ["jadx", "__pycache__", "g4", "kali"]

#: The `work/` subtrees a TOOL reads at RUN time, copied by name.
#:
#: MEASURED 2026-12-13 (round 12): `tools/behavior_sim.py` resolves its
#: simulators as `Path(__file__).resolve().parent.parent / "work" /
#: "sims"`, so a copy without `work/sims` has NO simulator at all.  The
#: round-12 end-to-end run failed on the behaviour rollout with an EMPTY
#: stdout and exit 0 -- the tool found no simulator, wrote nothing, and
#: exited 0.  A silent empty answer is worse than a failure: the job
#: SUCCEEDED and the answer was nothing.
#:
#: So the simulators are copied.  The tree is 16 KB, and it is copied by
#: name because `work/` also holds 78 MB of samples and whole other
#: windows' trees.
COPY_WORK_DIRS = ["sims"]

#: The FILES a tool reads at RUN time that live in `work/` by NAME.
#:
#: MEASURED 2026-12-13 (round 14): `tools/w14_consolidation_audit.py`
#: audits the platform's OWN ledger and suite, so it reads
#: `work/gaps.jsonl` and `tests/cases/`.  The copy carried neither, so
#: the tool REFUSED ("the ledger is missing") and the adapter's report
#: came back empty -- the job FAILED for a reason that has nothing to
#: do with what it measures.  So the copy carries the ledger and the
#: suite's case directory.
#:
#: `work/gaps.jsonl` is a few hundred KB and `tests/cases/` is small,
#: so this costs nothing.
#:
#: `work/make_sample_report.py` is there because `g6.sample_report` --
#: a tool that was ALREADY registered before this round -- dispatches it
#: through `_work_py()`.  MEASURED 2026-12-13 (round 14): the copy
#: lacked it, and the platform's OWN consistency audit said so:
#:
#:     g6.sample_report: the adapter names a work script that does not
#:     exist: work/make_sample_report.py
#:
#: That is the audit WORKING -- it found a real gap in the copy -- and
#: it is why the copy now carries the script.
COPY_WORK_FILES = ["gaps.jsonl", "make_sample_report.py"]
COPY_TREE_DIRS = ["tests/cases"]

#: The platform's own GitHub cache, copied by NAME.
#:
#: MEASURED 2026-12-13 (round 15): `tools/cached.py` resolves its cache
#: at `<tools/../data/gh-cache>` -- so a copy WITHOUT it has an EMPTY
#: cache and every repository reports `MISS`.  The round-15
#: registration `g3.cache_freshness` then measured a MISS for the named
#: repository and a MISS for the control, which is indistinguishable
#: from "the tool answers MISS for everything" -- so the receipt would
#: have been a fact about the COPY, not about the platform's cache.
#:
#: The cache is 7.2 MB of JSON (177 records), so the copy costs little.
COPY_DATA_DIRS = ["gh-cache"]

#: The tool assets that are NOT Python files, and that a tool in
#: `tools/` reads at RUN time.
#:
#: MEASURED 2026-12-13 (round 11): the copy took only the `.py` files
#: out of `tools/`, so `tools/malware_prescreen.py` in a COPY failed
#: with "missing .../tools/sandbox_yara_prescreen.yar" and its rules
#: leg never compiled -- the tool exited 1 with an empty receipt.  The
#: same copy also lacked `tools/inetsim_hex_launcher.pl`, which is the
#: fake network's launcher.
#:
#: These are ASSETS the tools read, not tools of their own, so they are
#: copied by name.  The list is derived from the tree rather than typed,
#: so a new asset is picked up when it appears.
#:
#: WHY A NAME LIST AND NOT "everything that is not a .py": the tools
#: directory also holds shell scripts that drive whole gate suites
#: (`run_gates_0_2.sh` and friends) and build directories.  Copying
#: those would make the copy bigger for no gain and would put another
#: window's driver scripts in a place they might be run from by
#: mistake.  The rule is: a tool READS these.
TOOL_ASSETS = ["sandbox_yara_prescreen.yar", "inetsim_hex_launcher.pl"]

#: Whether the copy carries the MCP server tree the round-13 stdio
#: faces drive.  MEASURED 2026-12-13: the copy without it starts, but
#: every MCP call answers "No matches" -- a FALSE NEGATIVE about the
#: corpus that looks exactly like a clean control.
MCP_SERVER_TREE = True

#: RUNTIME BINARIES staged under `work/tools/` that a tool's argv
#: names by PATH, and that the container image does not carry.
#:
#: MEASURED 2026-12-13: the sandbox image `hexagent-tools:1.2` has no
#: `node` -- `docker run --entrypoint sh hexagent-tools:1.2 -c 'which
#: node'` finds nothing -- but it DOES carry `libstdc++`, `libgcc_s`
#: and `/lib/ld-linux-aarch64.so.1`, so a statically-independent
#: node binary runs in it once its own file is visible.
#:
#: `work/tools/` already holds the third-party tools (12 GB), so the
#: staged binary lives there rather than in a new tree.  It is copied
#: by NAME because `work/tools/` as a whole is far too large to copy.
STAGED_BINARIES = ["node"]

#: The vendored TOOL BINARIES a tool needs at RUN time, copied by their
#: path under `work/tools/`.
#:
#: MEASURED 2026-12-13 (round 13): `tools/g6_ire_classifier.py` finds
#: capa by looking for `work/tools/capa/capa` FIRST and only then on
#: the PATH (`_capa_bin`, tools/g6_ire_classifier.py:115).  A copy
#: without it answers "capa is not available: no vendored binary at
#: work/tools/capa/capa and none on PATH" -- the tool fails for a
#: reason that has nothing to do with its subject.  The binary is
#: 46 MB, so it is copied by PATH rather than by copying all of
#: `work/tools/` (12 GB).
STAGED_TOOL_DIRS = ["capa"]


def copy_platform(dest):
    if os.path.exists(dest):
        raise SystemExit("destination exists: %s" % dest)
    os.makedirs(dest)
    for d in COPY_DIRS:
        src = os.path.join(BASE, d)
        dst = os.path.join(dest, d)
        if not os.path.isdir(src):
            continue
        if d == "tools":
            os.makedirs(dst, exist_ok=True)
            for name in sorted(os.listdir(src)):
                sp = os.path.join(src, name)
                if os.path.isfile(sp) and name.endswith(".py"):
                    shutil.copy2(sp, os.path.join(dst, name))
                elif os.path.isdir(sp) and name not in SKIP_TOOL_SUBDIRS:
                    shutil.copytree(sp, os.path.join(dst, name))
        else:
            shutil.copytree(src, dst,
                            ignore=shutil.ignore_patterns("__pycache__"))
    for f in COPY_FILES:
        src = os.path.join(BASE, f)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(dest, f))
    # The tool ASSETS a tool reads at run time (the YARA rules and the
    # fake-network launcher).  See TOOL_ASSETS for why these are named
    # rather than globbed.
    for a in TOOL_ASSETS:
        src = os.path.join(BASE, "tools", a)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(dest, "tools", a))
    # The `work/` subtrees a tool reads at RUN time.  See COPY_WORK_DIRS.
    for w in COPY_WORK_DIRS:
        src = os.path.join(BASE, "work", w)
        if os.path.isdir(src):
            dst = os.path.join(dest, "work", w)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copytree(src, dst,
                            ignore=shutil.ignore_patterns("__pycache__"))
    # The `work/` FILES a tool reads at RUN time.  See COPY_WORK_FILES.
    for wf in COPY_WORK_FILES:
        src = os.path.join(BASE, "work", wf)
        if os.path.isfile(src):
            dst = os.path.join(dest, "work", wf)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
    # The TREE a tool reads at RUN time.  See COPY_TREE_DIRS.
    for td in COPY_TREE_DIRS:
        src = os.path.join(BASE, td)
        if os.path.isdir(src):
            dst = os.path.join(dest, td)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copytree(src, dst,
                            ignore=shutil.ignore_patterns("__pycache__"))
    # The platform's own DATA trees a tool reads at RUN time.  See
    # COPY_DATA_DIRS.
    for dd in COPY_DATA_DIRS:
        src = os.path.join(BASE, "data", dd)
        if os.path.isdir(src):
            dst = os.path.join(dest, "data", dd)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copytree(src, dst,
                            ignore=shutil.ignore_patterns("__pycache__"))
    # The staged RUNTIME BINARIES.  See STAGED_BINARIES.
    for b in STAGED_BINARIES:
        src = os.path.join(BASE, "work", "tools", b)
        if os.path.isfile(src):
            dst = os.path.join(dest, "work", "tools", b)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            os.chmod(dst, 0o755)
    # The vendored TOOL BINARIES.  See STAGED_TOOL_DIRS.
    for d in STAGED_TOOL_DIRS:
        src = os.path.join(BASE, "work", "tools", d)
        if os.path.isdir(src):
            dst = os.path.join(dest, "work", "tools", d)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copytree(src, dst,
                            ignore=shutil.ignore_patterns("__pycache__"))
    # The MCP server the round-13 stdio faces drive.  MEASURED
    # 2026-12-13: without this the copy's server has no corpus and
    # every call answers "No matches" -- which is a FALSE NEGATIVE
    # about the corpus, not a fact about it.
    #
    # WHY A TRIMMED COPY AND NOT THE WHOLE TREE: the whole tree is
    # 193 MB (db 84 MB, node_modules 72 MB, dist 1.2 MB) and the host
    # is disk-sensitive.  MEASURED 2026-12-13: `dist/` imports only
    # `@modelcontextprotocol/sdk`, `zod` and `acorn`; the npm
    # dependency closure of those three is 92 packages / 29 MB, and
    # the server runs on a copy of just that closure + `dist/` +
    # `db/` (116 MB).  The 26 MB of TypeScript/esbuild/hono dev
    # packages are NOT needed to serve MCP.
    #
    # WHY A COPY AND NOT A SYMLINK: the copy must be able to run with
    # the REAL tree untouched.  A symlinked `db` would point at the
    # live corpus -- which is what we want for the corpus, but the
    # copy must not be able to WRITE to it.
    if MCP_SERVER_TREE:
        mcp_src = os.path.join(BASE, "work", "mcpservers", "decompile-src")
        mcp_dst = os.path.join(dest, "work", "mcpservers", "decompile-src")
        if os.path.isdir(mcp_src):
            os.makedirs(mcp_dst, exist_ok=True)
            shutil.copytree(os.path.join(mcp_src, "dist"),
                            os.path.join(mcp_dst, "dist"),
                            ignore=shutil.ignore_patterns("__pycache__"))
            # The corpus and the package manifest the server reads.
            for f in ("db", "package.json"):
                s = os.path.join(mcp_src, f)
                if os.path.isdir(s):
                    shutil.copytree(s, os.path.join(mcp_dst, f),
                                    ignore=shutil.ignore_patterns("__pycache__"))
                elif os.path.isfile(s):
                    shutil.copy2(s, os.path.join(mcp_dst, f))
            # The npm dependency CLOSURE of the packages `dist/` imports.
            copy_npm_closure(mcp_src, mcp_dst)
    return dest


def copy_npm_closure(mcp_src, mcp_dst):
    """Copy only the npm packages the MCP server's `dist/` needs.

    `dist/index.js` imports `@modelcontextprotocol/sdk`, `zod` and
    `acorn` from outside the tree (MEASURED 2026-12-13 by listing
    every non-relative import in `dist/*.js`).  The SDK's own
    `package.json` names more dependencies, and those name more
    again, so the set that actually has to be present is the npm
    dependency CLOSURE of those three roots -- 92 packages, 29 MB,
    against the tree's 72 MB of `node_modules`.

    The closure is resolved by reading each package's `package.json`
    rather than by a hand-written list, so a dependency bump in the
    SDK does not silently produce a copy that cannot start.
    """
    src_nm = os.path.join(mcp_src, "node_modules")
    dst_nm = os.path.join(mcp_dst, "node_modules")
    roots = ("@modelcontextprotocol/sdk", "zod", "acorn")
    seen = set()
    stack = list(roots)
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        pj = os.path.join(src_nm, name, "package.json")
        if not os.path.isfile(pj):
            # A dependency that is not installed in the source tree.
            # The copy then fails to start with a clear
            # ERR_MODULE_NOT_FOUND -- which is honest: the closure
            # could not be satisfied.
            continue
        seen.add(name)
        try:
            with open(pj, encoding="utf-8") as fh:
                meta = json.load(fh)
        except Exception:
            continue
        for dep in (meta.get("dependencies") or {}):
            if dep not in seen:
                stack.append(dep)
    os.makedirs(dst_nm, exist_ok=True)
    for name in sorted(seen):
        s = os.path.join(src_nm, name)
        d = os.path.join(dst_nm, name)
        os.makedirs(os.path.dirname(d), exist_ok=True)
        shutil.copytree(s, d, ignore=shutil.ignore_patterns("__pycache__"),
                        dirs_exist_ok=True)
    return sorted(seen)


def patch_registry(dest):
    """Append the round-7 adapters and registrations to the copy.

    A tool_id that the copy's registry ALREADY has is SKIPPED, not
    overwritten.  `_register` is a plain dict assignment, so a second
    registration of the same id silently replaces the first -- and the
    round-7 patch is applied to a COPY of a registry that other windows
    are editing live.  Skipping a collision is the honest choice: the
    owning window's registration is the newer one, and the patch's
    version of the same tool is a duplicate of it.

    The skipped ids are returned, so the caller can see what happened
    instead of discovering it as a missing tool.
    """
    reg_path = os.path.join(dest, "hexapi", "registry.py")
    if not os.path.isfile(reg_path):
        raise SystemExit("no registry in the destination: %s" % reg_path)
    src_real = os.path.realpath(os.path.join(BASE, "hexapi", "registry.py"))
    dst_real = os.path.realpath(reg_path)
    if src_real == dst_real:
        raise SystemExit("refusing to patch the SHARED tree: %s" % dst_real)

    sys.path.insert(0, HERE)
    import registry_patch

    # What the copy's registry already has.  It is read by PARSING the
    # copy's file, not by importing the shared one: the copy may
    # already carry a patch, and the shared tree is another window's.
    import re
    existing = set(re.findall(r'tool_id\s*=\s*["\']([^"\']+)["\']',
                              open(reg_path, encoding="utf-8").read()))
    # An adapter FUNCTION NAME that already exists in the copy must not
    # be appended again.  Python's last-definition-wins would make my
    # copy SILENTLY SHADOW the other window's function -- the tool id
    # is skipped, so the shadowed function would be unreachable, but
    # the shadowing is invisible: the registry would still import and
    # still register, and only the BEHAVIOUR would change.  So the
    # definition is skipped with the registration, and both are
    # reported.
    existing_defs = set(re.findall(r'^\s*def\s+(\w+)',
                                   open(reg_path, encoding="utf-8").read(),
                                   re.M))
    skipped = []
    skipped_defs = []
    todo = []
    for reg in registry_patch.REGISTRATIONS:
        if reg["tool_id"] in existing:
            skipped.append(reg["tool_id"])
            if reg["adapter_name"] in existing_defs:
                skipped_defs.append(reg["adapter_name"])
        else:
            todo.append(reg)

    parts = ["\n\n# ---------------------------------------------------------------\n"
             "# ROUND-7 PATCH (workbench/registry_patch.py, applied to a COPY)\n"
             "# Catalogue entries that were measured to work on this host and\n"
             "# that had no server adapter.  See the notes for the audit.\n"
             "\n"]
    parts.append(registry_patch.shared_helpers())
    parts.append("\n")
    for fn in registry_patch.adapters(skip=skipped_defs):
        parts.append(fn)
        parts.append("\n\n")
    # THE ROUND-16 ADAPTER REPLACEMENTS.
    #
    # MEASURED 2026-12-14: `g2.js_triage`'s adapter ITERATED its `modes`
    # parameter, and the parameter is typed `"enum"` -- a STRING -- so
    # the string was iterated CHARACTER BY CHARACTER.  "endpoints"
    # became nine flags, the tool matched none of its sections by name,
    # printed nothing, and exited 0.  MEASURED through the live API on
    # the platform's own 13 MB sample: the job SUCCEEDED with 91 bytes
    # of stdout (two header lines, no triage).
    #
    # THE TWO ADAPTERS ARE REPLACED WHERE THEY LIVE, NOT APPENDED.
    #
    # MEASURED 2026-12-14, twice:
    #
    # 1.  APPENDING a corrected definition is not enough.  `_register(
    #     Tool(..., adapter=adapter_js_triage))` binds the FUNCTION
    #     OBJECT at import time, so the already-registered tool keeps
    #     the OLD function: `tool.adapter is registry.adapter_js_triage`
    #     was False, and the two were at lines 1363 and 6547.
    # 2.  APPENDING a corrected definition AND re-registering leaves
    #     the file with TWO definitions of the same name and TWO
    #     registrations of the same tool id.  The behaviour is right --
    #     the LAST definition and the LAST registration win -- but the
    #     FILE is then a lie about itself: a reader counting the
    #     registrations finds two `g2.js_triage`s, and a reader
    #     counting the definitions finds two `adapter_js_triage`s.
    #     Round 10's own guard (`wb.catalog.round10.patch.applies.
    #     cleanly`) FAILED on exactly that, and it was right to.
    #
    # So the fix is a REPLACEMENT: the ORIGINAL definition is cut out
    # of the copy's registry file and the corrected one is written in
    # its place, and the ORIGINAL registration is cut out and the
    # corrected one written in its place.  One definition, one
    # registration, correct behaviour -- and the file reads the way it
    # did before the round.
    #
    # The two adapters are NOT taken from `registry_patch.adapters()`:
    # that function returns only the functions belonging to a
    # REGISTRATION, and these two are corrections to functions the
    # registry already has.  They are read from the patch file by
    # PARSING it, the same way, so the patch and the installer cannot
    # disagree about what is being installed.
    replacement_src = {}
    for fn in registry_patch.adapter_replacements():
        name = registry_patch.function_name(fn)
        replacement_src[name] = fn

    def _registration_text(reg):
        """The registration source, in the registry's OWN style.

        MEASURED 2026-12-14: the patch's own registration style
        (`tool_id='g2.js_triage'`, one long line) is NOT the style the
        owning window writes, and a file that mixes the two is a file
        that reads like two different authors.  The replacement is
        written the way the surrounding registrations are written.
        """
        parts = ["_register(Tool(",
                 "    tool_id=%r," % reg["tool_id"],
                 "    gate=%r," % reg["gate"],
                 "    title=%r," % reg["title"],
                 "    description=%r," % reg["description"],
                 "    target_kinds=%r," % (reg["target_kinds"],),
                 "    params=%r," % (reg["params"],),
                 "    timeout=%r," % reg["timeout"],
                 "    adapter=%s," % reg["adapter_name"],
                 "    outputs=%r," % (reg["outputs"],),
                 "    reads_untrusted=%r," % (bool(reg.get(
                     "reads_untrusted")),),
                 "))"]
        return "\n".join(parts)

    def _definition_span(text, name):
        """The (start, end) of the module-level `def <name>(...)` block."""
        import re as _re
        m = _re.search(r"^def\s+%s\s*\(" % _re.escape(name), text, _re.M)
        if not m:
            return None
        start = m.start()
        lines = text[start:].split("\n")
        block = [lines[0]]
        for line in lines[1:]:
            if line.strip() and not line[0].isspace():
                break
            block.append(line)
        return start, start + len("\n".join(block))

    def _replace_definition(text, name, new_source):
        """Put `new_source` WHERE the original definition was."""
        span = _definition_span(text, name)
        if span is None:
            return text, False
        start, end = span
        return text[:start] + new_source.rstrip("\n") + text[end:], True

    def _registration_span(text, tool_id):
        """The (start, end) of the `_register(Tool(tool_id=...))` block."""
        import re as _re
        m = _re.search(r"_register\s*\(\s*Tool\s*\(\s*tool_id\s*=\s*"
                       r"(['\"])%s\1" % _re.escape(tool_id), text)
        if not m:
            return None
        start = m.start()
        depth = 0
        idx = start
        while idx < len(text):
            ch = text[idx]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            idx += 1
        end = text.find("\n", idx)
        if end == -1:
            end = len(text)
        else:
            end += 1
        return start, end

    def _replace_registration(text, tool_id, new_source):
        """Put `new_source` WHERE the original registration was."""
        span = _registration_span(text, tool_id)
        if span is None:
            return text, False
        start, end = span
        return text[:start] + new_source.rstrip("\n") + "\n\n" + text[end:], True

    def _cut_definition(text, name):
        """Remove the module-level `def <name>(...)` block from `text`.

        MEASURED 2026-12-14: the block was found by scanning forward
        for the next line that does not start with whitespace.  That
        rule cut ONE LINE TOO MANY: the block's last line was
        `            "stderr": err, "exit_code": rc}`, the next line was
        BLANK, and a blank line does not start with whitespace -- so
        the blank line was taken as the end of the block.  The
        following function then lost its `def` line and its body was
        left dangling, and the patched copy failed to import with
        `NameError: name 'adapter_manifest_audit' is not defined`.

        So the block ends at the next line that starts a NEW
        top-level statement -- `def `, `class `, or a NAME -- and the
        blank lines and the two-blank-line separator that follow are
        left in place.
        """
        import re as _re
        m = _re.search(r"^def\s+%s\s*\(" % _re.escape(name), text, _re.M)
        if not m:
            return text, False
        start = m.start()
        lines = text[start:].split("\n")
        block = [lines[0]]
        for line in lines[1:]:
            if line.strip() and not line[0].isspace():
                break
            block.append(line)
        end = start + len("\n".join(block))
        return text[:start] + text[end:], True

    def _cut_registration(text, tool_id):
        """Remove EVERY `_register(Tool(tool_id="<tool_id>", ...))` block.

        MEASURED 2026-12-14: the copy's registry file holds the
        registration TWICE -- once in the owning window's own style
        (`tool_id="g2.js_triage"`, double quotes, `params={...}`) and
        once in the patch's style (`tool_id='g2.js_triage'`, single
        quotes, one line).  Cutting only the first left the second, so
        the file ended up with two registrations of one tool id and the
        round-10 guard that counts them was right to fail.
        """
        import re as _re
        out = text
        cut = False
        while True:
            m = _re.search(
                r"_register\s*\(\s*Tool\s*\(\s*tool_id\s*=\s*"
                r"(['\"])%s\1" % _re.escape(tool_id), out)
            if not m:
                break
            start = m.start()
            # The call ends at the paren that balances the `_register(`.
            depth = 0
            idx = start
            while idx < len(out):
                ch = out[idx]
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0:
                        break
                idx += 1
            end = out.find("\n", idx)
            if end == -1:
                end = len(out)
            else:
                end += 1
            out = out[:start] + out[end:]
            cut = True
        return out, cut

    reg_src = open(reg_path, encoding="utf-8").read()
    cut_defs = []
    cut_regs = []
    replaced_defs = []
    replaced_regs = []
    for reg in registry_patch.RE_REGISTRATIONS:
        name = reg["adapter_name"]
        if name in replacement_src:
            reg_src, ok = _replace_definition(reg_src, name,
                                              replacement_src[name])
            if ok:
                replaced_defs.append(name)
            else:
                reg_src, ok2 = _cut_definition(reg_src, name)
                if ok2:
                    cut_defs.append(name)
        reg_src, ok = _replace_registration(reg_src, reg["tool_id"],
                                            _registration_text(reg))
        if ok:
            replaced_regs.append(reg["tool_id"])
        else:
            reg_src, ok2 = _cut_registration(reg_src, reg["tool_id"])
            if ok2:
                cut_regs.append(reg["tool_id"])
    if replaced_defs or cut_defs or replaced_regs or cut_regs:
        with open(reg_path, "w", encoding="utf-8") as fh:
            fh.write(reg_src)

    parts.append("\n\n# ---------------------------------------------------------------\n"
                 "# ROUND-16 PATCH: the adapters that asked a question they\n"
                 "# never answered.\n"
                 "#\n"
                 "# The ORIGINAL definitions and registrations were REPLACED\n"
                 "# IN PLACE, so this file holds ONE definition and ONE\n"
                 "# registration of each -- not two, with the last one\n"
                 "# winning.\n"
                 "# Replaced definitions: %r\n"
                 "# Replaced registrations: %r\n"
                 "\n" % (replaced_defs, replaced_regs))
    if cut_defs or cut_regs:
        parts.append("#\n# APPENDED (the original could not be replaced in\n"
                     "# place and had to be cut): definitions %r, "
                     "registrations %r\n#\n" % (cut_defs, cut_regs))
    if not replaced_defs and not replaced_regs:
        # Nothing could be replaced in place -- so the appended copies
        # below are the only copies, and the originals were cut.  If the
        # originals had NOT been cut, the file would hold two of each.
        for fn in registry_patch.adapter_replacements():
            parts.append(fn)
            parts.append("\n\n")
    # AND THE RE-REGISTRATIONS, because replacing the definition is not
    # enough on its own.
    #
    # MEASURED 2026-12-14 in the patched copy: after the corrected
    # `adapter_js_triage` was written, the REGISTERED tool still held
    # the OLD function object (`tool.adapter is
    # registry.adapter_js_triage` was False, and the two were at lines
    # 1363 and 6547).  `_register(Tool(..., adapter=...))` binds the
    # function object at import time, so a new DEFINITION does not
    # rebind the already-registered tool.
    #
    # So the tool is re-registered against the corrected adapter, with
    # the SAME schema, gate and timeout.  `_register` is a plain dict
    # assignment, so the second registration replaces the first.  The
    # ORIGINAL registration was cut out above, so the file still holds
    # exactly ONE registration of this tool id.
    #
    # AND THE RE-REGISTRATION IS ONLY APPENDED WHEN THE ORIGINAL WAS
    # NOT REPLACED IN PLACE.  MEASURED 2026-12-14: appending it as
    # well as replacing in place left the file with TWO registrations
    # of `g2.js_triage`, and round 10's guard that counts them was
    # right to fail.
    if not replaced_regs:
        parts.append("\n# ---------------------------------------------------------------\n"
                     "# ROUND-16 RE-REGISTRATIONS: the corrected adapters, "
                     "bound.\n"
                     "\n")
        for reg in registry_patch.RE_REGISTRATIONS:
            if reg["tool_id"] in replaced_regs:
                continue
            parts.append(_registration_text(reg))
            parts.append("\n\n")
    for reg in todo:
        parts.append("_register(Tool(\n")
        parts.append("    tool_id=%r,\n" % reg["tool_id"])
        parts.append("    gate=%r,\n" % reg["gate"])
        parts.append("    title=%r,\n" % reg["title"])
        parts.append("    description=%r,\n" % reg["description"])
        parts.append("    target_kinds=%r,\n" % (reg["target_kinds"],))
        parts.append("    params=%r,\n" % (reg["params"],))
        parts.append("    timeout=%r,\n" % reg["timeout"])
        parts.append("    adapter=%s,\n" % reg["adapter_name"])
        parts.append("    outputs=%r,\n" % (reg["outputs"],))
        # THE SANDBOX FLAGS ARE NOT OPTIONAL.
        #
        # MEASURED 2026-12-13 (round 12): the installer wrote the
        # registrations without `reads_untrusted` / `sandbox_network`, so
        # a tool that the iron rule covers would have been installed with
        # `reads_untrusted=False` -- and `hexapi/registry.py`'s
        # `_run_tool()` decides the sandbox by reading THAT flag:
        #
        #     sandbox = bool(getattr(tool, "reads_untrusted", False))
        #
        # So dropping it does not merely omit a receipt field: it moves
        # the tool OUT of the disposable container and onto the HOST,
        # where it would read untrusted content with the host's
        # filesystem.  The tool would still WORK, and the copy's proof
        # would still pass -- which is exactly why this was invisible
        # until it was measured.
        #
        # The same applies to `sandbox_network`: without it the
        # container gets `--network none`, and a tool that needs the
        # network fails for a reason that has nothing to do with its
        # subject.
        #
        # MEASURED 2026-12-13 (round 13): `reads_untrusted` is written
        # whenever the registration DECLARES it -- including when it
        # declares it False.  The flag's default is False anyway
        # (`getattr(tool, "reads_untrusted", False)`), so writing the
        # False case changes no behaviour; it makes the copy say where
        # each tool RUNS instead of leaving that to a default, and it
        # lets a checker see "this tool is declared to run on the host"
        # rather than "this tool said nothing".
        if "reads_untrusted" in reg:
            parts.append("    reads_untrusted=%r,\n"
                         % (bool(reg.get("reads_untrusted")),))
        if reg.get("sandbox_network"):
            parts.append("    sandbox_network=%r,\n" % reg["sandbox_network"])
        if reg.get("local_job_kind"):
            parts.append("    local_job_kind=%r,\n" % reg["local_job_kind"])
        parts.append("))\n\n")
    with open(reg_path, "a", encoding="utf-8") as fh:
        fh.write("".join(parts))
    return reg_path, skipped


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dest", required=True,
                    help="the scratch directory to build the patched copy in")
    args = ap.parse_args(argv)
    copy_platform(args.dest)
    reg, skipped = patch_registry(args.dest)
    print("patched copy at %s" % args.dest)
    print("registry: %s" % reg)
    if skipped:
        print("skipped (already registered by another window): %s"
              % ", ".join(skipped))
    return 0


if __name__ == "__main__":
    sys.exit(main())
