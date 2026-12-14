#!/usr/bin/env python3
"""A newly registered tool must ACTUALLY RUN, end to end, in the browser.

This is the proof the catalogue audit's claim rests on.  The audit says
"this catalogue entry has no server adapter, and here is why"; the claim
that the adapter WOULD work is only worth anything if it is executed.

So this module:

  1. builds a COPY of the platform with the round-7 registry patch
     applied (workbench/apply_registry_patch.py) -- the shared tree is
     never mutated;
  2. starts the platform API, the JOB WORKER and the workbench from that
     copy, on private ports and a temp database;
  3. drives a REAL BROWSER at the workbench: creates a case through the
     real modal, picks the NEWLY REGISTERED tool in the real tool graph,
     submits a real job, and waits for the worker to run it;
  4. asserts the job reached a TERMINAL state and that the job's result
     carries the tool's OWN OUTPUT -- the recovered source file, for the
     source-map tool, which is a thing no amount of a "queued" receipt
     could prove.

The proof runs against the COPY, so the shared tree is untouched.  The
MUTATION control is in the same module: `wb.catalog.endtoend.mutation`
disables the new adapter and the same assertions must FAIL.

Why the worker is needed: the workbench's own harness starts no worker,
so a submitted job stays `queued` forever.  "Queued" is a receipt that
a row exists -- it is not proof that anything RAN.  This module starts
the worker, because the claim under test is precisely that the tool
executes.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))       # tests/cases/
BASE = os.path.dirname(os.path.dirname(HERE))           # platform-improve/

if HERE not in sys.path:
    sys.path.insert(0, HERE)
from _common import _install_own_token, _uninstall_own_token   # noqa: E402

# The tool this module proves.  It is one of the ten the round-7 patch
# registers, and it is chosen because its output is CHECKABLE: the tool
# writes the recovered source file into the job's artifact directory, so
# the test can assert that a specific FILE with specific CONTENT exists.
# A tool whose only output is its exit code could be satisfied by a tool
# that did nothing and exited 0.
PROBE_TOOL = "g3.js_sourcemap"
PROBE_FILE = "bundle.js"
PROBE_SOURCE = "src/app.ts"
PROBE_CONTENT = "export const recovered = 'the source map was read';"

_C = {}


def _free_port():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _wait_http(url, timeout=25):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=4) as r:
                if r.status < 500:
                    return True
        except Exception:
            time.sleep(0.4)
    return False


def _build_copy(mutate=None):
    """A patched copy of the platform, in a scratch directory.

    `mutate` is the name of a MUTATION CONTROL.  It is applied to the
    COPY only -- never to the shared tree, which is why this module can
    afford to prove that the guard fails when the thing it guards is
    broken.
    """
    tmp = tempfile.mkdtemp(prefix="wb-catalog-e2e-")
    dest = os.path.join(tmp, "platform")
    r = subprocess.run(
        [sys.executable, os.path.join(BASE, "workbench",
                                      "apply_registry_patch.py"),
         "--dest", dest],
        capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise RuntimeError("the patched copy could not be built: %s"
                           % (r.stdout + r.stderr)[-500:])
    if mutate:
        _apply_mutation(dest, mutate)
    return tmp, dest


# ----------------------------------------------------------- mutations

def _apply_mutation(dest, which):
    """Break the copy in a way that MUST make the guard fail.

    Two mutations, both of which a broken registry would really look
    like:

      `unregister`  -- the new tool is never registered, so the tool
                       graph does not offer it at all.  This is the
                       mutation that matters for the CLAIM "a newly
                       registered entry actually executes": if the entry
                       is not registered, there is nothing to execute,
                       and the guard must say so.

      `no-extract`  -- the adapter is registered but runs the tool
                       WITHOUT `--extract`, so the tool still exits 0
                       and the job still SUCCEEDS -- and yet the
                       recovered source is NOT in the artifacts.  This
                       is the mutation that matters for the claim "the
                       tool's OWN OUTPUT is in the artifacts": a tool
                       that exits 0 having done nothing must not pass.

    The second mutation is the interesting one.  A guard that only
    checked the job's exit code would stay green under it.
    """
    reg = os.path.join(dest, "hexapi", "registry.py")
    with open(reg, encoding="utf-8") as fh:
        text = fh.read()

    if which == "unregister":
        # Drop the g3.js_sourcemap registration AND its adapter, so the
        # copy is exactly the platform as it was before round 7.
        #
        # The block boundaries are found with the AST, not by guessing at
        # the text: a guess that leaves a dangling `_register(Tool(`
        # turns the mutation into a syntax error, and a mutation that
        # breaks the file it is mutating proves nothing.
        import ast
        src = open(reg, encoding="utf-8").read()
        tree = ast.parse(src)
        kill_lines = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and \
                    node.name == "adapter_js_sourcemap":
                kill_lines.update(range(node.lineno,
                                       (node.end_lineno or node.lineno) + 1))
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                    and node.func.id == "_register" and node.args:
                inner = node.args[0]
                kw = {k.arg: k.value for k in getattr(inner, "keywords", [])}
                tid = kw.get("tool_id")
                if isinstance(tid, ast.Constant) and \
                        tid.value == "g3.js_sourcemap":
                    kill_lines.update(range(node.lineno,
                                           (node.end_lineno or node.lineno) + 1))

        if not kill_lines:
            raise RuntimeError("the mutation target was not found in %s" % reg)
        out = [l for i, l in enumerate(src.splitlines(True), start=1)
               if i not in kill_lines]
        with open(reg, "w", encoding="utf-8") as fh:
            fh.write("".join(out))
        # The result must still PARSE, or the mutation is not a mutation
        # but a breakage.
        ast.parse(open(reg, encoding="utf-8").read())
        return

    if which == "no-extract":
        # Rewrite the adapter so the tool runs WITHOUT --extract: it
        # exits 0 and prints its report, but writes no recovered source.
        #
        # The whole function is replaced, not a fragment of it: a
        # mutation that leaves the file syntactically broken is not a
        # mutation, it is a breakage, and it proves nothing about the
        # guard.
        import ast
        src = open(reg, encoding="utf-8").read()
        tree = ast.parse(src)
        span = None
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and \
                    node.name == "adapter_js_sourcemap":
                span = (node.lineno, node.end_lineno or node.lineno)
        if span is None:
            raise RuntimeError("the mutation target was not found in %s" % reg)
        replacement = (
            'def adapter_js_sourcemap(tool, params, target, outdir):\n'
            '    """MUTATION: the tool runs, but --extract is NOT passed, so\n'
            '    no recovered source is written.  The job still SUCCEEDS and\n'
            '    the tool still exits 0."""\n'
            '    argv = ["python3", _py("js_sourcemap.py"), target["path"]]\n'
            '    rc, out, err = _run_tool(argv, outdir, tool.timeout)\n'
            '    return {"summary": "js_sourcemap exit=%d" % rc, "stdout": out,\n'
            '            "stderr": err, "exit_code": rc}\n')
        lines = src.splitlines(True)
        new = lines[:span[0] - 1] + [replacement] + lines[span[1]:]
        text = "".join(new)
        ast.parse(text)
        with open(reg, "w", encoding="utf-8") as fh:
            fh.write(text)
        return

    if which == "router-blind":
        # The router's PARAMETER is dropped, so it always prints the
        # whole table instead of routing the one job it was given.
        #
        # The job still SUCCEEDS and the tool still exits 0 -- the
        # table is printed and the table is a perfectly valid answer.
        # A guard that only checked "the job succeeded" would stay
        # green; the guard has to read the ROUTE to see the difference.
        import ast
        src = open(reg, encoding="utf-8").read()
        tree = ast.parse(src)
        span = None
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and \
                    node.name == "adapter_g6_local_model_router":
                span = (node.lineno, node.end_lineno or node.lineno)
        if span is None:
            raise RuntimeError("the mutation target was not found in %s" % reg)
        replacement = (
            'def adapter_g6_local_model_router(tool, params, target, outdir):\n'
            '    """MUTATION: the `job` parameter is DROPPED, so the router\n'
            '    always prints the whole table.  The job still SUCCEEDS and\n'
            '    the tool still exits 0."""\n'
            '    argv = ["python3", _py("g6_local_model_router.py"),\n'
            '            "--table"]\n'
            '    rc, out, err = _run_tool(argv, outdir, tool.timeout)\n'
            '    return {"summary": "g6_local_model_router exit=%d" % rc,\n'
            '            "stdout": out, "stderr": err, "exit_code": rc,\n'
            '            "verdict": "table", "route": "table"}\n')
        lines = src.splitlines(True)
        new = lines[:span[0] - 1] + [replacement] + lines[span[1]:]
        text = "".join(new)
        ast.parse(text)
        with open(reg, "w", encoding="utf-8") as fh:
            fh.write(text)
        return

    raise RuntimeError("unknown mutation: %r" % which)


def _make_probe_target(directory):
    """A JS bundle with a source map that carries original source.

    The bundle is deliberately trivial.  What the test needs is a bundle
    whose source map RECOVERS a file whose content it can then look for
    in the job's artifacts -- a real assertion about the tool's output,
    not about its exit code.
    """
    os.makedirs(directory, exist_ok=True)
    bundle = os.path.join(directory, PROBE_FILE)
    with open(bundle, "w", encoding="utf-8") as fh:
        fh.write("export const x=1;\n//# sourceMappingURL=bundle.js.map\n")
    with open(os.path.join(directory, "bundle.js.map"), "w",
              encoding="utf-8") as fh:
        json.dump({"version": 3, "file": PROBE_FILE,
                   "sources": [PROBE_SOURCE],
                   "sourcesContent": [PROBE_CONTENT],
                   "mappings": "AAAA"}, fh)
    return bundle


class _Rig:
    """API + worker + workbench, all from the patched copy."""

    def __init__(self, platform_root):
        self.root = platform_root
        self.port_api = _free_port()
        self.port_wb = _free_port()
        self.tmp = tempfile.mkdtemp(prefix="wb-catalog-e2e-db-")
        self.db = os.path.join(self.tmp, "hex.db")
        self.artifacts = os.path.join(self.tmp, "artifacts")
        os.makedirs(self.artifacts, exist_ok=True)
        # The API requires a token (round 9); this rig gives it its OWN
        # token file so it never touches the live API's token.
        self.token_file = os.path.join(self.tmp, "api-token")
        self.api = self.wb = self.worker = None

    def start(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = self.root
        self.api = subprocess.Popen(
            [sys.executable, os.path.join(self.root, "platform-api.py"),
             "--port", str(self.port_api), "--db", self.db,
             "--artifacts", self.artifacts,
             "--auth-token-file", self.token_file],
            cwd=self.root, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if not _wait_http("http://127.0.0.1:%d/api/health" % self.port_api):
            raise RuntimeError("the patched API did not come up")
        # The direct probes in this module talk to THIS rig's API, so
        # the opener is scoped to this port alone.
        _install_own_token(self.token_file, self.port_api)

        # The worker is the point: without it a job stays `queued`, and a
        # queued job proves nothing about whether the tool RAN.
        self.worker = subprocess.Popen(
            [sys.executable, "-m", "hexapi.worker",
             "--db", self.db, "--artifacts", self.artifacts, "--poll", "0.5"],
            cwd=self.root, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

        self.wb = subprocess.Popen(
            [sys.executable, os.path.join(BASE, "workbench", "serve.py"),
             "--port", str(self.port_wb),
             "--api", "http://127.0.0.1:%d" % self.port_api,
             "--platform-root", self.root,
             # The proxy injects the API's token server-side, so the
             # browser never sees it.
             "--api-token-file", self.token_file],
            cwd=os.path.join(BASE, "workbench"), env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if not _wait_http("http://127.0.0.1:%d/healthz" % self.port_wb):
            raise RuntimeError("the workbench did not come up")
        self.url = "http://127.0.0.1:%d/" % self.port_wb

    def stop(self):
        _uninstall_own_token()
        for p in (self.wb, self.worker, self.api):
            if p:
                try:
                    p.terminate()
                    p.wait(timeout=5)
                except Exception:
                    try:
                        p.kill()
                    except Exception:
                        pass
        # The scratch directory holds the temp database and the artifact
        # tree.  MEASURED 2026-12-11: 30 of these had piled up under
        # /tmp because the rig never cleaned up after itself.
        try:
            shutil.rmtree(self.tmp, ignore_errors=True)
        except Exception:
            pass


def _run(browser_url, bundle, api_port, artifact_root):
    """Drive the browser and return (ok, name, detail) lines."""
    from playwright.sync_api import sync_playwright

    lines = []

    def ok(name, cond, detail=""):
        lines.append((bool(cond), name, detail))

    try:
        _drive(browser_url, bundle, api_port, artifact_root, ok)
    except Exception as ex:
        # A browser step that cannot even be ATTEMPTED is a failure, not
        # an error: under the `unregister` mutation the tool's card does
        # not exist, so the Run dialog never opens, and the guard must
        # report that as a failure rather than blowing up.
        lines.append((False, "the browser run was ABORTED",
                      "%s: %s" % (type(ex).__name__, ex)))
    return lines


def _drive(browser_url, bundle, api_port, artifact_root, ok):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_context().new_page()
        page.goto(browser_url, wait_until="domcontentloaded")
        page.wait_for_selector("html[data-hex-ready='1']", timeout=45000)
        page.wait_for_timeout(1500)

        # ---- the tool graph must OFFER the newly registered tool.
        page.click('.nav-item[data-section="05"]')
        page.wait_for_timeout(1200)
        offered = page.evaluate(
            """() => [...document.querySelectorAll('#view .tool-card')]
                .map(c => (c.querySelector('.tc-title') || {}).textContent || '')""")
        ids = page.evaluate(
            """() => [...document.querySelectorAll('#view .tool-card')]
                .map(c => ((c.querySelector('.tc-meta') || {}).textContent || '')
                    .split(' · ')[0])""")
        ok("the newly registered tool appears in the tool graph",
           PROBE_TOOL in ids,
           "the graph offers %d tool(s); %s is %s"
           % (len(ids), PROBE_TOOL,
              "present" if PROBE_TOOL in ids else "ABSENT"))

        # ---- create a case with the probe bundle as its target.
        page.click('.nav-item[data-section="02"]')
        page.wait_for_timeout(600)
        page.click('button:has-text("New case")')
        page.wait_for_selector("#nc-title", timeout=10000)
        page.fill("#nc-title", "wb-catalog-e2e")
        page.fill("#nc-target", bundle)
        page.click("#nc-create")
        page.wait_for_timeout(1500)
        case_id = page.evaluate("() => window.__hex.S.caseId")
        ok("a case was created with the probe bundle as its target",
           bool(case_id), "case id: %s" % case_id)

        # ---- pick the new tool and submit the job through the real UI.
        page.click('.nav-item[data-section="05"]')
        page.wait_for_timeout(900)
        card = page.evaluate(
            """(tid) => {
                const cards = [...document.querySelectorAll('#view .tool-card')];
                const c = cards.find(x => ((x.querySelector('.tc-meta')||{}).textContent||'')
                                         .split(' · ')[0] === tid);
                if (!c) return null;
                const btn = [...c.querySelectorAll('button')].find(b => b.textContent.trim() === 'Run');
                if (!btn) return null;
                btn.click();
                return true;
            }""", PROBE_TOOL)
        ok("the tool's Run button opens the runner", card is True,
           "the runner %s" % ("opened" if card else "did not open"))

        page.wait_for_selector("#m_run", timeout=10000)
        # The runner's case select must already point at the new case.
        sel = page.evaluate(
            """() => { const s = document.querySelector('.modal select');
                return s ? s.value : ''; }""")
        if not sel:
            page.evaluate(
                """() => { const s = document.querySelector('.modal select');
                    if (s) { s.selectedIndex = 0; s.dispatchEvent(new Event('change')); } }""")
        page.click("#m_run")
        page.wait_for_timeout(2500)

        banner = page.evaluate(
            """() => { const b = document.querySelector('.modal .banner');
                return b ? b.innerText : ''; }""")
        ok("the job was accepted by the server",
           "Queued" in banner or "Idempotent" in banner,
           "the runner said: %r" % banner.replace("\n", " | ")[:160])

        # ---- the WORKER must run it to a terminal state.
        job = {}
        deadline = time.time() + 90
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(
                        "http://127.0.0.1:%d/api/jobs?case_id=%s"
                        % (api_port, case_id), timeout=6) as r:
                    jobs = json.loads(r.read().decode()).get("jobs", [])
            except Exception:
                jobs = []
            if jobs:
                job = jobs[0]
                if job.get("state") in ("succeeded", "failed", "cancelled"):
                    break
            time.sleep(1.5)
        ok("the worker ran the job to a terminal state",
           job.get("state") in ("succeeded", "failed"),
           "the job state is %r" % job.get("state"))
        ok("the job SUCCEEDED", job.get("state") == "succeeded",
           "the job state is %r; the error is %r"
           % (job.get("state"), job.get("error")))

        # ---- and the tool's OWN OUTPUT must exist on disk.
        found = None
        for root, _dirs, files in os.walk(artifact_root):
            for f in files:
                p = os.path.join(root, f)
                try:
                    with open(p, encoding="utf-8", errors="replace") as fh:
                        text = fh.read()
                except Exception:
                    continue
                if PROBE_CONTENT in text:
                    found = os.path.relpath(p, artifact_root)
                    break
            if found:
                break
        ok("the recovered ORIGINAL SOURCE is in the job's artifacts",
           bool(found),
           "the artifact containing %r is %r" % (PROBE_CONTENT, found or "ABSENT"))

        # ---- the job's result must carry the tool's exit code, so the
        # receipt is about the RUN and not about the queue.
        result = job.get("result") or {}
        ok("the job's result carries the tool's own exit code",
           result.get("tool_id") == PROBE_TOOL
           and result.get("exit_code") == 0,
           "the result says tool_id=%r exit_code=%r"
           % (result.get("tool_id"), result.get("exit_code")))

        # ---- THE SECOND PROBE: a tool with NO target and a PARAMETER.
        # The source-map probe proves a tool that reads a file.  The
        # router is the opposite shape -- a pure decision table that
        # takes NO target and takes a PARAMETER (`job`), and whose
        # answer is a ROUTE rather than an artefact.  Proving only the
        # first shape would leave the second untested, and the second
        # is the one whose parameter plumbing can be wrong.
        router_id = "g6.local_model_router"
        router_ids = page.evaluate(
            """() => [...document.querySelectorAll('#view .tool-card')]
                .map(c => ((c.querySelector('.tc-meta') || {}).textContent || '')
                    .split(' · ')[0])""")
        ok("the router appears in the tool graph",
           router_id in router_ids,
           "the graph offers %d tool(s); %s is %s"
           % (len(router_ids), router_id,
              "present" if router_id in router_ids else "ABSENT"))

        # Submit it through the API with its parameter.  The parameter
        # is what makes this a different shape: without it the router
        # would just print the table and prove nothing about plumbing.
        router_job = {}
        req_id = "w10-router-e2e-%d" % int(time.time())
        try:
            payload = json.dumps({
                "request_id": req_id,
                "case_id": case_id,
                "tool_id": router_id,
                "params": {"job": "finding_holds"},
                "actor": "e2e",
            }).encode("utf-8")
            rq = urllib.request.Request(
                "http://127.0.0.1:%d/api/jobs" % api_port,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST")
            with urllib.request.urlopen(rq, timeout=15) as r:
                router_job = (json.loads(r.read().decode()) or {}).get("job") or {}
        except Exception as ex:
            router_job = {"error": "%s: %s" % (type(ex).__name__, ex)}
        ok("the router job was accepted by the server",
           bool(router_job.get("id")),
           "the server said: %r" % (router_job.get("error")
                                    or router_job.get("state")))

        deadline = time.time() + 90
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(
                        "http://127.0.0.1:%d/api/jobs/%s"
                        % (api_port, router_job.get("id")), timeout=6) as r:
                    body = json.loads(r.read().decode())
                    router_job = body.get("job") or {}
            except Exception:
                pass
            if router_job.get("state") in ("succeeded", "failed", "cancelled"):
                break
            time.sleep(1.5)
        ok("the router job SUCCEEDED",
           router_job.get("state") == "succeeded",
           "the job state is %r; the error is %r"
           % (router_job.get("state"), router_job.get("error")))

        # The router's ANSWER must be the route, and the route for an
        # ADJUDICATION job must be "tool" -- the whole point of the
        # router.  A router that routed an adjudication to a model
        # would exit 0 and look perfectly healthy, so the VALUE has to
        # be checked, not just the exit code.
        #
        # The job's result carries the SUMMARY and the PARAMS; the full
        # stdout is in the artifact tree.  Both are checked: the summary
        # for the route, and the artifact for the word "adjudication",
        # which is the router's own reason for refusing to route it.
        rresult = router_job.get("result") or {}
        router_stdout = ""
        for root, _dirs, files in os.walk(artifact_root):
            for f in files:
                if f != "stdout.txt":
                    continue
                try:
                    with open(os.path.join(root, f), encoding="utf-8",
                              errors="replace") as fh:
                        text = fh.read()
                except Exception:
                    continue
                if "->" in text:
                    router_stdout = text
                    break
            if router_stdout:
                break
        ok("the router's answer is the ROUTE for the job it was given",
           "route=tool" in (rresult.get("summary") or "")
           and "adjudication" in router_stdout,
           "the summary was %r; the stdout was %r"
           % (rresult.get("summary"), router_stdout[:200]))
        # And the PARAMETER must have travelled: a router that ignored
        # its `job` parameter would print the whole table and still
        # exit 0.
        ok("the router received the job it was given",
           (rresult.get("params") or {}).get("job") == "finding_holds",
           "the job's params were %r" % (rresult.get("params"),))

        browser.close()
    return True


# --------------------------------------------------------------- the item

def _report(subset):
    lines = ["%s: %s" % ("PASS" if ok else "FAIL", name) for ok, name, _ in subset]
    for ok, name, detail in subset:
        lines.append("  %s" % detail)
    passed = sum(1 for ok, _, _ in subset if ok)
    lines.append("RESULT %d/%d passed" % (passed, len(subset)))
    return passed == len(subset) and bool(subset), "\n".join(lines)


def _filter(needle):
    return [l for l in _results() if needle.lower() in l[1].lower()]


def _results():
    if "lines" not in _C:
        _C["lines"] = _run_all()
    return _C["lines"]


def _run_all(mutate=None):
    tmp = None
    rig = None
    try:
        tmp, platform_root = _build_copy(mutate)
        rig = _Rig(platform_root)
        rig.start()
        target_dir = os.path.join(rig.tmp, "probe")
        bundle = _make_probe_target(target_dir)
        return _run(rig.url, bundle, rig.port_api, rig.artifacts)
    except Exception as ex:
        import traceback
        return [(False, "the rig could not be built",
                 "%s: %s\n%s" % (type(ex).__name__, ex, traceback.format_exc()))]
    finally:
        if rig:
            rig.stop()
        if tmp and os.path.isdir(tmp):
            shutil.rmtree(tmp, ignore_errors=True)


def register(item):
    item("wb.catalog.endtoend", "Hex workbench",
         "a NEWLY REGISTERED tool actually executes: the case is created in "
         "the browser, the job is submitted through the real tool graph, the "
         "worker runs it, and the tool's OWN OUTPUT is in the job's "
         "artifacts -- a queued receipt is not proof that anything ran",
         lambda: _report(_filter("appears in the tool graph")
                         + _filter("case was created")
                         + _filter("Run button opens the runner")
                         + _filter("job was accepted by the server")
                         + _filter("worker ran the job")
                         + _filter("job SUCCEEDED")
                         + _filter("ORIGINAL SOURCE is in the job's artifacts")
                         + _filter("carries the tool's own exit code")
                         + _filter("router appears in the tool graph")
                         + _filter("router job was accepted")
                         + _filter("router job SUCCEEDED")
                         + _filter("router's answer is the ROUTE")
                         + _filter("router received the job")))

    # ---- the MUTATION CONTROL.
    # A guard nobody has seen fail is not a guard.  Under `unregister`
    # the tool is gone and the graph must not offer it; under
    # `no-extract` the tool runs, exits 0 and the job SUCCEEDS, yet the
    # recovered source is absent -- so a guard that only watched the
    # exit code would stay green, and this control proves it does not.
    def _mutation_control():
        results = []
        for mutate, expect in (("unregister", "the graph does not offer it"),
                               ("no-extract", "the artifacts are empty"),
                               ("router-blind",
                                "the router's route is not the answer")):
            lines = _run_all(mutate=mutate)
            failed = [n for ok, n, _ in lines if not ok]
            results.append((bool(failed), mutate, failed, lines))
        passed = sum(1 for ok, _, _, _ in results if ok)
        out = []
        for ok, mutate, failed, lines in results:
            out.append("MUTATION %s: %s" % (mutate,
                                             "FAILED as expected" if ok
                                             else "DID NOT FAIL"))
            for o, n, d in lines:
                out.append("  %s %s" % ("PASS" if o else "FAIL", n))
                out.append("      %s" % (d or "")[:200])
        out.append("RESULT %d/%d mutations failed as expected"
                   % (passed, len(results)))
        return passed == len(results), "\n".join(out)

    item("wb.catalog.endtoend.mutation", "Hex workbench",
         "the end-to-end registration guard can actually FAIL: with the new "
         "tool unregistered the graph must not offer it, and with the "
         "adapter's --extract removed the job still succeeds but the "
         "recovered source is missing -- an exit-code-only guard would stay "
         "green under that second one",
         _mutation_control)
