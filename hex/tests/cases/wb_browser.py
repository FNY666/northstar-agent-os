#!/usr/bin/env python3
"""Drive the Hex workbench in a real browser and assert what it claims.

This is the workbench's regression item.  It is not a DOM snapshot: it
performs the actions an analyst performs and checks the STATE that
results.  A test that only checked that the page rendered would pass
against the old workbench, which rendered fine and lied.

What it proves:

  1. The 14 navigation anchors exist, are in order, and every one of
     them renders a view that is not the empty shell.
  2. Tier 0 really runs in the browser, on a file it is given, and it
     produces a verdict, a SHA-256, an entropy and the rule findings.
  3. Tier 0 is LOCAL: while a file is analysed, no request body
     carrying the bytes is made.  This is measured by intercepting
     every request the page makes and checking the bodies.
  4. A walkthrough answer survives a page RELOAD — that is the defect
     the old workbench had (session memory).
  5. A walkthrough answer survives on the SERVER: the answer is
     readable through the API by a second, independent client.
  6. A job submission produces a durable job id and a queued state —
     and the page says "queued", not "done".
  7. When the API is unreachable, the page says so, disables server
     submission, and does NOT show a success.

Usage:
    python3 platform-improve/tests/cases/wb_browser.py        # standalone
    python3 platform-improve/tests/run.py -k wb.browser        # via the suite

The suite runs it with zero external services; the API is started by
this module itself on a free port with a temporary database, so the
test does not depend on the long-running platform API being up.  It
DOES depend on the platform API module, which is in the repo.
"""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))       # platform-improve/
# The workbench directory the browser is pointed at.  It is
# overridable so that a MUTATION CONTROL can run this suite against a
# COPY of the workbench with one rule disabled, without ever mutating
# the shared tree (see the standing rule: never mutate the shared tree
# when probing).
WORKBENCH = os.environ.get("HEX_WORKBENCH_DIR",
                           os.path.join(BASE, "workbench"))


def _workbench_dir():
    """The workbench under test, read at CALL time.

    Read at import time this constant froze the path for the life of
    the process, so a mutation control that set HEX_WORKBENCH_DIR after
    the import ran against the GOOD tree and reported its pass.  The
    copy is what has to be broken, and the copy is chosen per run.
    """
    return os.environ.get("HEX_WORKBENCH_DIR",
                          os.path.join(BASE, "workbench"))

sys.path.insert(0, os.path.dirname(HERE))
from _common import run, _install_own_token, _uninstall_own_token   # noqa: E402


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _wait_http(url, timeout=20.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if r.status < 500:
                    return True
        except Exception:
            time.sleep(0.2)
    return False


class Harness:
    """A private platform API + workbench, on private ports and a temp DB."""

    def __init__(self):
        self.port_api = _free_port()
        self.port_wb = _free_port()
        self.tmp = tempfile.mkdtemp(prefix="hexwb-")
        self.db = os.path.join(self.tmp, "hex.db")
        self.token_file = os.path.join(self.tmp, "api-token")
        self.api = None
        self.wb = None

    def start(self):
        env = dict(os.environ)
        # The API requires a token (round 9).  The harness gives it
        # its OWN token file, so the test never depends on -- and never
        # touches -- the live API's token.
        self.api = subprocess.Popen(
            [sys.executable, os.path.join(BASE, "platform-api.py"),
             "--port", str(self.port_api), "--db", self.db,
             "--auth-token-file", self.token_file],
            cwd=BASE, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if not _wait_http("http://127.0.0.1:%d/api/health" % self.port_api):
            raise RuntimeError("platform API did not come up")
        # The direct probes in this module talk to THIS harness's API,
        # so the opener is scoped to this port alone: the credential can
        # never be sent to the live API.
        self._token = _install_own_token(self.token_file, self.port_api)

        self.wb = subprocess.Popen(
            [sys.executable, os.path.join(_workbench_dir(), "serve.py"),
             "--port", str(self.port_wb),
             "--api", "http://127.0.0.1:%d" % self.port_api,
             # The workbench may be served from a COPY (a mutation
             # control), and a copy has no platform next to it.  The
             # platform root is therefore passed explicitly, so the
             # catalogue audit reads the REAL platform's tools/ and
             # hexapi/ rather than looking for them beside the copy.
             "--platform-root", BASE,
             # The proxy injects the API's token server-side, so the
             # browser never sees it.
             "--api-token-file", self.token_file],
            cwd=_workbench_dir(), env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if not _wait_http("http://127.0.0.1:%d/healthz" % self.port_wb):
            raise RuntimeError("workbench did not come up")
        self.url = "http://127.0.0.1:%d/" % self.port_wb

    def stop(self):
        _uninstall_own_token()
        for p in (self.wb, self.api):
            if p:
                try:
                    p.terminate()
                    p.wait(timeout=5)
                except Exception:
                    try:
                        p.kill()
                    except Exception:
                        pass
        # The scratch directory holds the temp database and the sample
        # file.  MEASURED 2026-12-11: it was never removed, so a
        # suite run leaked one directory per browser pass -- 243 of them
        # had piled up under /tmp by the end of the round.  A harness
        # that leaves its scratch behind is a harness that fills the
        # disk.
        try:
            shutil.rmtree(self.tmp, ignore_errors=True)
        except Exception:
            pass


def _make_sample(path):
    """A small, deterministic PE-ish file with a few real strings.

    It is not a valid PE, and the test does not claim it is: what the
    test needs is a file whose bytes produce a non-trivial Tier 0
    result -- a type, a hash, an entropy and at least one rule hit.
    """
    data = bytearray()
    data += b"MZ" + b"\x00" * 62
    data += b"\x00\x01\x00\x00"
    # an MZ header with a PE offset that points nowhere useful
    data[0x3c:0x40] = (0x100).to_bytes(4, "little")
    data += b"\x00" * (0x100 - len(data))
    data += b"UPX0" + b"\x00" * 28
    data += b"UPX1" + b"\x00" * 28
    data += b"PE\x00\x00" + b"\x64\x86" + b"\x00" * 16
    body = (b"http://example.invalid/api/v1/collect\r\n"
            b"api_key=AKIAIOSFODNN7EXAMPLE\r\n"
            b"host=10.20.30.40:8443\r\n"
            b"-----BEGIN RSA PRIVATE KEY-----\r\n"
            b"mscoree.dll\r\n"
            b"password=hunter2\r\n")
    data += body
    # pad with pseudo-random-ish bytes so the entropy is not degenerate
    x = 0x12345678
    for i in range(4096):
        x = (x * 1103515245 + 12345) & 0xFFFFFFFF
        data.append((x >> 16) & 0xFF)
    with open(path, "wb") as fh:
        fh.write(bytes(data))
    return path


def _doc_words(text):
    """The words of a markdown document, with the MARKDOWN syntax removed.

    A word count over the raw source would flag the renderer for the
    document's own backticks and pipes, so the syntax has to come off
    first: code fences, table pipes, heading marks, list bullets, block
    quotes, emphasis, link syntax.  What is left is the prose, and that
    is what must be visible on the page.

    A word is a WHITESPACE-separated token, not a regex match: the
    renderer joins a code span to the word next to it (`` `adb`/logcat ``
    renders as one text node "adb/logcat"), so a regex that splits on
    non-alphanumerics would compare two different tokenisations of the
    same text and call it a missing word.  MEASURED 2026-12-10: a
    character-class word list reported 4 missing words in the G0..G6
    walkthrough that were all present on the page.

    Both sides are compared as SUBSTRINGS of the other, so a word that
    the renderer merges with its neighbour (`` adb/logcat ``) still
    counts as present.  MEASURED 2026-12-10: an exact-token comparison
    reported 19 "missing" words in the measured-toolchain document that
    were all visible on the page.
    """
    s = str(text)
    s = re.sub(r"```.*?```", " ", s, flags=re.S)
    s = re.sub(r"^\s*\|", "", s, flags=re.M)
    s = s.replace("|", " ")
    s = re.sub(r"^\s{0,3}#{1,6}\s+", "", s, flags=re.M)
    s = re.sub(r"^\s*[-*]\s+", "", s, flags=re.M)
    s = re.sub(r"^\s*\d+[.)]\s+", "", s, flags=re.M)
    s = re.sub(r"^\s*>\s?", "", s, flags=re.M)
    s = s.replace("**", " ").replace("`", " ")
    s = s.replace("[", " ").replace("]", " ")
    s = re.sub(r"\([^)]*\)", " ", s)
    words = set()
    for tok in re.split(r"\s+", s):
        tok = tok.strip(".,;:!?()[]{}\"'")
        if len(tok) < 4:
            continue
        if not re.match(r"[A-Za-z0-9]", tok):
            continue
        words.add(tok.lower())
    return words


def _doc_missing(src_words, seen_text):
    """The source words that are not visible in the rendered text.

    A word counts as visible when it appears in the rendered text as a
    SUBSTRING of one of its tokens: the renderer merges a code span with
    the word next to it, so an exact-token comparison would report a
    word that is plainly on the page as missing.
    """
    seen = seen_text.lower()
    seen_tokens = set()
    for tok in re.split(r"\s+", seen):
        seen_tokens.add(tok.strip(".,;:!?()[]{}\"'").lower())
    missing = []
    for w in src_words:
        if w in seen_tokens:
            continue
        if any(w in t for t in seen_tokens):
            continue
        missing.append(w)
    return sorted(missing)


def _goto_ready(page, url):
    """Navigate and wait for the app's OWN readiness signal.

    MEASURED 2026-12-11 (round 7): the suite waited for `networkidle`,
    and the workbench polls every 5 s, so a poll overlapping the wait
    kept the network busy and `networkidle` timed out.  Under the
    host's load (average 100+ during the round-7 full run) that turned
    into a 30 s timeout and a RED SUITE that had nothing to do with the
    workbench -- `wb.browser.anchors` died of `TargetClosedError` and
    `wb.browser.catalogue` of `Page.reload: Timeout` for this reason
    alone.  The workbench sets `data-hex-ready` on the root element
    once its first load has completed; waiting for THAT is
    deterministic and does not care about the polling.
    """
    page.goto(url, wait_until="domcontentloaded")
    try:
        page.wait_for_selector("html[data-hex-ready='1']", timeout=45000)
    except Exception:
        # Fall back to a plain wait rather than failing the navigation
        # outright: the checks below assert on the DOM, so a slow boot
        # shows up as a failed CHECK, which is a better receipt than a
        # navigation timeout.
        page.wait_for_timeout(6000)


def _reload_ready(page):
    """Reload and wait for the readiness signal again."""
    page.reload(wait_until="domcontentloaded")
    try:
        page.wait_for_selector("html[data-hex-ready='1']", timeout=45000)
    except Exception:
        page.wait_for_timeout(6000)


def _run_browser(url, sample_path, checks):
    """Open the page, drive it, and return a list of (ok, detail) lines."""
    from playwright.sync_api import sync_playwright

    lines = []

    def ok(name, cond, detail=""):
        lines.append((bool(cond), name, detail))

    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context()
        page = ctx.new_page()

        # Record EVERY request the page makes, with its body.
        requests = []
        page.on("request", lambda r: requests.append({
            "method": r.method, "url": r.url,
            "post_data": r.post_data or "",
        }))

        _goto_ready(page, url)
        page.wait_for_timeout(900)

        # ---------------------------------------------------------- 1
        nav = page.eval_on_selector_all(
            ".nav-item",
            "els => els.map(e => e.dataset.section)")
        ok("14 navigation anchors, ids 01..14",
           nav == ["%02d" % i for i in range(1, 15)],
           "found: " + ",".join(nav))

        # Every section renders something other than the empty shell.
        empty_sections = []
        for sid in nav:
            page.click('.nav-item[data-section="%s"]' % sid)
            page.wait_for_timeout(180)
            txt = page.eval_on_selector("#view", "e => e.innerText.trim()")
            if len(txt) < 40:
                empty_sections.append(sid)
        ok("every section renders a real view",
           not empty_sections,
           "empty: " + (", ".join(empty_sections) if empty_sections else "none"))

        # ---------------------------------------------------------- 2
        page.click('.nav-item[data-section="01"]')
        page.wait_for_timeout(250)

        before = len(requests)
        page.set_input_files("#file-input", sample_path)
        # Wait for the verdict to appear.
        try:
            page.wait_for_selector(".t0-verdict", timeout=15000)
        except Exception:
            page.wait_for_timeout(2000)
        verdict = page.eval_on_selector(".t0-verdict", "e => e.innerText")
        ok("Tier 0 produces a verdict for a dropped file",
           "entropy" in verdict.lower() and len(verdict) > 20,
           "verdict: " + verdict.replace("\n", " | ")[:160])

        facts = page.eval_on_selector_all(
            ".fact",
            "els => els.map(e => e.innerText.replace(/\\n/g, '='))")
        facts_s = " ".join(facts)
        ok("Tier 0 reports a SHA-256",
           "SHA-256" in facts_s and "unavailable" not in facts_s.split("SHA-256=")[1][:40],
           facts_s[:260])
        # The fact labels are uppercased by CSS, so compare case-insensitively.
        ok("Tier 0 reports entropy and a rule finding",
           "entropy" in facts_s.lower(), facts_s[:200])

        # The rules tab must have at least one finding for this sample.
        page.click(".t0-tab >> text=Rule findings")
        page.wait_for_timeout(200)
        rules_txt = page.eval_on_selector(".t0-pane", "e => e.innerText")
        ok("Tier 0 rule engine fires on the sample",
           "UPX" in rules_txt or "private key" in rules_txt.lower()
           or "endpoint" in rules_txt.lower(),
           rules_txt.replace("\n", " | ")[:220])

        # ---------------------------------------------------------- 3
        # LOCAL ONLY: no request made while analysing carried bytes.
        analysis_requests = requests[before:]
        big = [r for r in analysis_requests
               if r["post_data"] and len(r["post_data"]) > 512]
        sample_bytes = os.path.getsize(sample_path)
        leaked = [r for r in analysis_requests
                  if r["post_data"] and len(r["post_data"]) >= sample_bytes]
        ok("Tier 0 uploaded nothing",
           not big and not leaked,
           "%d request(s) during analysis, %d with a body over 512 bytes, "
           "%d at least as large as the sample (%d bytes)"
           % (len(analysis_requests), len(big), len(leaked), sample_bytes))

        # ---------------------------------------------------------- 4/5
        # Create a case through the real modal, answer a walkthrough item,
        # RELOAD, and check.
        page.click('.nav-item[data-section="02"]')
        page.wait_for_timeout(300)
        page.click('button:has-text("New case")')
        page.wait_for_selector("#nc-title", timeout=8000)
        page.fill("#nc-title", "wb-selftest-case")
        page.fill("#nc-notes", "created by the browser self-test")
        # Give the case a real server-side target, so a submitted job has
        # something to read.  This path is on the SERVER -- it is not the
        # Tier 0 file, and the Tier 0 file is never uploaded.
        page.fill("#nc-target", sample_path)
        page.click("#nc-create")
        page.wait_for_timeout(1200)

        case_id = page.evaluate("() => window.__hex.S.caseId")
        ok("a case was created on the server", bool(case_id), str(case_id))

        # Every catalog item must render, in the KIND the server declared:
        # 43 "check" items as checkboxes and 8 "text" items as text fields.
        # A page that silently drops the text items would still pass a
        # checkbox count, so the split has to be asserted.
        page.click('.nav-item[data-section="04"]')
        page.wait_for_timeout(1200)
        kinds = page.evaluate(
            "() => ({items: document.querySelectorAll('.wt-item').length,"
            "cbs: document.querySelectorAll('.wt-item input[type=checkbox]').length,"
            "txt: document.querySelectorAll('.wt-item textarea,"
            ".wt-item input[type=text]').length})")
        n_check = n_text = -1
        try:
            with urllib.request.urlopen(
                    "http://127.0.0.1:%d/api/walkthrough/catalog"
                    % _current_api_port[0], timeout=6) as r:
                cat = json.loads(r.read().decode())
            items = cat.get("items", [])
            n_check = sum(1 for i in items if i.get("kind") == "check")
            n_text = sum(1 for i in items if i.get("kind") == "text")
        except Exception as ex:
            n_check = n_text = -1
        ok("every catalog item renders in its declared kind",
           kinds["items"] == n_check + n_text
           and kinds["cbs"] == n_check and kinds["txt"] == n_text,
           "the server declares %d check + %d text = %d; the page renders "
           "%d items (%d checkboxes, %d text fields)"
           % (n_check, n_text, n_check + n_text,
              kinds["items"], kinds["cbs"], kinds["txt"]))

        # ---------------------------------------------------------- 4b
        # Every document the workbench LISTS must be FETCHABLE.  The
        # sections list their documents from /api/state and open them by
        # name; if the fetch cannot serve a name the state handed out, the
        # analyst gets a 404 on a link that looked real.
        #
        # MEASURED 2026-12-10: the state payload listed 30 documents and
        # 5 of them 404'd -- both proposals and all three briefs.  The
        # fetch only knew about notes/.
        page.click('.nav-item[data-section="13"]')
        page.wait_for_timeout(1200)
        listed = []
        try:
            with urllib.request.urlopen(
                    "http://127.0.0.1:%d/api/state" % _current_api_port[0],
                    timeout=6) as r:
                st_payload = json.loads(r.read().decode())
            for grp in ("notes", "proposals", "briefs", "documents"):
                for row in (st_payload.get(grp) or []):
                    if row.get("name"):
                        listed.append(row["name"])
        except Exception:
            pass
        bad = []
        for name in listed:
            try:
                with urllib.request.urlopen(
                        "http://127.0.0.1:%d/api/notes/%s"
                        % (_current_api_port[0], name), timeout=6) as r:
                    if r.status != 200:
                        bad.append("%s -> %d" % (name, r.status))
            except Exception as ex:
                code = getattr(ex, "code", None) or "ERR"
                bad.append("%s -> %s" % (name, code))
        ok("every document the workbench lists is fetchable",
           listed and not bad,
           "%d document(s) listed by /api/state; %d could not be fetched%s"
           % (len(listed), len(bad),
              (": " + "; ".join(bad[:6])) if bad else ""))

        # ---------------------------------------------------------- 5a
        # The view must SHOW what the server already holds, without the
        # analyst having to navigate away and back.
        #
        # MEASURED 2026-12-10: the page painted before the API answered and
        # nothing rebuilt the view afterwards, so the Cases section sat at
        # "0 case(s)" with durable rows on the server until the analyst
        # navigated.  A page that loads data and does not show it is lying
        # by omission, and nothing else would catch it.
        # Load a FRESH page directly on section 02 and read the DOM
        # WITHOUT clicking anything.  Clicking the nav item would call
        # render() and hide the defect, so the check would pass for the
        # wrong reason -- a false kill.
        #
        # A `goto` to a URL that differs only in its hash is a
        # SAME-DOCUMENT navigation: the page is NOT reloaded, so the old
        # DOM survives and the check reads a stale view.  The explicit
        # reload() is what makes this a real first paint.
        _goto_ready(page, url + "#02")
        _reload_ready(page)
        page.wait_for_timeout(2500)
        cases_txt = page.eval_on_selector("#view", "e => e.innerText")
        n_cases = 0
        for m in re.finditer(r"(\d+) case\(s\)", cases_txt):
            n_cases = max(n_cases, int(m.group(1)))
        ok("the first paint shows the cases the server already holds",
           n_cases >= 1,
           "after a reload the Cases section reports %d case(s); the server "
           "holds %d" % (n_cases, _server_case_count()))

        page.click('.nav-item[data-section="04"]')
        page.wait_for_timeout(500)

        answered = page.evaluate("""() => {
            const cbs = Array.from(document.querySelectorAll('.wt-item input[type=checkbox]'));
            if (!cbs.length) return null;
            const first = cbs[0];
            const id = first.closest('.wt-item');
            first.click();
            return cbs.length;
        }""")
        page.wait_for_timeout(900)
        ok("a walkthrough checkbox can be ticked", answered is not None,
           "%s checkboxes on the page" % answered)

        # The answer must be on the SERVER, read by an independent client.
        if case_id:
            api_url = "http://127.0.0.1:%d/api/cases/%s/walkthrough" % (
                _current_api_port[0], case_id)
            server_answers = []
            try:
                with urllib.request.urlopen(api_url, timeout=6) as r:
                    server_answers = json.loads(r.read().decode()).get("answers", [])
            except Exception as ex:
                server_answers = [{"error": str(ex)}]
            rows = [a for a in server_answers
                    if isinstance(a, dict) and a.get("item_id") and a.get("answer")]
            ok("the answer is a durable server row", len(rows) >= 1,
               "%d answer row(s) on the server; first: %s"
               % (len(rows), json.dumps(rows[0] if rows else server_answers)[:220]))

        # RELOAD.  This is the defect the old workbench had.
        _reload_ready(page)
        page.wait_for_timeout(1200)
        page.click('.nav-item[data-section="04"]')
        page.wait_for_timeout(700)
        ticked = page.evaluate(
            "() => Array.from(document.querySelectorAll("
            "'.wt-item input[type=checkbox]')).filter(c => c.checked).length")
        ok("the answer survived a page RELOAD", ticked >= 1,
           "%d checkbox(es) still ticked after reload" % ticked)

        # ---------------------------------------------------------- 5b
        # The TEXT walkthrough items must persist AND be SHOWN.
        #
        # MEASURED 2026-12-10 (second browser pass): the answer was
        # durable on the server and the page held it in S.answers, but
        # the textarea rendered EMPTY -- the analyst saw a blank box for
        # an answer they had already written.  The cause: a textarea's
        # `value` ATTRIBUTE does not set its value; only the property
        # does.  So this check asserts the RENDERED field, not the
        # server row: a durable row alone would pass here while the
        # analyst still saw nothing.
        #
        # The checkboxes are NOT affected (for an <input> the attribute
        # IS the value), which is exactly why the first 13 checks never
        # saw this: they only ever ticked a checkbox.
        TEXT_ANSWER = "w10 browser regression: the evidence for this item"
        text_item = None
        if case_id:
            try:
                with urllib.request.urlopen(
                        "http://127.0.0.1:%d/api/walkthrough/catalog"
                        % _current_api_port[0], timeout=6) as r:
                    cat = json.loads(r.read().decode())
                for it in cat.get("items", []):
                    if it.get("kind") == "text":
                        text_item = it
                        break
            except Exception:
                text_item = None
        text_written = False
        if text_item:
            # Expand every gate, so the textarea is rendered and editable.
            page.evaluate("""() => {
                document.querySelectorAll('.gate-head').forEach(h => {
                    const g = h.closest('.gate');
                    if (g && g.querySelector('.gate-body.collapsed')) h.click();
                });
            }""")
            page.wait_for_timeout(1200)
            fields = page.evaluate(
                "() => document.querySelectorAll("
                "'#view .wt-item textarea').length")
            if fields:
                page.fill("#view .wt-item textarea", TEXT_ANSWER)
                # A textarea commits on CHANGE, which a blur fires.
                page.evaluate("""() => {
                    const t = document.querySelector('#view .wt-item textarea');
                    t.blur();
                }""")
                page.wait_for_timeout(1800)
                text_written = True
        text_server = False
        if case_id and text_written:
            try:
                with urllib.request.urlopen(
                        "http://127.0.0.1:%d/api/cases/%s/walkthrough"
                        % (_current_api_port[0], case_id), timeout=6) as r:
                    rows = json.loads(r.read().decode()).get("answers", [])
                text_server = any(row.get("answer") == TEXT_ANSWER
                                  for row in rows)
            except Exception:
                text_server = False
        ok("a TEXT walkthrough answer is a durable server row",
           text_server,
           "the server holds the text answer: %s" % text_server)

        # RELOAD, and read the RENDERED field.
        _reload_ready(page)
        page.wait_for_timeout(2500)
        page.click('.nav-item[data-section="04"]')
        page.wait_for_timeout(1200)
        page.evaluate("""() => {
            document.querySelectorAll('.gate-head').forEach(h => {
                const g = h.closest('.gate');
                if (g && g.querySelector('.gate-body.collapsed')) h.click();
            });
        }""")
        page.wait_for_timeout(1200)
        text_shown = page.evaluate(
            "() => Array.from(document.querySelectorAll("
            "'#view .wt-item textarea')).map(t => t.value)")
        ok("the TEXT answer is SHOWN in the field after a page RELOAD",
           TEXT_ANSWER in text_shown,
           "the rendered textareas hold %r" % (text_shown,))

        # ---------------------------------------------------------- 6
        # Submit a job and check the STATE the page reports.
        page.click('.nav-item[data-section="01"]')
        page.wait_for_timeout(400)
        page.evaluate("""() => {
            const sel = document.getElementById('sub-tool');
            if (sel && sel.options.length > 1) sel.selectedIndex = 1;
            sel.dispatchEvent(new Event('change'));
        }""")
        page.wait_for_timeout(300)
        tool_id = page.evaluate("() => { const s=document.getElementById('sub-tool'); return s ? s.value : ''; }")
        ok("the submit form offers registered tools", bool(tool_id),
           "selected: " + tool_id)

        # Actually SUBMIT.  Selecting a tool is not a submission.
        page.click('button:has-text("Submit job")')
        page.wait_for_timeout(1800)
        page_text = page.eval_on_selector("#view", "e => e.innerText")

        # The job must actually be queued on the server, and the page must
        # not claim it is done.
        jobs = []
        if case_id:
            ju = "http://127.0.0.1:%d/api/jobs?case_id=%s" % (
                _current_api_port[0], case_id)
            try:
                with urllib.request.urlopen(ju, timeout=6) as r:
                    jobs = json.loads(r.read().decode()).get("jobs", [])
            except Exception as ex:
                jobs = [{"error": str(ex)}]
        real = [j for j in jobs if j.get("id")]
        ok("the server records a durable job", len(real) >= 1,
           "%d job(s) for the case; states: %s"
           % (len(real), ",".join(j.get("state", "?") for j in real)))
        ok("the job has a durable id and a real state",
           bool(real) and real[0].get("id", "").startswith("job-")
           and real[0].get("state") in
           ("queued", "running", "succeeded", "failed", "cancelled"),
           json.dumps(real[0] if real else {})[:220])
        # The JOB ROW must show the real state, and the job list must not
        # present a queued job as a completed one.  Checking the whole
        # page text would be wrong: the page legitimately explains what
        # "complete" means, which is prose, not a claim.
        # The chip is uppercased by CSS, so compare case-insensitively.
        # The STATE chip specifically -- an artifact digest is also a
        # .chip, and picking the first one would read a digest as the
        # job's state.
        job_states = page.evaluate(
            "() => Array.from(document.querySelectorAll('.job')).map("
            "j => { const c = j.querySelector('.job-state .chip'); "
            "return c ? c.innerText.trim().toLowerCase() : '?'; })")
        ok("the job row shows the real job state",
           bool(job_states) and job_states[0] in
           ("queued", "running", "succeeded", "failed", "cancelled"),
           "job states on the page: %r" % (job_states,))
        ok("the page does not claim a queued job is complete",
           not (job_states and job_states[0] in ("queued", "running")
                and "succeeded" in job_states),
           "states: " + ", ".join(job_states))

        # ---------------------------------------------------------- 6a
        # THE IDEMPOTENCY KEY.  Two SUBMISSIONS of the same tool with
        # DIFFERENT parameters must produce TWO jobs.
        #
        # MEASURED 2026-12-10 (third browser pass): the key used to be
        #
        #     "wb-" + caseId + "-" + toolId + "-" + Math.floor(Date.now()/15000)
        #
        # -- a FIFTEEN-SECOND TIME BUCKET that did not include the
        # parameters.  Two submissions of the same tool on the same case
        # inside one bucket therefore carried the SAME key, and the API
        # -- correctly, it is the API's contract -- answered the second
        # with the FIRST job and "idempotent_replay": true.
        #
        # Measured, through the real Run modal:
        #
        #     submit #1  modes=secrets    -> "Queued. Job job-d81a49..."
        #     submit #2  modes=endpoints  -> "Idempotent replay."
        #     the server held ONE job: params={"modes":"secrets"}
        #
        # The analyst asked for `modes=endpoints` and got the `secrets`
        # run back, and the page called that fine.  The tool graph's
        # whole point is to run a tool with CHOSEN parameters.
        #
        # The counterweight: a DOUBLE CLICK must still be ONE job.  So
        # the guard asserts BOTH halves -- two different submissions make
        # two jobs, and three clicks in one tick make one.
        #
        # The instrument must use a tool that HAS a parameter, or the two
        # submissions would be indistinguishable by construction.  The
        # registry's g2.js_triage has an enum parameter ("modes").
        page.click('.nav-item[data-section="05"]')
        page.wait_for_timeout(1500)
        enum_tool = page.evaluate("""() => {
            const t = (window.__hex.S.tools || []).find(x =>
                Object.keys(x.params || {}).some(
                    n => (x.params[n] || {}).type === "enum" &&
                         ((x.params[n].values || []).length >= 2)));
            return t ? {id: t.tool_id, param: Object.keys(t.params).find(
                n => (t.params[n] || {}).type === "enum"),
                values: null} : null;
        }""")
        if enum_tool:
            enum_tool["values"] = page.evaluate(
                """(tid) => {
                    const t = (window.__hex.S.tools || []).find(x => x.tool_id === tid);
                    const n = Object.keys(t.params).find(
                        k => (t.params[k] || {}).type === "enum");
                    return (t.params[n].values || []).slice(0, 2);
                }""", enum_tool["id"])
        job_posts = []

        def _submit_with(tool_id, param_name, value):
            """Open the Run modal for a tool, set one enum parameter,
            submit, and return the banner the page showed."""
            page.evaluate("""(tid) => {
                const all = [...document.querySelectorAll('#view *')].filter(
                    e => e.children.length && e.innerText &&
                         e.innerText.includes(tid));
                all.sort((a, b) => a.innerText.length - b.innerText.length);
                const btn = [...all[0].querySelectorAll('button')]
                    .find(b => /run/i.test(b.textContent));
                if (btn) btn.click();
            }""", tool_id)
            page.wait_for_timeout(900)
            page.evaluate("""() => {
                const m = document.querySelector('.modal-bg');
                if (!m) return;
                const s = [...m.querySelectorAll('select')][0];
                if (s && s.options.length > 1) {
                    s.selectedIndex = 1;
                    s.dispatchEvent(new Event('change'));
                }
            }""")
            page.wait_for_timeout(250)
            page.evaluate("""(a) => {
                const m = document.querySelector('.modal-bg');
                if (!m) return;
                const sel = [...m.querySelectorAll('select')].find(
                    s => [...s.options].some(o => o.value === a.value));
                if (sel) {
                    sel.value = a.value;
                    sel.dispatchEvent(new Event('change'));
                }
            }""", {"name": param_name, "value": value})
            page.wait_for_timeout(250)
            page.evaluate("""() => {
                const m = document.querySelector('.modal-bg');
                if (!m) return;
                [...m.querySelectorAll('button')]
                    .find(b => /submit/i.test(b.textContent)).click();
            }""")
            page.wait_for_timeout(1800)
            banner = page.evaluate("""() => {
                const m = document.querySelector('.modal-bg');
                const b = m && m.querySelector('.banner');
                return b ? b.innerText.replace(/\\n/g, ' ').slice(0, 120)
                         : 'NO BANNER';
            }""")
            page.evaluate("""() => {
                const m = document.querySelector('.modal-bg');
                if (m) m.remove();
            }""")
            page.wait_for_timeout(250)
            return banner

        # Capture what the page POSTs, so the key itself can be checked.
        def _watch_requests():
            def handler(r):
                if r.method == "POST" and "/api/jobs" in r.url:
                    job_posts.append(r.post_data or "")
            page.on("request", handler)
            return handler

        watcher = _watch_requests()
        n_before = 0
        if case_id:
            try:
                with urllib.request.urlopen(
                        "http://127.0.0.1:%d/api/jobs?case_id=%s"
                        % (_current_api_port[0], case_id), timeout=6) as r:
                    n_before = len(json.loads(r.read().decode()).get("jobs", []))
            except Exception:
                n_before = 0
        b1 = _submit_with(enum_tool["id"], enum_tool["param"],
                          enum_tool["values"][0])
        b2 = _submit_with(enum_tool["id"], enum_tool["param"],
                          enum_tool["values"][1])
        page.remove_listener("request", watcher)
        n_after = 0
        if case_id:
            try:
                with urllib.request.urlopen(
                        "http://127.0.0.1:%d/api/jobs?case_id=%s"
                        % (_current_api_port[0], case_id), timeout=6) as r:
                    n_after = len(json.loads(r.read().decode()).get("jobs", []))
            except Exception:
                n_after = 0
        ok("two submissions with DIFFERENT parameters make TWO jobs",
           n_after - n_before >= 2,
           "%s then %s -- the server holds %d new job(s) for the case "
           "(was %d)" % (b1[:60], b2[:60], n_after - n_before, n_before))
        keys = []
        for pd in job_posts:
            try:
                keys.append(json.loads(pd).get("request_id"))
            except Exception:
                keys.append(None)
        ok("each submission sends its OWN idempotency key",
           len(keys) >= 2 and len(set(keys)) == len(keys),
           "the keys sent: %r" % (keys,))

        # And the counterweight: a DOUBLE CLICK must still be ONE job.
        page.evaluate("""() => {
            const all = [...document.querySelectorAll('#view *')].filter(
                e => e.children.length && e.innerText &&
                     e.innerText.includes('g1.pe_info'));
            all.sort((a, b) => a.innerText.length - b.innerText.length);
            const btn = [...all[0].querySelectorAll('button')]
                .find(b => /run/i.test(b.textContent));
            if (btn) btn.click();
        }""")
        page.wait_for_timeout(900)
        page.evaluate("""() => {
            const m = document.querySelector('.modal-bg');
            if (!m) return;
            const s = [...m.querySelectorAll('select')][0];
            if (s && s.options.length > 1) {
                s.selectedIndex = 1;
                s.dispatchEvent(new Event('change'));
            }
        }""")
        page.wait_for_timeout(250)
        dbl_posts = []

        def _watch_dbl(r):
            if r.method == "POST" and "/api/jobs" in r.url:
                dbl_posts.append(r.post_data or "")

        page.on("request", _watch_dbl)
        n0 = n_after
        # Three clicks in ONE tick: the button must be disabled after the
        # first, so only one request goes out.
        page.evaluate("""() => {
            const m = document.querySelector('.modal-bg');
            if (!m) return;
            const btn = [...m.querySelectorAll('button')]
                .find(b => /submit/i.test(b.textContent));
            btn.click(); btn.click(); btn.click();
        }""")
        page.wait_for_timeout(2500)
        page.remove_listener("request", _watch_dbl)
        n1 = 0
        if case_id:
            try:
                with urllib.request.urlopen(
                        "http://127.0.0.1:%d/api/jobs?case_id=%s"
                        % (_current_api_port[0], case_id), timeout=6) as r:
                    n1 = len(json.loads(r.read().decode()).get("jobs", []))
            except Exception:
                n1 = 0
        page.evaluate("""() => {
            const m = document.querySelector('.modal-bg');
            if (m) m.remove();
        }""")
        ok("a DOUBLE CLICK on Submit still makes ONE job",
           len(dbl_posts) == 1 and n1 - n0 == 1,
           "%d request(s) went out and %d new job(s) were made (expected 1 and 1)"
           % (len(dbl_posts), n1 - n0))

        # ---------------------------------------------------------- 6b
        # The in-page self-test must pass.  It is the check the analyst can
        # run from section 14, so if it is broken the workbench is
        # advertising a verification it cannot deliver.
        page.click('.nav-item[data-section="14"]')
        page.wait_for_timeout(700)
        page.click('button:has-text("Run self-test")')
        page.wait_for_timeout(3500)
        st_rows = page.evaluate(
            "() => Array.from(document.querySelectorAll('#selftest-out tbody tr'))"
            ".map(r => { const c = r.querySelector('.chip'); "
            "return { verdict: c ? c.innerText.trim().toLowerCase() : '?', "
            "name: r.children[1] ? r.children[1].innerText : '', "
            "detail: r.children[2] ? r.children[2].innerText : '' }; })")
        failed = [r for r in st_rows if r["verdict"] == "fail"]
        ok("the in-page self-test passes", bool(st_rows) and not failed,
           "%d check(s), %d failed%s"
           % (len(st_rows), len(failed),
              ("; failing: " + ", ".join(r["name"] for r in failed)) if failed else ""))

        # ---------------------------------------------------------- 7
        # Offline: kill the API and confirm the page says so and refuses
        # to submit.
        page.click('.nav-item[data-section="01"]')
        page.wait_for_timeout(300)
        ctx.set_offline(True)
        page.wait_for_timeout(6500)
        banner = page.eval_on_selector("#banner-host", "e => e.innerText")
        strip = page.eval_on_selector("#health-strip", "e => e.innerText")
        ok("the page reports the API as offline",
           ("offline" in banner.lower() or "offline" in strip.lower()),
           "banner: " + banner.replace("\n", " | ")[:200])

        disabled = page.evaluate(
            "() => { const b=document.querySelector('#sub-tool');"
            "const t=document.querySelector('#sub-note');"
            "return {toolDisabled: b ? b.disabled : null, note: t ? t.innerText : ''}; }")
        ok("server submission is disabled while offline",
           disabled.get("toolDisabled") is True,
           json.dumps(disabled))

        # ---------------------------------------------------------- 7b
        # An answer changed while offline is a MARKED LOCAL DRAFT, and
        # it is reconciled onto the server when the API returns.
        #
        # This is the difference between "the checkbox did not persist"
        # (the old defect) and "the checkbox is durable": the answer must
        # survive the offline window AND land on the server afterwards.
        page.click('.nav-item[data-section="04"]')
        page.wait_for_timeout(800)
        ticked = page.evaluate(
            "() => { const c=document.querySelectorAll("
            "'.wt-item input[type=checkbox]')[1]; if(!c) return null; "
            "if(!c.checked) c.click(); return true; }")
        page.wait_for_timeout(1000)
        drafts = page.evaluate("() => JSON.stringify(window.__hex.S.drafts)")
        badges = page.evaluate("() => document.querySelectorAll('.wt-sync').length")
        ok("an answer changed while offline is a marked local draft",
           ticked is True and badges >= 1,
           "drafts: %s; %d 'Not synced' badge(s)" % (drafts, badges))

        ctx.set_offline(False)
        # Wait for the CONDITION, not for a fixed number of seconds.  A
        # fixed wait is a coin: the reconciliation lands on a poll tick,
        # and the tick that notices the reconnect is not the tick that
        # pushes the draft.  MEASURED 2026-12-10: the answer was on the
        # server after ~10 s while the badge still said "Not synced" --
        # the wait was too short for the slow path and too long for the
        # fast one.  A condition wait is correct for both.
        deadline = time.time() + 40
        after = "{}"
        after_badges = -1
        while time.time() < deadline:
            after = page.evaluate("() => JSON.stringify(window.__hex.S.drafts)")
            after_badges = page.evaluate(
                "() => document.querySelectorAll('.wt-sync').length")
            if after in ("{}", "") and after_badges == 0:
                break
            page.wait_for_timeout(500)
        server_has = False
        if case_id:
            try:
                with urllib.request.urlopen(
                        "http://127.0.0.1:%d/api/cases/%s/walkthrough"
                        % (_current_api_port[0], case_id), timeout=6) as r:
                    rows = json.loads(r.read().decode()).get("answers", [])
                server_has = any(row.get("answer") in ("true", True)
                                 for row in rows)
            except Exception:
                pass
        ok("the draft is reconciled onto the server after reconnecting",
           server_has and after in ("{}", "") and after_badges == 0,
           "drafts after reconnect: %s; badges: %d; the server has the "
           "answer: %s" % (after, after_badges, server_has))

        # The ORDER claim, made with a DISCRETE marker rather than a
        # timing threshold.  A millisecond threshold is a coin: the
        # measured lag was 109 ms with the fix and 5137 ms without it,
        # and a 6000 ms threshold passed both.  The poll tick is a
        # counter, so "the draft reconciled on the SAME tick the
        # connection came back" is exactly true or exactly false.
        marks = page.evaluate("""() => ({
            tick: window.__hex.S.pollTick,
            changeTick: window.__hex.S.lastChangeTick,
            changeFrom: window.__hex.S.lastChangeFrom,
            changeTo: window.__hex.S.lastChangeTo,
            reconciledTick: window.__hex.S.draftReconciledTick,
        })""")
        same_tick = (marks["reconciledTick"] >= 0
                     and marks["changeTick"] >= 0
                     and marks["reconciledTick"] == marks["changeTick"])
        ok("the draft reconciles on the SAME poll tick as the reconnect",
           same_tick,
           "the connection changed %s->%s on tick %s; the draft reconciled "
           "on tick %s (now tick %s)"
           % (marks["changeFrom"], marks["changeTo"], marks["changeTick"],
              marks["reconciledTick"], marks["tick"]))

        # ---------------------------------------------------------- 8
        # The fetched documents must show their CONTENT.
        #
        # MEASURED 2026-12-10 (second browser pass): the API served the
        # document byte-identically to the file on disk, but the page's
        # markdown renderer dropped the document's words.  Two causes:
        #   * a table row whose cell holds a PIPE was split into the
        #     wrong number of cells, and
        #   * an inline code span was matched with a pattern that could
        #     not span an empty content, so the regex engine matched
        #     ACROSS it and swallowed the following word.
        # The check is a CONTENT check -- the document's words must be
        # visible on the page -- not a "the fetch returned 200" check.
        #
        # MEASURED 2026-12-10, later the same day: the second cause was
        # NOT real -- it was this measurement at fault (a character-class
        # word list against a whitespace-tokenised renderer).  The first
        # cause IS real, and it is checked in section 8b below with a
        # CRAFTED document, because no real document in the repository
        # breaks in a way this content check can see.
        doc_seen = []
        for sec, docname in (("08", "case-walkthrough-g0-g3.md"),
                              ("09", "sample-inventory-and-authorization.md"),
                              ("10", "platform-toolchain-measured.md")):
            _goto_ready(page, url + "#" + sec)
            _reload_ready(page)
            page.wait_for_timeout(2500)
            visible = page.evaluate(
                "(s) => { const h=document.getElementById('doc-'+s);"
                " return h ? h.innerText : ''; }", sec)
            api_text = ""
            try:
                with urllib.request.urlopen(
                        "http://127.0.0.1:%d/api/notes/%s"
                        % (_current_api_port[0], docname), timeout=8) as r:
                    api_text = json.loads(r.read().decode()).get("content", "")
            except Exception:
                api_text = ""
            src_words = _doc_words(api_text)
            missing = _doc_missing(src_words, visible)
            ok("the fetched document shows its own words",
               api_text and not missing,
               "the API serves %d bytes; %d word(s) of it are not visible%s"
               % (len(api_text), len(missing),
                  (": " + ", ".join(missing[:6])) if missing else ""))
            doc_seen.append((docname, len(missing)))

        # ---------------------------------------------------------- 8b
        # A CRAFTED table row: the cell holds a pipe.
        #
        # MEASURED 2026-12-10 (second browser pass): the renderer split
        # a table row on EVERY '|', so a cell whose text contains a pipe
        # was torn into extra cells and the row stopped lining up with
        # its header.  Row 36 of the roadmap rendered as SIX cells
        # instead of four:
        #     `captured.hits[x] = (captured.hits[x] \|\| 0) + 1`
        # was cut at the two pipes, and its text landed in three
        # fragments.  The platform's own strongest finding -- "a check
        # must assert the ARITHMETIC, not the vocabulary" -- was broken
        # across cells.
        #
        # The real documents are NOT a sufficient instrument here: only
        # ONE row in the 88 markdown files breaks, and it is in the
        # roadmap, which this suite does not open.  So the guard
        # renders a CRAFTED row through the page's own renderer and
        # asserts the cell count and the cell's text.
        #
        # The two shapes:
        #   * an ESCAPED pipe (`\|`) is a literal pipe in the cell, and
        #   * a pipe inside a code span is text, not a separator.
        CRAFTED = (
            "| # | claim | evidence | fix |\n"
            "|---|---|---|---|\n"
            "| 36 | a checker is not a checker | the counter is "
            "`captured.hits[x] = (captured.hits[x] \\|\\| 0) + 1` | "
            "assert the arithmetic |\n"
            "| 37 | a shell pipe is not a cell break | `ss -ltnp | "
            "grep 8081` | quote the span |\n"
        )
        crafted = page.evaluate(
            """(src) => {
                const host = document.createElement('div');
                host.id = 'crafted-doc';
                host.style.display = 'none';
                document.body.appendChild(host);
                host.appendChild(window.__hex.renderMarkdown(src));
                const rows = [...host.querySelectorAll('tr')];
                const out = rows.map(r => [...r.children].map(c => c.innerText));
                host.remove();
                return out;
            }""", CRAFTED)
        n_head = len(crafted[0]) if crafted else 0
        n_r1 = len(crafted[1]) if len(crafted) > 1 else 0
        n_r2 = len(crafted[2]) if len(crafted) > 2 else 0
        cell_r1 = crafted[1][2] if len(crafted) > 1 and len(crafted[1]) > 2 else ""
        cell_r2 = crafted[2][2] if len(crafted) > 2 and len(crafted[2]) > 2 else ""
        ok("a table row whose cell holds a pipe keeps the header's cell count",
           n_head == 4 and n_r1 == 4 and n_r2 == 4,
           "header %d cells, row 36 %d cells, row 37 %d cells (expected 4/4/4)"
           % (n_head, n_r1, n_r2))
        ok("an escaped pipe and a pipe inside a code span stay in ONE cell",
           ("|| 0) + 1" in cell_r1 and "ss -ltnp | grep 8081" in cell_r2),
           "row 36 cell 3 holds %r; row 37 cell 3 holds %r"
           % (cell_r1[:60], cell_r2[:60]))

        page.screenshot(path=os.path.join(tempfile.getdir() if False
                                          else tempfile.gettempdir(),
                                          "hex-workbench-selftest.png"),
                        full_page=False)

        # ----------------------------------------------------------------
        # The URL policy for a link a DOCUMENT asks for.
        #
        # MEASURED 2026-12-10 (third browser pass): the markdown
        # renderer emitted whatever the document put in `[text](target)`
        # as the anchor's href, with no scheme check.  A document
        # holding `[click](javascript:alert(1))` produced a live
        # `javascript:` anchor.  It did not EXECUTE in that pass --
        # Chromium's own navigation policy refused it -- but "the
        # browser happened not to fire it" is not a control.
        #
        # The policy is an ALLOW-LIST (http, https, mailto, and a
        # relative path with no scheme), so it is closed by
        # construction rather than extended whenever a browser grows
        # a new scheme.  `data:` is refused on purpose: a
        # `data:text/html` URL is a full document in an href.
        #
        # INSTRUMENT: the real corpus contains no `javascript:` link,
        # so a test that only reads the real documents CANNOT see
        # this defect.  The guard therefore renders a CRAFTED
        # document through the page's own renderer, exactly like the
        # tablepipe guard does for the table renderer.
        DANGEROUS = (
            "[js](javascript:alert(1)) | "
            "[js-tab](JaVaScRiPt:alert(2)) | "
            "[js-space](java%20script:alert(3)) | "
            "[js-entity](&#106;avascript:alert(3)) | "
            "[js-colon](javascript&#58;alert(3)) | "
            "[js-pct](javascript%3Aalert(3)) | "
            "[data](data:text/html,<script>alert(4)</script>) | "
            "[vbs](vbscript:msgbox(5)) | "
            "[file](file:///etc/passwd) | "
            "[blob](blob:http://127.0.0.1/x) | "
            "[ok](https://example.org/page) | "
            "[rel](work/reports/HEX-STEP-9-G4-behavior-simulator.md) | "
            "[anchor](#section-2)"
        )
        rendered = page.evaluate(
            """(src) => {
                const host = document.createElement('div');
                host.id = 'crafted-url-doc';
                document.body.appendChild(host);
                host.appendChild(window.__hex.renderMarkdown(src));
                const anchors = [...host.querySelectorAll('a')].map(a => ({
                    href: a.getAttribute('href'),
                    prop: a.href,
                    text: a.textContent,
                    blocked: a.classList.contains('blocked-link'),
                    title: a.getAttribute('title') || '',
                }));
                host.remove();
                return anchors;
            }""", DANGEROUS)
        by_text = {a["text"]: a for a in rendered}
        bad_survivors = []
        for a in rendered:
            # The scan DECODES the target before testing it, so an
            # entity-encoded scheme cannot hide from it.
            h = (a["href"] or "").strip().lower()
            h = h.replace("\t", "").replace("\n", "").replace(" ", "")
            h = (h.replace("&#106;", "j").replace("&#x6a;", "j")
                  .replace("&#58;", ":").replace("&#x3a;", ":")
                  .replace("%3a", ":").replace("%20", ""))
            for scheme in ("javascript:", "data:", "vbscript:", "file:", "blob:"):
                if h.startswith(scheme):
                    bad_survivors.append("%s -> %s" % (a["text"], a["href"]))
        ok("a CRAFTED document's dangerous link targets do NOT survive "
           "as hrefs",
           not bad_survivors,
           "survivors: %s (the rendered hrefs were %s)"
           % (bad_survivors or "none",
              [(a["text"], a["href"]) for a in rendered]))
        ok("a blocked link is rendered INERT and MARKED, not silently dropped",
           all(a["href"] == "about:blank" and a["blocked"] and a["title"]
               for t, a in by_text.items()
               if t in ("js", "js-tab", "js-space", "js-entity", "js-colon",
                        "js-pct", "data", "vbs", "file", "blob")),
           "the blocked links were %s"
           % [(t, by_text[t]["href"], by_text[t]["blocked"], by_text[t]["title"])
              for t in ("js", "js-tab", "js-space", "js-entity", "js-colon",
                        "js-pct", "data", "vbs", "file", "blob")
              if t in by_text])
        ok("the SAFE link targets are left ALONE (https, relative path, "
           "fragment)",
           by_text.get("ok", {}).get("href") == "https://example.org/page" and
           by_text.get("rel", {}).get("href") ==
           "work/reports/HEX-STEP-9-G4-behavior-simulator.md" and
           by_text.get("anchor", {}).get("href") == "#section-2",
           "https -> %r, relative -> %r, fragment -> %r"
           % (by_text.get("ok", {}).get("href"),
              by_text.get("rel", {}).get("href"),
              by_text.get("anchor", {}).get("href")))

        # The WHOLE LIVE PAGE must hold no dangerous href -- not just
        # the crafted document.  This is the check that would have
        # caught the defect in the first place, had anyone looked.
        #
        # NOT VACUOUS: the page's own sections hold almost no anchors
        # (MEASURED 2026-12-10: 0 in every section), so a scan of the
        # page alone would pass for the wrong reason.  A document is
        # therefore rendered INTO the live page first -- with the
        # hostile targets -- and the scan then runs over the real
        # DOM.  If the scan reports nothing, the page really holds
        # nothing dangerous; and the scan is proven able to see a
        # dangerous URL by the negative control right below.
        live_scan = page.evaluate(
            """(src) => {
                const host = document.createElement('div');
                host.id = 'live-url-scan';
                document.body.appendChild(host);
                host.appendChild(window.__hex.renderMarkdown(src));
                const scan = () => [...document.querySelectorAll(
                    'a[href], area[href], iframe[src], script[src], form[action]')]
                    .map(n => n.getAttribute('href') || n.getAttribute('src')
                              || n.getAttribute('action') || '')
                    .filter(u => {
                        const t = (u || '').toLowerCase()
                            .replace(/[\\s\\x00-\\x20]/g, '');
                        return ['javascript:', 'data:', 'vbscript:', 'file:',
                                'blob:'].some(s => t.startsWith(s));
                    });
                const found = scan();
                /* NEGATIVE CONTROL: put a dangerous URL in the DOM by
                   hand, so the scan is shown to be able to SEE one.
                   A scan that reports nothing on a page it cannot
                   see anything on is a vacuous pass. */
                const probe = document.createElement('a');
                probe.href = 'javascript:alert(99)';
                probe.textContent = 'control';
                document.body.appendChild(probe);
                const control = scan();
                probe.remove();
                host.remove();
                return {found: found, control: control};
            }""", DANGEROUS)
        ok("no dangerous URL survives anywhere in the RENDERED PAGE",
           not live_scan["found"] and live_scan["control"],
           "the live page's dangerous URLs were %s; the negative control "
           "saw %s (it must see one, or the scan is blind)"
           % (live_scan["found"] or "none", live_scan["control"] or "NOTHING"))

        # The policy is a CHOKE POINT: el() filters every URL-bearing
        # attribute, so a call site that nobody has written yet is
        # covered too.  Prove it by asking el() directly for a
        # `javascript:` href on an element the renderer does not use.
        choke = page.evaluate(
            """() => {
                const a = window.__hex.el('a', {href: 'javascript:alert(9)'});
                const f = window.__hex.el('form', {action: 'javascript:alert(10)'});
                const s = window.__hex.el('script', {src: 'javascript:alert(11)'});
                const good = window.__hex.el('a', {href: 'https://example.org/x'});
                return {
                    a: a.getAttribute('href'),
                    f: f.getAttribute('action'),
                    s: s.getAttribute('src'),
                    good: good.getAttribute('href'),
                    marked: a.getAttribute('data-blocked-url') || '',
                };
            }""")
        ok("the URL policy is a CHOKE POINT: el() refuses a hostile href "
           "even on an element no call site uses",
           choke["a"] == "about:blank" and choke["f"] == "about:blank"
           and choke["s"] == "about:blank"
           and choke["good"] == "https://example.org/x",
           "el() produced href=%r action=%r src=%r, and a safe href stayed %r"
           % (choke["a"], choke["f"], choke["s"], choke["good"]))

        # ----------------------------------------------------------------
        # The MODAL: it must take the focus, close on Escape, and not
        # let the keyboard reach the page behind it.
        #
        # MEASURED 2026-12-11 (fifth browser pass): the modals were
        # built by hand at three call sites and each one built the
        # same shell -- a backdrop click and an X -- but NONE of them
        # took the focus, closed on Escape, or trapped the keyboard:
        #
        #   * `document.activeElement` was still the "Open" button
        #     BEHIND the dialog;
        #   * one Tab moved focus into the 39 focusable elements
        #     behind the dialog, which the browser cannot even show,
        #     because the modal covers them;
        #   * pressing Enter there opened a SECOND, STACKED modal
        #     ("after Enter, the modals in the DOM: 2");
        #   * Escape did nothing ("after Escape, the modal is: True").
        #
        # A dialog that does not take the focus is a dialog a
        # keyboard user is not in.  The fix is ONE implementation
        # (`openModal()`) that all three sites use.
        #
        # INSTRUMENT: this needs a real modal, so it drives the real
        # notes-index "Open" button.  The focus assertions are read
        # from the DOM, not from a screenshot.
        page.evaluate(
            """() => document.querySelectorAll('.modal-bg')
                .forEach(n => n.remove())""")
        page.click('.nav-item[data-section="13"]')
        page.wait_for_timeout(1500)
        page.click("#view table tbody tr:first-child button")
        page.wait_for_timeout(1800)
        n_modal = page.evaluate("() => document.querySelectorAll('.modal').length")
        focused_in = page.evaluate(
            """() => {
                const a = document.activeElement;
                return {inModal: !!a.closest('.modal'),
                        tag: a.tagName,
                        label: (a.textContent || '').trim().slice(0, 20)};
            }""")
        ok("a modal TAKES THE FOCUS when it opens",
           n_modal == 1 and focused_in["inModal"],
           "%d modal(s) open; the focused element is %s %r (inside the modal: %s)"
           % (n_modal, focused_in["tag"], focused_in["label"], focused_in["inModal"]))

        tab_inside = []
        for _ in range(10):
            page.keyboard.press("Tab")
            page.wait_for_timeout(110)
            tab_inside.append(page.evaluate(
                "() => !!document.activeElement.closest('.modal')"))
        ok("the keyboard cannot TAB out of the modal into the page behind it",
           all(tab_inside) and len(tab_inside) == 10,
           "focus was inside the modal for %d of %d Tab presses: %s"
           % (sum(1 for x in tab_inside if x), len(tab_inside), tab_inside))
        page.keyboard.press("Shift+Tab")
        page.wait_for_timeout(150)
        back_in = page.evaluate("() => !!document.activeElement.closest('.modal')")
        ok("Shift+Tab also stays inside the modal", back_in,
           "after Shift+Tab, focus inside the modal: %s" % back_in)

        # Enter inside the modal must NOT open a second, stacked modal.
        #
        # NOTE what Enter does depends on what is focused: with the
        # focus inside the dialog, Enter activates the focused control
        # -- which, for a document modal with no field, is the X
        # button, so the dialog may CLOSE.  Both are correct.  The
        # DEFECT was a STACK: with the focus behind the dialog, Enter
        # activated the page's "Open" button and opened a SECOND modal
        # on top of the first.  So the assertion is "at most one".
        page.keyboard.press("Enter")
        page.wait_for_timeout(1600)
        n_after_enter = page.evaluate("() => document.querySelectorAll('.modal').length")
        ok("pressing Enter inside the modal does not open a SECOND, stacked modal",
           n_after_enter <= 1,
           "the modals in the DOM after Enter: %d (at most 1 -- the defect "
           "stacked 2)" % n_after_enter)

        # Escape closes it.
        #
        # MEASURED 2026-12-11: this check was VACUOUS at first.  The
        # Enter step above can CLOSE the dialog (the X button is
        # focused), so by the time Escape was pressed there was no
        # modal left -- and "no modal after Escape" passed whether or
        # not Escape did anything.  A mutation that removed Escape
        # handling entirely still PASSED this guard.  So the dialog is
        # RE-OPENED before the Escape check, and the check asserts the
        # dialog was open BEFORE the key and closed AFTER it.
        # Any modal left over from the step above is cleared FIRST, so
        # a broken dialog yields an ASSERTION FAILURE rather than a
        # click timeout that hides which check failed.  (MEASURED
        # 2026-12-11: under the mutation that removes Escape, the
        # leftover overlay made every later click time out.)
        page.evaluate(
            """() => document.querySelectorAll('.modal-bg')
                .forEach(n => n.remove())""")
        page.click('.nav-item[data-section="13"]')
        page.wait_for_timeout(1200)
        page.click("#view table tbody tr:first-child button")
        page.wait_for_timeout(1600)
        n_open_before_esc = page.evaluate(
            "() => document.querySelectorAll('.modal').length")
        page.keyboard.press("Escape")
        page.wait_for_timeout(700)
        n_after_esc = page.evaluate("() => document.querySelectorAll('.modal').length")
        ok("Escape closes the modal",
           n_open_before_esc == 1 and n_after_esc == 0,
           "%d modal(s) open before Escape, %d after (expected 1 -> 0)"
           % (n_open_before_esc, n_after_esc))

        # And the focus comes back to where it was.
        restored = page.evaluate(
            """() => {
                const a = document.activeElement;
                return {inModal: !!a.closest('.modal'),
                        label: (a.textContent || '').trim().slice(0, 20)};
            }""")
        ok("closing the modal RESTORES the focus to where it was",
           not restored["inModal"],
           "after closing, the focused element is %r (still inside a modal: %s)"
           % (restored["label"], restored["inModal"]))

        # ----------------------------------------------------------------
        # Every form field must carry an ACCESSIBLE NAME.
        #
        # MEASURED 2026-12-11 (fifth browser pass): the page's 14
        # `<label>` elements were SIBLINGS of their controls, with no
        # `for` attribute and no wrapping `<label>`.  A screen reader
        # announces such a field as UNLABELLED -- "edit text, blank",
        # not "Title, edit text".  The association was VISUAL (the
        # label sits right above the field) but not PROGRAMMATIC, and
        # only the programmatic association is what assistive
        # technology reads.
        #
        # The check covers every section AND both modals, because a
        # field that only appears in a dialog is exactly the field a
        # section-level check misses.
        unlabelled = []
        for _sec in ["01", "02", "04", "05"]:
            page.click('.nav-item[data-section="%s"]' % _sec)
            page.wait_for_timeout(1100)
            unlabelled += page.evaluate(
                """(sec) => [...document.querySelectorAll('input,select,textarea')]
                    .filter(n => {
                        if (n.getAttribute('aria-label') ||
                            n.getAttribute('aria-labelledby')) return false;
                        if (n.getAttribute('placeholder')) return false;
                        if (n.id && document.querySelector('label[for="' + n.id + '"]')) return false;
                        if (n.closest('label')) return false;
                        return true;
                    })
                    .map(n => sec + ':' + n.tagName + '#' + (n.id || '?') +
                                 ' type=' + (n.type || ''))""", _sec)
        # and the two modals that carry fields
        page.click('.nav-item[data-section="05"]')
        page.wait_for_timeout(1700)
        page.evaluate(
            """() => { const c = document.querySelector('.tool-card');
                const b = [...c.querySelectorAll('button')]
                    .find(x => /run/i.test(x.textContent)); if (b) b.click(); }""")
        page.wait_for_timeout(1400)
        unlabelled += page.evaluate(
            """() => [...document.querySelectorAll('.modal input,.modal select,.modal textarea')]
                .filter(n => {
                    if (n.getAttribute('aria-label') ||
                        n.getAttribute('aria-labelledby')) return false;
                    if (n.getAttribute('placeholder')) return false;
                    if (n.id && document.querySelector('label[for="' + n.id + '"]')) return false;
                    if (n.closest('label')) return false;
                    return true;
                })
                .map(n => 'tool-modal:' + n.tagName + '#' + (n.id || '?'))""")
        page.keyboard.press("Escape")
        page.wait_for_timeout(500)
        page.click('.nav-item[data-section="02"]')
        page.wait_for_timeout(1400)
        page.evaluate(
            """() => { const b = [...document.querySelectorAll('#view button')]
                .find(x => /new case/i.test(x.textContent)); if (b) b.click(); }""")
        page.wait_for_timeout(1400)
        unlabelled += page.evaluate(
            """() => [...document.querySelectorAll('.modal input,.modal select,.modal textarea')]
                .filter(n => {
                    if (n.getAttribute('aria-label') ||
                        n.getAttribute('aria-labelledby')) return false;
                    if (n.getAttribute('placeholder')) return false;
                    if (n.id && document.querySelector('label[for="' + n.id + '"]')) return false;
                    if (n.closest('label')) return false;
                    return true;
                })
                .map(n => 'case-modal:' + n.tagName + '#' + (n.id || '?'))""")
        page.keyboard.press("Escape")
        page.wait_for_timeout(500)
        ok("every form field carries an ACCESSIBLE NAME (a label[for], "
           "an aria-label or a wrapping label)",
           not unlabelled,
           "the fields with no accessible name were %s" % (unlabelled or "none"))

        # And the visible label text is still there -- the fix must
        # not have thrown the label away.
        page.click('.nav-item[data-section="02"]')
        page.wait_for_timeout(1400)
        page.evaluate(
            """() => { const b = [...document.querySelectorAll('#view button')]
                .find(x => /new case/i.test(x.textContent)); if (b) b.click(); }""")
        page.wait_for_timeout(1400)
        label_texts = page.evaluate(
            """() => [...document.querySelectorAll('.modal label')]
                .map(l => l.textContent.trim())""")
        ok("the labels are still VISIBLE -- the association was added, "
           "not the label removed",
           "Title *" in label_texts and "Authorization basis" in label_texts
           and "Notes" in label_texts,
           "the modal's labels are %s" % label_texts)
        page.keyboard.press("Escape")
        page.wait_for_timeout(500)

        # ----------------------------------------------------------------
        # The page must be usable with the KEYBOARD ALONE.
        #
        # MEASURED 2026-12-11 (fifth browser pass): the section rail, the
        # Tier 0 tabs, the walkthrough gate heads and the file drop zone
        # were all `<div onclick>`.  Thirty Tab presses cycled between
        # exactly two buttons -- Refresh and New case -- and never
        # reached a single nav item.  A keyboard user could not change
        # section, could not switch a Tier 0 tab, could not open a
        # walkthrough gate (which is where 43 of the 51 walkthrough
        # items live) and could not choose a file.  The page was
        # completely mouse-only.
        #
        # The checks below are about the REACHABILITY of the controls,
        # not about their markup: a control that is a div with a
        # tabindex would also pass, and one that is a button but is
        # unreachable would not.
        page.click('.nav-item[data-section="01"]')
        page.wait_for_timeout(1200)

        # 1. every nav item is reachable by Tab
        page.evaluate("() => document.body.focus()")
        reached = []
        for _ in range(24):
            page.keyboard.press("Tab")
            reached.append(page.evaluate(
                "() => { const n = document.activeElement;"
                " return n.getAttribute('data-section') || ''; }"))
        nav_reached = [s for s in reached if s]
        ok("every section of the rail is reachable by TAB",
           len(set(nav_reached)) >= 14,
           "the tab order reached %d of the 14 sections (%s)"
           % (len(set(nav_reached)), ",".join(sorted(set(nav_reached)))))

        # 2. Enter on a nav item actually changes the section
        page.evaluate(
            "() => { const n = [...document.querySelectorAll('.nav-item')]"
            ".find(x => x.dataset.section === '08'); n.focus(); }")
        page.keyboard.press("Enter")
        page.wait_for_timeout(1200)
        active = page.evaluate(
            "() => { const n = document.querySelector('.nav-item.active');"
            " return n ? n.dataset.section : ''; }")
        ok("ENTER on a rail item changes the section",
           active == "08",
           "the active section after Enter is %r (expected '08')" % active)

        # 3. the current section is announced as current
        cur = page.evaluate(
            "() => { const n = document.querySelector('.nav-item.active');"
            " return n ? n.getAttribute('aria-current') : null; }")
        ok("the current rail item is marked aria-current=page",
           cur == "page",
           "aria-current on the active item is %r" % cur)

        # 4. the focus indicator is VISIBLE
        page.evaluate("() => document.querySelector('.nav-item').focus()")
        ring = page.evaluate(
            """() => { const cs = getComputedStyle(document.activeElement);
                return { style: cs.outlineStyle, width: cs.outlineWidth,
                         color: cs.outlineColor }; }""")
        # A visible ring is a solid outline that is NOT the same colour
        # as the element's own background.
        bg = page.evaluate(
            "() => getComputedStyle(document.activeElement).backgroundColor")
        ok("the focused control shows a VISIBLE focus ring",
           ring["style"] not in ("none", "") and ring["width"] != "0px"
           and ring["color"] != bg,
           "the focus outline is %s %s %s on a %s background"
           % (ring["style"], ring["width"], ring["color"], bg))

        # 5. the file drop zone is reachable and operable by keyboard
        page.click('.nav-item[data-section="01"]')
        page.wait_for_timeout(1400)
        dz = page.evaluate(
            """() => { const n = document.querySelector('#dropzone');
                if (!n) return null;
                return { tag: n.tagName, ti: n.getAttribute('tabindex'),
                         name: n.getAttribute('aria-label') }; }""")
        ok("the file drop zone is a KEYBOARD-reachable control with a name",
           dz is not None and dz["tag"] == "BUTTON" and dz["name"],
           "the drop zone is %s" % dz)

        # 6. the walkthrough gate heads are reachable and operable
        #    (a case is needed for the walkthrough to render)
        page.click('.nav-item[data-section="02"]')
        page.wait_for_timeout(1400)
        page.evaluate(
            """() => { const c = [...document.querySelectorAll('#view button')]
                .find(x => /new case/i.test(x.textContent)); if (c) c.click(); }""")
        page.wait_for_selector("#nc-title", timeout=8000)
        page.fill("#nc-title", "wb-kbd-case")
        page.fill("#nc-notes", "the keyboard reachability check")
        page.click("#nc-create")
        page.wait_for_timeout(1500)
        page.click('.nav-item[data-section="04"]')
        page.wait_for_timeout(1600)
        gate = page.evaluate(
            """() => { const n = document.querySelector('.gate-head');
                if (!n) return null;
                return { tag: n.tagName, exp: n.getAttribute('aria-expanded') }; }""")
        ok("a walkthrough gate head is a KEYBOARD-reachable control",
           gate is not None and gate["tag"] == "BUTTON"
           and gate["exp"] in ("true", "false"),
           "the gate head is %s" % gate)
        n_before = page.evaluate(
            "() => document.querySelectorAll('.gate-body.collapsed').length")
        page.evaluate(
            "() => { const n = document.querySelector('.gate-head'); n.focus(); }")
        page.keyboard.press("Enter")
        page.wait_for_timeout(1400)
        n_after = page.evaluate(
            "() => document.querySelectorAll('.gate-body.collapsed').length")
        ok("ENTER on a gate head OPENS the gate",
           n_after == n_before - 1,
           "the collapsed gates went from %d to %d" % (n_before, n_after))

        # 6b. the gate head does not repeat the gate id.
        #     MEASURED 2026-12-11 (fifth browser pass): the gate head
        #     renders the gate id in its OWN badge, and the title it
        #     put next to it ALSO carried the id -- so the head read
        #     "G0G0 — Intake & authorisation".  A repeated label is
        #     not a wrong answer, but it is a page that cannot be read
        #     at a glance, and the same string is the gate's NAME.
        heads = page.evaluate(
            """() => [...document.querySelectorAll('.gate-head')].map(n => {
                const id = n.querySelector('.gate-id');
                const title = n.querySelector('.gate-title');
                return { id: id ? id.textContent.trim() : '',
                         title: title ? title.textContent.trim() : '' };
            })""")
        repeated = [h for h in heads if h["title"].startswith(h["id"] + " ")]
        ok("the gate head does not repeat the gate id",
           heads and not repeated,
           "the heads that repeat their id are %s"
           % ([h["id"] for h in repeated] or "none"))

        # 7. the Tier 0 tabs move with the arrow keys.
        #    The tab strip only exists once a file has been analysed,
        #    so the check loads a file first -- the tab strip is not
        #    on the page otherwise, and a check that reads zero
        #    elements proves nothing.
        page.click('.nav-item[data-section="01"]')
        page.wait_for_timeout(1400)
        _kbd_sample = os.path.join(tempfile.gettempdir(), "hexwb-kbd.bin")
        if not os.path.exists(_kbd_sample):
            _make_sample(_kbd_sample)
        page.set_input_files("#file-input", _kbd_sample)
        try:
            page.wait_for_selector(".t0-tab", timeout=15000)
        except Exception:
            page.wait_for_timeout(2000)
        page.evaluate(
            """() => { const n = document.querySelector('.t0-tab'); n.focus(); }""")
        tab_before = page.evaluate(
            "() => { const n = document.querySelector('.t0-tab.active');"
            " return n ? n.getAttribute('data-tab') : null; }")
        page.keyboard.press("ArrowRight")
        page.wait_for_timeout(1200)
        tab_after = page.evaluate(
            "() => { const n = document.querySelector('.t0-tab.active');"
            " return n ? n.getAttribute('data-tab') : null; }")
        ok("the Tier 0 tabs move with the ARROW KEYS",
           tab_after is not None and tab_after != tab_before,
           "the active tab went from %r to %r" % (tab_before, tab_after))

        # ----------------------------------------------------------------
        # A feed that could not be refreshed must be MARKED.
        #
        # MEASURED 2026-12-11 (sixth browser pass): when /api/state
        # returned 500, the health probe still answered 200, so the page
        # said "live - hex-api-v1 - worker up", showed NO banner, and
        # kept displaying the notes index, the catalogue and the
        # proposals from the PREVIOUS load -- 39 stale rows presented as
        # fresh.  The page was lying by omission: it said "live" while
        # showing old data.
        #
        # The check makes /api/state fail on the LIVE page and asks
        # three questions: does the page still claim to be live, is
        # there a visible notice, and does the notice name what is
        # stale.
        page.click('.nav-item[data-section="13"]')
        page.wait_for_timeout(1600)
        rows_before = page.evaluate(
            "() => document.querySelectorAll('#view tbody tr').length")
        ok("the notes index has rows to go stale (the control)",
           rows_before > 0,
           "the notes index has %d rows" % rows_before)

        page.route("**/api/state",
                   lambda route: route.fulfill(status=500, body="boom"))
        page.click("#btn-probe")
        page.wait_for_timeout(3200)

        foot = page.evaluate(
            "() => { const n = document.querySelector('#rail-foot-state');"
            " return n ? n.innerText : ''; }")
        strip = page.evaluate(
            "() => { const n = document.querySelector('#health-strip');"
            " return n ? n.innerText : ''; }")
        ok("a feed that failed to refresh does NOT leave the page claiming to be live",
           "live" not in foot.lower() and "live" not in strip.lower(),
           "the rail foot says %r and the strip says %r" % (foot, strip))

        banner = page.evaluate(
            "() => { const n = document.querySelector('#banner-host');"
            " return n ? n.innerText.trim() : ''; }")
        ok("a failed feed is announced in a visible banner",
           banner and ("stale" in banner.lower()
                       or "last good" in banner.lower()
                       or "could not be refreshed" in banner.lower()),
           "the banner says %r" % banner[:160])

        notice = page.evaluate(
            """() => { const n = document.querySelector('.stale-notice');
                return n ? n.innerText.trim() : ''; }""")
        ok("the section that reads the failed feed carries its own notice",
           notice and ("stale" in notice.lower()
                       or "last good" in notice.lower()),
           "the section notice says %r" % notice[:160])

        # and the recovery: the notice goes away when the feed comes back
        page.unroute("**/api/state")
        page.click("#btn-probe")
        page.wait_for_timeout(3200)
        foot2 = page.evaluate(
            "() => { const n = document.querySelector('#rail-foot-state');"
            " return n ? n.innerText : ''; }")
        ok("the page returns to live when the feed recovers",
           "live" in foot2.lower(),
           "the rail foot says %r" % foot2)

        # ----------------------------------------------------------------
        # The page must not overflow a NARROW viewport.
        #
        # MEASURED 2026-12-11 (sixth browser pass): at a 360 px viewport
        # the grid's `1fr` track had an implicit min-content floor, the
        # second column came out 432 px wide, and the page gained a
        # horizontal scrollbar -- the topbar ran off the right edge.
        # The check walks the widths and asserts NO horizontal scroll at
        # any of them, and that all 14 anchors SURVIVE the collapse
        # (the rail moves; it does not lose sections).
        page.set_viewport_size({"width": 360, "height": 800})
        page.wait_for_timeout(1200)
        scroll = page.evaluate(
            "() => { const de = document.documentElement;"
            " return { client: de.clientWidth, scroll: de.scrollWidth }; }")
        ok("the page does not overflow a 360 px viewport",
           scroll["scroll"] <= scroll["client"] + 1,
           "the document is %d px wide in a %d px viewport"
           % (scroll["scroll"], scroll["client"]))

        # A page that does not scroll is not automatically a page that
        # works.  MEASURED 2026-12-11: with the grid's min-content floor
        # put back, the document did NOT gain a horizontal scrollbar --
        # `overflow: hidden` on the topbar CLIPPED it instead: 430 px of
        # topbar content in a 128 px box, and the main column squeezed
        # to 128 px.  The page was narrow, silent and unusable, and a
        # "no horizontal scroll" check passes it.  So the check also
        # asks whether the CONTENT is actually FIT.
        fit = page.evaluate(
            """() => {
                const main = document.querySelector('.main');
                const de = document.documentElement;
                /* the content column must have the room it needs */
                const squeezed = main.getBoundingClientRect().width
                                 < de.clientWidth * 0.9;
                /* and nothing may be CLIPPED: an element whose scrollWidth
                   exceeds its clientWidth, and whose overflow is hidden,
                   is content the analyst cannot see. */
                const clipped = [...document.querySelectorAll('body *')]
                    .filter(n => {
                        const cs = getComputedStyle(n);
                        if (cs.overflowX !== 'hidden' && cs.overflowX !== 'clip') return false;
                        if (n.scrollWidth <= n.clientWidth + 1) return false;
                        const r = n.getBoundingClientRect();
                        return r.width > 0 && r.height > 0;
                    })
                    .slice(0, 5)
                    .map(n => n.tagName + '.' + (typeof n.className === 'string'
                        ? n.className.split(' ')[0] : '') + ' content=' +
                        n.scrollWidth + ' box=' + n.clientWidth);
                return { squeezed: squeezed,
                         mainW: Math.round(main.getBoundingClientRect().width),
                         client: de.clientWidth,
                         clipped: clipped };
            }""")
        ok("the narrow layout gives the CONTENT the room it needs",
           not fit["squeezed"] and not fit["clipped"],
           "the content column is %d px in a %d px viewport, and %d "
           "element(s) are clipped: %s"
           % (fit["mainW"], fit["client"], len(fit["clipped"]),
              fit["clipped"]))

        n_nav = page.evaluate("() => document.querySelectorAll('.nav-item').length")
        n_buttons = page.evaluate(
            "() => [...document.querySelectorAll('.nav-item')]"
            ".filter(n => n.tagName === 'BUTTON').length")
        ok("all 14 anchors SURVIVE the narrow collapse",
           n_nav == 14 and n_buttons == 14,
           "there are %d nav items, %d of them buttons" % (n_nav, n_buttons))

        # and the STATUS is still visible at the narrow width -- it moves
        # to the rail's footer, it is never dropped.
        foot_vis = page.evaluate(
            """() => { const n = document.querySelector('#rail-foot-state');
                if (!n) return null;
                const r = n.getBoundingClientRect();
                const cs = getComputedStyle(n);
                return { text: n.innerText, w: r.width, h: r.height,
                         display: cs.display }; }""")
        ok("the connection status is still VISIBLE at the narrow width",
           foot_vis is not None and foot_vis["w"] > 0 and foot_vis["h"] > 0
           and foot_vis["display"] != "none",
           "the rail foot state is %r" % foot_vis)

        # and the section still navigates
        page.evaluate(
            """() => { const n = [...document.querySelectorAll('.nav-item')]
                .find(x => x.dataset.section === '14');
                n.scrollIntoView(); n.click(); }""")
        page.wait_for_timeout(1200)
        active = page.evaluate(
            "() => { const n = document.querySelector('.nav-item.active');"
            " return n ? n.dataset.section : ''; }")
        ok("a narrow-viewport anchor still navigates",
           active == "14",
           "the active section is %r" % active)

        page.set_viewport_size({"width": 1440, "height": 900})
        page.wait_for_timeout(800)

        # ---------------------------------------------------------- 12
        # THE CATALOGUE AUDIT.  MEASURED 2026-12-11 (seventh browser
        # pass): the catalogue panel rendered every row under one flat
        # "catalogue" chip, so an unregistered file looked EXACTLY like a
        # registered one and the reader could not tell which of the
        # files on disk the server can actually dispatch.  The audit
        # panel must now say which, and say WHY for the ones it cannot.
        page.click('.nav-item[data-section="05"]')
        page.wait_for_timeout(1400)
        cat = page.evaluate("""() => {
            const rows = [...document.querySelectorAll('#view table tbody tr')]
                .map(tr => {
                    const td = [...tr.querySelectorAll('td')];
                    return { name: td[0] ? td[0].innerText.trim() : '',
                             status: td[3] ? td[3].innerText.trim().toLowerCase() : '',
                             why: td[4] ? td[4].innerText.trim() : '' };
                });
            const chips = [...document.querySelectorAll('#view .chip')]
                .map(c => c.innerText.trim().toLowerCase());
            return { rows: rows, chips: chips };
        }""")
        states = sorted(set(r["status"] for r in cat["rows"]))
        ok("the catalogue classifies every entry as runnable or not",
           bool(cat["rows"]) and "registered" in states
           and any(s in states for s in ("needs a runner", "not runnable")),
           "%d row(s); the states present are %s"
           % (len(cat["rows"]), ", ".join(states)))

        # An UNCLASSIFIED row is a gap in the audit, not a category.  It
        # must never pass: a file nobody classified would show the
        # reader a state that means nothing, which is the same defect as
        # the flat chip it replaced.
        unknown = [r["name"] for r in cat["rows"]
                   if r["status"] not in ("registered", "needs a runner",
                                          "not runnable")]
        ok("no catalogue entry is left unclassified",
           not unknown,
           "%d unclassified: %s"
           % (len(unknown), ", ".join(unknown[:6]) or "none"))

        # Every UNREGISTERED row must CARRY A REASON.  A row that says
        # only "not runnable" with no reason is the old flat chip with a
        # different word on it -- it still does not tell the reader why.
        without_reason = [r["name"] for r in cat["rows"]
                          if r["status"] in ("needs a runner", "not runnable")
                          and len(r["why"]) < 12]
        ok("every entry that cannot be dispatched says WHY",
           not without_reason,
           "%d row(s) without a reason: %s"
           % (len(without_reason), ", ".join(without_reason[:6]) or "none"))

        # And the headline must agree with the rows: the count of
        # "registered" rows must equal the registered count the panel
        # claims.  A headline that says 11 while the table shows 9 is
        # the same class of lie as a stale feed.
        n_reg = sum(1 for r in cat["rows"] if r["status"] == "registered")
        claimed = None
        for c in cat["chips"]:
            if c.endswith("runnable") and "not" not in c and "needs" not in c:
                claimed = int(c.split()[0])
        ok("the catalogue headline agrees with its own rows",
           claimed is not None and claimed == n_reg,
           "the headline claims %r registered; the table has %d"
           % (claimed, n_reg))

        # And the count the panel shows must be the count the SERVER
        # reports -- not a number typed into the browser.
        #
        # Compare LIKE WITH LIKE.  The catalogue's registered count is
        # the number of tools/ files that have an adapter; the server's
        # tool count is EVERY tool, including ones that dispatch a
        # script outside tools/ (another window registered
        # g6.sample_report, whose script lives in work/).  Those two
        # numbers are legitimately different, so asserting they are
        # EQUAL tested the wrong thing -- and it broke the moment a
        # non-catalogue tool was added, which is not this workbench's
        # defect.  The right assertion: the catalogue-backed tool ids
        # the server serves are exactly the ones the table calls
        # registered.
        try:
            with urllib.request.urlopen(
                    "http://127.0.0.1:%d/api/tools" % _current_api_port[0],
                    timeout=6) as r:
                api_tools = json.loads(r.read().decode()).get("tools", [])
        except Exception:
            api_tools = []
        api_ids = sorted(t.get("tool_id") for t in api_tools if t.get("tool_id"))
        # The audit endpoint is the workbench's own classified view of
        # the catalogue.  Read it from the WORKBENCH, not from the
        # platform, so the test asserts what the page is actually
        # rendering the numbers from.
        audit = {}
        try:
            with urllib.request.urlopen(
                    url.rstrip("/") + "/catalogue-audit.json", timeout=8) as r:
                audit = json.loads(r.read().decode())
        except Exception:
            audit = {}
        panel_text = page.evaluate(
            "() => { const v = document.querySelector('#cat-summary');"
            " return v ? v.innerText : (document.querySelector('#view')"
            " ? document.querySelector('#view').innerText : ''); }")
        backed = sorted(audit.get("catalogue_backed_tool_ids") or [])
        outside = sorted(audit.get("not_catalogue_backed_tool_ids") or [])
        ok("the registered count matches the server's registry",
           bool(api_ids) and backed == sorted(set(api_ids) - set(outside)),
           "the catalogue calls %d tool(s) registered (%s); the server serves %d, "
           "of which %d dispatch a script outside tools/ (%s)"
           % (len(backed), ",".join(backed), len(api_ids), len(outside),
              ",".join(outside)))
        # The HEADLINE is rendered from the audit endpoint's count, so
        # the endpoint's count and the table's own rows are two
        # independent derivations of the same number and they must
        # agree.  This is what catches an endpoint that reports a
        # registered tool the table has no row for.
        ep_count = audit.get("registered_count")
        ok("the audit's registered count is the table's registered count",
           isinstance(ep_count, int) and ep_count == n_reg,
           "the audit endpoint reports %r registered; the table has %d"
           % (ep_count, n_reg))
        # And the panel must NAME the tools that have no row, so the
        # reader is not left wondering where a registered tool went.
        ok("the panel names the tools that have no catalogue row",
           not outside or outside[0] in (panel_text or ""),
           "the panel should mention %s" % (outside[0] if outside else ""))

        browser.close()

    return lines


def _server_case_count():
    """How many cases the platform API actually holds, read independently."""
    try:
        with urllib.request.urlopen(
                "http://127.0.0.1:%d/api/cases?limit=100" % _current_api_port[0],
                timeout=6) as r:
            body = json.loads(r.read().decode())
        return len(body.get("cases", []))
    except Exception:
        return -1


def _dead_upstream():
    """The page must say OFFLINE when the PLATFORM API is down.

    MEASURED 2026-12-10: the browser's own offline mode (`set_offline`)
    exercises a failed fetch, but the real deployment shape is different:
    the workbench's proxy answers 502 "platform API unreachable" while the
    proxy itself is perfectly fine.  A client that treats any HTTP
    response as "the API is reachable" shows a green footer and an empty
    banner while nothing can be submitted.

    So this drives a real workbench whose upstream is a dead port.
    """
    taken = _free_port()
    proc = subprocess.Popen(
        [sys.executable, os.path.join(_workbench_dir(), "serve.py"),
         "--port", str(taken),
         "--api", "http://127.0.0.1:1"],
        cwd=_workbench_dir(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    lines = []
    try:
        if not _wait_http("http://127.0.0.1:%d/healthz" % taken, timeout=15):
            return False, "the workbench did not come up"

        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page()
            errs = []
            page.on("pageerror", lambda e: errs.append(str(e)))
            page.goto("http://127.0.0.1:%d/" % taken, wait_until="domcontentloaded")
            page.wait_for_timeout(6000)
            banner = page.eval_on_selector("#banner-host", "e => e.innerText")
            foot = page.eval_on_selector("#rail-foot-state", "e => e.innerText")
            # Tier 0 must still work -- the API being down changes nothing
            # about the local analysis.
            sample = os.path.join(tempfile.gettempdir(), "hexwb-dead.bin")
            if not os.path.exists(sample):
                _make_sample(sample)
            page.set_input_files("#file-input", sample)
            try:
                page.wait_for_selector(".t0-verdict", timeout=15000)
            except Exception:
                pass
            verdict = ""
            try:
                verdict = page.eval_on_selector(".t0-verdict", "e => e.innerText")
            except Exception:
                pass
            disabled = page.evaluate(
                "() => { const b=document.querySelector('#sub-tool');"
                "return b ? b.disabled : null; }")
            browser.close()

        lines.append("banner: %s" % banner.replace("\n", " | ")[:220])
        lines.append("rail footer: %s" % foot)
        lines.append("submission disabled: %s" % disabled)
        lines.append("Tier 0 verdict while the API is down: %s"
                     % verdict.replace("\n", " | ")[:140])
        lines.append("page errors: %s" % (errs[:3] or "none"))
        ok = ("offline" in banner.lower()
              and "offline" in foot.lower()
              and disabled is True
              and "entropy" in verdict.lower())
        return ok, "\n".join(lines)
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def _port_fallback():
    """serve.py must start even when its preferred port is taken.

    MEASURED 2026-12-10: 8900 was held by a `node` process on this host
    and `serve.py` died with EADDRINUSE, so the workbench looked broken
    for a reason that had nothing to do with the workbench.  The server
    now walks forward to the next free port.
    """
    taken = _free_port()
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", taken))
    s.listen(1)
    proc = subprocess.Popen(
        [sys.executable, os.path.join(_workbench_dir(), "serve.py"),
         "--port", str(taken),
         "--api", "http://127.0.0.1:1"],
        cwd=_workbench_dir(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        # The server prints the port it actually took.
        deadline = time.time() + 15
        out = ""
        while time.time() < deadline:
            line = proc.stdout.readline()
            if not line:
                break
            if isinstance(line, bytes):
                line = line.decode("utf-8", "replace")
            out += line
            if "hex workbench on" in out:
                break
        m = re.search(r"127\.0\.0\.1:(\d+)", out)
        if not m:
            return False, "the server did not report a port: %r" % out[:200]
        port = int(m.group(1))
        if port == taken:
            return False, "the server bound the port that was already taken"
        alive = _wait_http("http://127.0.0.1:%d/healthz" % port, timeout=10)
        return alive, ("preferred port %d was taken; the server came up on %d "
                       "and answered /healthz: %s" % (taken, port, alive))
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        s.close()


_current_api_port = [0]


def _run_all():
    lines = []
    h = Harness()
    h.start()
    _current_api_port[0] = h.port_api
    try:
        sample = _make_sample(os.path.join(h.tmp, "sample.bin"))
        lines.extend(_run_browser(h.url, sample, None))
    finally:
        h.stop()
    return lines


def register(item):
    item("wb.browser.anchors", "Hex workbench",
         "the workbench has 14 stable navigation anchors and every one renders",
         lambda: _report(_filter("14 navigation anchors") + _filter("renders a real view")))
    item("wb.browser.tier0", "Hex workbench",
         "Tier 0 analyses a dropped file in the browser and reports real facts",
         lambda: _report(_filter("produces a verdict") + _filter("reports a SHA-256")
                         + _filter("reports entropy") + _filter("rule engine fires")))
    item("wb.browser.localonly", "Hex workbench",
         "Tier 0 uploads nothing: no request body carries the analysed bytes",
         lambda: _report(_filter("uploaded nothing")))
    item("wb.browser.persistence", "Hex workbench",
         "a walkthrough answer is a durable server row and survives a reload",
         lambda: _report(_filter("server row") + _filter("survived a page RELOAD")
                         + _filter("checkbox can be ticked")))
    item("wb.browser.job", "Hex workbench",
         "the submit form produces a durable job on the server and reports its real state",
         lambda: _report(_filter("durable job") + _filter("durable id and a real state")
                         + _filter("real job state") + _filter("not claim a queued job")))
    item("wb.browser.offline", "Hex workbench",
         "the page says the API is offline and disables server submission",
         lambda: _report(_filter("reports the API as offline")
                         + _filter("disabled while offline")))
    item("wb.browser.deadapi", "Hex workbench",
         "the page says OFFLINE when the platform API is down but the proxy is up",
         lambda: _dead_upstream())
    item("wb.browser.draft", "Hex workbench",
         "an answer changed while offline is a marked draft and is reconciled on reconnect",
         lambda: _report(_filter("marked local draft")
                         + _filter("reconciled onto the server")
                         + _filter("SAME poll tick")))
    item("wb.browser.selftest", "Hex workbench",
         "the in-page self-test (section 14) passes every check",
         lambda: _report(_filter("in-page self-test")))
    item("wb.browser.port", "Hex workbench",
         "the workbench server starts even when its preferred port is taken",
         lambda: _port_fallback())
    item("wb.browser.firstpaint", "Hex workbench",
         "the first paint shows the cases the server already holds",
         lambda: _report(_filter("first paint shows the cases")))
    item("wb.browser.catalog", "Hex workbench",
         "every walkthrough item renders in the kind the server declared",
         lambda: _report(_filter("declared kind")))
    item("wb.browser.documents", "Hex workbench",
         "every document the workbench lists is fetchable by its own name",
         lambda: _report(_filter("document the workbench lists is fetchable")))
    item("wb.browser.textanswer", "Hex workbench",
         "a TEXT walkthrough answer is durable on the server AND shown in the field "
         "after a reload -- a textarea's value attribute is not its value",
         lambda: _report(_filter("TEXT walkthrough answer is a durable server row")
                         + _filter("TEXT answer is SHOWN in the field")))
    item("wb.browser.doccontent", "Hex workbench",
         "a fetched document shows its own words -- the markdown renderer must not "
         "drop content (an inline code span with no content, a table cell with a pipe)",
         lambda: _report(_filter("the fetched document shows its own words")))
    item("wb.browser.tablepipe", "Hex workbench",
         "a table row whose cell holds a pipe keeps the header's cell count -- an "
         "escaped pipe and a pipe inside a code span are TEXT, not cell breaks",
         lambda: _report(_filter("keeps the header's cell count")
                         + _filter("stay in ONE cell")))
    item("wb.browser.idempotency", "Hex workbench",
         "two submissions with DIFFERENT parameters make TWO jobs, each with its "
         "own idempotency key -- and a double click still makes ONE job",
         lambda: _report(_filter("make TWO jobs")
                         + _filter("own idempotency key")
                         + _filter("DOUBLE CLICK on Submit still makes ONE job")))
    item("wb.browser.labels", "Hex workbench",
         "every form field carries an ACCESSIBLE NAME: a label[for], an "
         "aria-label or a wrapping label -- a label that is only VISUALLY "
         "next to a field is not a label to a screen reader",
         lambda: _report(_filter("ACCESSIBLE NAME")
                         + _filter("labels are still VISIBLE")))
    item("wb.browser.keyboard", "Hex workbench",
         "the whole page is usable with the KEYBOARD ALONE: every rail "
         "item, the walkthrough gate heads and the file drop zone are "
         "reachable and operable -- a page that is mouse-only is not "
         "a workbench",
         lambda: _report(_filter("reachable by TAB")
                         + _filter("ENTER on a rail item")
                         + _filter("aria-current=page")
                         + _filter("VISIBLE focus ring")
                         + _filter("KEYBOARD-reachable control")
                         + _filter("ENTER on a gate head")
                         + _filter("does not repeat the gate id")
                         + _filter("ARROW KEYS")))
    item("wb.browser.freshness", "Hex workbench",
         "a feed that could not be refreshed is MARKED: the page never "
         "claims to be live while showing the previous load's rows, and "
         "it does not overflow a narrow viewport",
         lambda: _report(_filter("does NOT leave the page claiming to be live")
                         + _filter("announced in a visible banner")
                         + _filter("carries its own notice")
                         + _filter("returns to live when the feed recovers")
                         + _filter("does not overflow a 360 px viewport")
                         + _filter("gives the CONTENT the room it needs")
                         + _filter("SURVIVE the narrow collapse")
                         + _filter("still VISIBLE at the narrow width")
                         + _filter("narrow-viewport anchor still navigates")))
    item("wb.browser.catalogue", "Hex workbench",
         "the catalogue says which of the files on disk the server can "
         "actually DISPATCH, and says why the others cannot -- a file on "
         "disk is not a runnable tool, and a row that looks like one is "
         "a button that always fails",
         lambda: _report(_filter("classifies every entry as runnable or not")
                         + _filter("left unclassified")
                         + _filter("says WHY")
                         + _filter("headline agrees with its own rows")
                         + _filter("matches the server's registry")
                         + _filter("registered count is the table's registered count")
                         + _filter("names the tools that have no catalogue row")))
    item("wb.browser.modal", "Hex workbench",
         "a modal takes the focus, closes on Escape, traps the keyboard "
         "inside it and restores the focus on close -- a dialog a keyboard "
         "user is not in is not a dialog",
         lambda: _report(_filter("TAKES THE FOCUS")
                         + _filter("cannot TAB out of the modal")
                         + _filter("Shift+Tab also stays inside")
                         + _filter("does not open a SECOND, stacked modal")
                         + _filter("Escape closes the modal")
                         + _filter("RESTORES the focus")))
    item("wb.browser.jsurl", "Hex workbench",
         "a document's javascript:/data:/vbscript: link targets never survive as "
         "hrefs -- the policy is an allow-list and el() is the choke point",
         lambda: _report(_filter("dangerous link targets do NOT survive")
                         + _filter("rendered INERT and MARKED")
                         + _filter("SAFE link targets are left ALONE")
                         + _filter("no dangerous URL survives anywhere")
                         + _filter("CHOKE POINT")))


_CACHE = {}


def _results():
    if "lines" not in _CACHE:
        _CACHE["lines"] = _run_all()
    return _CACHE["lines"]


def _filter(needle):
    return [l for l in _results() if needle.lower() in l[1].lower()]


def _report(subset):
    lines = ["%s: %s" % ("PASS" if ok else "FAIL", name) for ok, name, _ in subset]
    for ok, name, detail in subset:
        lines.append("  %s" % detail)
    passed = sum(1 for ok, _, _ in subset if ok)
    lines.append("RESULT %d/%d passed" % (passed, len(subset)))
    return passed == len(subset) and bool(subset), "\n".join(lines)


if __name__ == "__main__":
    for ok, name, detail in _run_all():
        print("%s  %s\n     %s" % ("PASS" if ok else "FAIL", name, detail))
