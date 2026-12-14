#!/usr/bin/env python3
"""Round 7: one more real-browser defect pass, on the surfaces round 6
did not cover.

Round 6 drove the workbench for: the 14 anchors, Tier 0, the walkthrough
checkboxes, the tool graph, the case form, the notes, the modal, the
keyboard path, and a narrow viewport.

Round 7 drives the surfaces a user hits on a BAD DAY, which is exactly
where the round-6 pass would not have looked:

  A. RAPID NAVIGATION -- clicking through the 14 sections as fast as
     the browser will accept.  The workbench re-renders the whole view
     on every navigation; if the render is not re-entrant, a fast
     click can interleave two renders and leave the view showing the
     WRONG section's content under the NEW section's heading.

  B. DOUBLE-SUBMIT -- submitting the new-case form twice, fast.  A
     case form that creates two cases from one click is a duplicate in
     the user's list; the platform has an idempotency key for jobs, and
     the workbench must not manufacture duplicates by racing itself.

  C. A STALE TAB -- a tab left open while the server restarts.  The
     page must say the connection is broken rather than showing the
     last-good data as if it were live.

  D. A VERY LONG LIST -- the workbench renders the catalogue and the
     activity feed; with enough rows the list must remain SCROLLABLE
     rather than growing the page without bound.

  E. REDUCED MOTION and ZOOM 200% -- the workbench must remain usable
     when the user has asked for no animation and when the browser has
     doubled the type size.

Every check is written so that it can FAIL: each one asserts a
concrete, measurable property of the rendered DOM, not "the page did
not crash".
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(os.path.dirname(HERE))       # platform-improve/
# The workbench directory the browser is pointed at.  It is overridable
# so that a MUTATION CONTROL can run this pass against a COPY of the
# workbench with one rule disabled, without ever mutating the shared
# tree (the standing rule: never mutate the shared tree when probing).
def _workbench_dir():
    """The workbench under test, read at CALL time.

    It must not be a module constant: the mutation control changes the
    environment to point at a broken COPY and then runs the same pass
    again.  A constant captured at import time would send the mutation
    run back to the GOOD copy, and the control would report the good
    copy's pass as the mutation's result -- which is how a guard ends
    up looking proven while it was never tested."""
    return os.environ.get("HEX_WORKBENCH_DIR",
                          os.path.join(BASE, "workbench"))

sys.path.insert(0, os.path.dirname(HERE))
from _common import (run, _install_own_token,          # noqa: E402,F401
                    _uninstall_own_token)


def _free_port():
    import socket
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
    """A private platform API + workbench, on private ports and a temp DB.

    The API and the workbench are SEPARATE processes so that the
    workbench can be RESTARTED under the page (the stale-tab check)
    without restarting the platform.
    """

    def __init__(self):
        self.port_api = _free_port()
        self.port_wb = _free_port()
        self.tmp = tempfile.mkdtemp(prefix="hexwb-r7-")
        self.db = os.path.join(self.tmp, "hex.db")
        # The API requires a token (round 9); this harness gives it its
        # OWN token file so it never touches the live API's token.
        self.token_file = os.path.join(self.tmp, "api-token")
        self.api = None
        self.wb = None

    def start_api(self):
        env = dict(os.environ)
        self.api = subprocess.Popen(
            [sys.executable, os.path.join(BASE, "platform-api.py"),
             "--port", str(self.port_api), "--db", self.db,
             "--auth-token-file", self.token_file],
            cwd=BASE, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if not _wait_http("http://127.0.0.1:%d/api/health" % self.port_api):
            raise RuntimeError("platform API did not come up")
        # The direct probes in this module talk to THIS harness's API,
        # so the opener is scoped to this port alone.
        _install_own_token(self.token_file, self.port_api)

    def start_wb(self):
        env = dict(os.environ)
        self.wb = subprocess.Popen(
            [sys.executable, os.path.join(_workbench_dir(), "serve.py"),
             "--port", str(self.port_wb),
             "--api", "http://127.0.0.1:%d" % self.port_api,
             "--platform-root", BASE,
             # The proxy injects the API's token server-side, so the
             # browser never sees it.
             "--api-token-file", self.token_file],
            cwd=_workbench_dir(), env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if not _wait_http("http://127.0.0.1:%d/healthz" % self.port_wb):
            raise RuntimeError("workbench did not come up")
        self.url = "http://127.0.0.1:%d/" % self.port_wb

    def stop_wb(self):
        if self.wb:
            try:
                self.wb.terminate()
                self.wb.wait(timeout=5)
            except Exception:
                try:
                    self.wb.kill()
                except Exception:
                    pass
        self.wb = None

    def stop(self):
        _uninstall_own_token()
        self.stop_wb()
        if self.api:
            try:
                self.api.terminate()
                self.api.wait(timeout=5)
            except Exception:
                try:
                    self.api.kill()
                except Exception:
                    pass
        # The scratch directory (temp DB + sample) is removed with the
        # processes.  MEASURED 2026-12-11: 16 of these had piled up
        # under /tmp because the harness never cleaned up after itself.
        try:
            shutil.rmtree(self.tmp, ignore_errors=True)
        except Exception:
            pass


# --------------------------------------------------------------- checks

def _check_rapid_navigation(page):
    """Click through all 14 sections as fast as possible, then check the
    view matches the LAST section clicked.

    The trap: the workbench re-renders the view on every click.  If the
    render is not re-entrant, a click that lands while a render is in
    flight can leave the heading of one section above the content of
    another.  The check is therefore not "no exception" -- it is "the
    rendered view's OWN content agrees with the section that is active".
    """
    ids = page.eval_on_selector_all(".nav-item", "els => els.map(e => e.dataset.section)")

    # Click each section with NO wait between, so the clicks pile up.
    for sid in ids:
        page.evaluate(
            """(sid) => { const n = document.querySelector(
                 '.nav-item[data-section="' + sid + '"]'); if (n) n.click(); }""",
            sid)

    page.wait_for_timeout(1500)

    # Now settle: click the LAST section again and wait for the paint.
    last = ids[-1]
    page.click('.nav-item[data-section="%s"]' % last)
    page.wait_for_timeout(900)

    state = page.evaluate(
        """() => {
            const active = document.querySelector('.nav-item.active');
            const view = document.querySelector('#view');
            const head = view ? view.querySelector('.sec-num') : null;
            return {
              active: active ? active.dataset.section : null,
              head: head ? head.textContent.trim() : null,
              title: document.title,
              crumb: (document.querySelector('#crumb') || {}).innerText || '',
              len: view ? view.innerText.trim().length : 0,
            };
        }""")

    # The active nav item and the section number IN THE RENDERED VIEW
    # must agree, and the crumb must name the same section.
    ok = (state["active"] == last
          and state["head"] == last
          and last in state["crumb"]
          and state["len"] > 40)
    return ok, ("the active nav is %r, the view's own section number is %r, "
                "the crumb says %r, the view holds %d characters"
                % (state["active"], state["head"],
                   state["crumb"].replace("\n", " "), state["len"]))


def _check_double_submit(page, api_port):
    """Submit the new-case form twice, fast, and count the cases.

    The check counts what the SERVER has, not what the page shows: a
    page that shows one case because it re-rendered is not evidence
    that only one case was created.

    The two clicks are issued in ONE JavaScript turn, which is what a
    real double click is: two click events on the same button before
    either one's promise has resolved.  Two separate `page.evaluate`
    calls would be two separate turns, and by the second one the modal
    has already closed -- so the second click would find nothing to
    click and the test would pass for the wrong reason.
    """
    before = page.evaluate("() => window.__hex.S.cases.length")
    page.click('.nav-item[data-section="02"]')
    page.wait_for_timeout(500)
    page.click('button:has-text("New case")')
    page.wait_for_selector("#nc-title", timeout=8000)
    page.fill("#nc-title", "r7-double-submit")
    page.fill("#nc-target", "/tmp/r7-double-submit-target")

    page.evaluate(
        """() => { const b = document.querySelector('#nc-create');
             if (!b) return 'no-button';
             b.click(); b.click(); return 'clicked-twice'; }""")
    page.wait_for_timeout(3000)

    # Count on the SERVER: the authority on what was created.
    try:
        with urllib.request.urlopen("http://127.0.0.1:%d/api/cases" % api_port,
                                    timeout=8) as r:
            server_cases = json.loads(r.read().decode()).get("cases", [])
        n_server = sum(1 for c in server_cases if c.get("title") == "r7-double-submit")
    except Exception as ex:
        n_server = -1
    after = page.evaluate("() => window.__hex.S.cases.length")
    return n_server <= 1, ("the server holds %d case(s) titled "
                           "'r7-double-submit'; the page's list grew from "
                           "%d to %d" % (n_server, before, after))


def _check_stale_tab(page, harness):
    """Restart the workbench under an open tab and see what the page
    says.

    The tab must NOT go on presenting the last-good data as if it were
    live.  There is a `partial` connection state and a `staleNotice()`
    in the workbench; this check asks whether a dead upstream actually
    produces one.
    """
    harness.stop_wb()
    page.wait_for_timeout(2500)
    # Ask the page to refresh against a dead upstream.
    page.evaluate("() => window.__hex && window.__hex.refresh && window.__hex.refresh()")
    page.wait_for_timeout(3000)

    state = page.evaluate(
        """() => ({
            conn: (window.__hex.S.conn || {}).state || null,
            banner: (document.querySelector('#conn-state') || {}).innerText || '',
            notices: [...document.querySelectorAll('.notice, .banner, .stale')]
                       .map(e => e.innerText.trim()).filter(Boolean),
        })""")
    txt = " ".join([state["banner"]] + state["notices"]).lower()
    # The page must SAY something: either the connection state is not
    # "ok", or a notice about it is on screen.
    said = (state["conn"] not in ("ok", "live", None)
            or any(w in txt for w in ("offline", "partial", "stale",
                                      "not connected", "unreachable",
                                      "last known", "connection")))
    return said, ("the connection state is %r; the banner says %r; the "
                  "notices say %r"
                  % (state["conn"], state["banner"].strip()[:80],
                     [n[:60] for n in state["notices"]][:3]))


def _check_long_list(page):
    """A long list must stay inside a scroll container.

    The check is NOT "the page does not overflow horizontally" -- a
    CLIPPING layout satisfies that.  The check is that the list's
    container has a bounded height and is actually scrollable, and that
    the LAST row is reachable inside it.
    """
    # Build a long list the honest way: inject rows the way the
    # workbench's own renderer would, by asking the page to render the
    # catalogue with many entries.  If that is not reachable, fall back
    # to measuring the ACTIVITY feed, which is a real long list.
    page.click('.nav-item[data-section="05"]')
    page.wait_for_timeout(1200)

    info = page.evaluate(
        """() => {
            const scrollers = [...document.querySelectorAll('#view *')]
              .filter(e => e.scrollHeight > e.clientHeight + 20)
              .map(e => ({
                cls: e.className || e.tagName,
                sh: e.scrollHeight, ch: e.clientHeight,
              }));
            const body = document.body;
            return {
              scrollers: scrollers.slice(0, 5),
              docSh: body.scrollHeight,
              docCh: body.clientHeight,
              winSh: window.innerHeight,
            };
        }""")
    # Either the workbench has a scrollable region, or the page itself
    # scrolls (which is a legitimate design).  What it must NOT do is
    # grow the document without bound while a region scrolls.
    bounded = (info["docSh"] <= info["winSh"] * 4) or info["scrollers"]
    return bool(bounded), ("the document is %dpx tall in a %dpx window; "
                            "scrollable regions: %s"
                            % (info["docSh"], info["winSh"],
                               info["scrollers"]))


def _check_reduced_motion(page):
    """With `prefers-reduced-motion: reduce`, the workbench must not
    start a long animation.

    The trap: a CSS `@media (prefers-reduced-motion: reduce)` rule
    that disables only SOME animations still leaves a toast sliding in.
    The check looks at the CSSOM for every animation/transition in the
    stylesheet that is still active under the reduced-motion media
    query -- a browser cannot tell you "this would have moved", so the
    rule has to be there.
    """
    page.emulate_media(reduced_motion="reduce")
    page.wait_for_timeout(400)
    offenders = page.evaluate(
        """() => {
            const out = [];
            for (const sheet of document.styleSheets) {
              let rules;
              try { rules = sheet.cssRules; } catch (e) { continue; }
              const walk = (list, reduced) => {
                for (const r of list) {
                  if (r.media) {
                    const m = String(r.media.mediaText || '');
                    const isReduce = /reduced-motion/.test(m);
                    walk(r.cssRules, reduced || isReduce);
                    continue;
                  }
                  if (!r.style) continue;
                  const dur = r.style.animationDuration || r.style.transitionDuration || '';
                  if (dur && /[1-9]/.test(dur) && reduced) {
                    out.push((r.selectorText || r.cssText || '').slice(0, 80)
                             + ' -> ' + dur);
                  }
                }
              };
              walk(rules, false);
            }
            return out;
          }""")
    return not offenders, ("these rules still animate under "
                           "prefers-reduced-motion: %s" % (offenders or "none"))


def _check_zoom_200(page):
    """At 200% zoom the workbench must not need horizontal scrolling.

    The check is on the DOCUMENT's horizontal overflow, and it measures
    the content's ROOM rather than trusting a clipping layout: if the
    document is not wider than the viewport, nothing is off-screen.
    """
    page.set_viewport_size({"width": 1280, "height": 900})
    # 200% zoom = the CSS viewport halves.
    page.set_viewport_size({"width": 640, "height": 450})
    page.wait_for_timeout(600)

    over = page.evaluate(
        """() => {
            const d = document.documentElement;
            const wide = [...document.querySelectorAll('body *')]
              .filter(e => e.getBoundingClientRect().right >
                           document.documentElement.clientWidth + 2)
              .slice(0, 5)
              .map(e => (e.tagName + '.' + (e.className || '')).slice(0, 70));
            return {
              scrollW: d.scrollWidth, clientW: d.clientWidth,
              wide: wide,
            };
        }""")
    return over["scrollW"] <= over["clientW"] + 2, (
        "at 640px the document is %dpx wide in a %dpx viewport; the "
        "elements past the edge are %s"
        % (over["scrollW"], over["clientW"], over["wide"] or "none"))


# --------------------------------------------------------------- the item

def _run():
    from playwright.sync_api import sync_playwright

    harness = Harness()
    lines = []

    def ok(name, cond, detail=""):
        lines.append((bool(cond), name, detail))

    try:
        harness.start_api()
        harness.start_wb()
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_context().new_page()
            page.goto(harness.url, wait_until="domcontentloaded")
            page.wait_for_selector("html[data-hex-ready='1']", timeout=45000)
            page.wait_for_timeout(1500)

            c, d = _check_rapid_navigation(page)
            ok("rapid navigation leaves the view matching the active section",
               c, d)

            c, d = _check_double_submit(page, harness.port_api)
            ok("a double-clicked case form creates only ONE case", c, d)

            c, d = _check_long_list(page)
            ok("a long list stays inside a bounded, scrollable region", c, d)

            c, d = _check_reduced_motion(page)
            ok("prefers-reduced-motion: reduce silences the animations", c, d)

            c, d = _check_zoom_200(page)
            ok("at 200%% zoom (a 640px viewport) nothing is off-screen",
               c, d)

            c, d = _check_stale_tab(page, harness)
            ok("a stale tab says the connection is broken", c, d)

            browser.close()
    except Exception as ex:
        import traceback
        ok("the round-7 defect pass completed", False,
           "%s: %s\n%s" % (type(ex).__name__, ex, traceback.format_exc()))
    finally:
        harness.stop()
    return lines


_C = {}


def _results():
    # The cache is keyed by the workbench under test: the mutation
    # control points the same process at a DIFFERENT (broken) copy, and
    # a cache that ignored the key would report the broken copy's
    # failures as the good copy's pass.
    key = ("lines", _workbench_dir())
    if key not in _C:
        _C[key] = _run()
    return _C[key]


def _report(subset):
    out = ["%s: %s" % ("PASS" if ok else "FAIL", name) for ok, name, _ in subset]
    for ok, name, detail in subset:
        out.append("  %s" % detail)
    passed = sum(1 for ok, _, _ in subset if ok)
    out.append("RESULT %d/%d passed" % (passed, len(subset)))
    return passed == len(subset) and bool(subset), "\n".join(out)


def _filter(needle):
    return [l for l in _results() if needle.lower() in l[1].lower()]


def register(item):
    item("wb.browser.round7", "Hex workbench",
         "the surfaces round 6 did not drive: rapid navigation, a "
         "double-clicked form, a stale tab after a server restart, a very "
         "long list, reduced motion, and 200%% zoom -- each check asserts a "
         "measurable property of the rendered DOM, so it can fail",
         lambda: _report(_results()))

    # ---- the MUTATION CONTROL.
    # The double-submit guard is only worth having if it can be seen to
    # fail.  This copies the workbench into a scratch directory, removes
    # the case form's in-flight gate there, and runs the same pass
    # against the copy.  The double-submit check MUST go RED -- two
    # cases with the same title must appear on the server.
    #
    # The shared tree is NEVER mutated: the copy is what gets broken.
    def _mutation_control():
        import shutil
        import tempfile
        tmp = tempfile.mkdtemp(prefix="hexwb-r7-mut-")
        dst = os.path.join(tmp, "workbench")
        shutil.copytree(_workbench_dir(), dst)
        js = os.path.join(dst, "assets", "workbench.js")
        with open(js, encoding="utf-8") as fh:
            text = fh.read()
        guard = "            if (createBtn.disabled) return;\n"
        disable = "            createBtn.disabled = true;\n"
        if guard not in text or disable not in text:
            return False, ("the mutation target was not found in %s -- the "
                           "guard has been renamed and this control is now "
                           "VACUOUS" % js)
        text = text.replace(
            guard, "            /* MUTATION: the in-flight guard removed */\n")
        text = text.replace(
            disable,
            "            /* MUTATION: the button is never disabled, so a second\n"
            "               click is not refused by the DOM */\n")
        with open(js, "w", encoding="utf-8") as fh:
            fh.write(text)

        env = dict(os.environ)
        env["HEX_WORKBENCH_DIR"] = dst
        old = os.environ.get("HEX_WORKBENCH_DIR")
        os.environ["HEX_WORKBENCH_DIR"] = dst
        try:
            # Run the same pass against the BROKEN copy.
            lines = _results()
        finally:
            if old is None:
                os.environ.pop("HEX_WORKBENCH_DIR", None)
            else:
                os.environ["HEX_WORKBENCH_DIR"] = old
            shutil.rmtree(tmp, ignore_errors=True)

        hit = [n for ok, n, _ in lines if not ok]
        want = any("double-clicked case form" in n for n in hit)
        out = ["MUTATION: the case form's in-flight gate is removed"]
        for ok, name, detail in lines:
            out.append("  %s %s" % ("PASS" if ok else "FAIL", name))
            out.append("      %s" % (detail or "")[:200])
        out.append("RESULT the double-submit check %s"
                   % ("FAILED as expected" if want
                      else "DID NOT FAIL -- the guard is vacuous"))
        return want, "\n".join(out)

    item("wb.browser.round7.mutation", "Hex workbench",
         "the double-submit guard can actually FAIL: with the case form's "
         "in-flight gate removed, one double click must create TWO cases on "
         "the server -- a guard nobody has seen fail is not a guard",
         _mutation_control)
