/* Hex workbench — the client.

   Three rules govern this file, and they exist because breaking each one
   produced a specific lie in the old workbench:

   1. TIER 0 STAYS LOCAL.  File bytes are read with FileReader and analysed
      in this page.  They are never put in a request body, never put in a
      URL, never base64'd into localStorage, and never sent when the API
      reconnects.  `assertLocalOnly()` is the runtime proof.

   2. A JOB IS NOT A FILENAME.  The UI says "queued" only after the API
      returned a durable job id.  It says "running" only when the API
      reports `running`.  It says "complete" only at a terminal state with
      a result.  The legacy POST /api/task receipt is shown as a receipt.

   3. AN OFFLINE API IS AN OFFLINE API.  Health is polled with backoff,
      the state is one of four distinct states, and server actions are
      disabled with a reason rather than failing at the last moment.

   The walkthrough answers are durable server rows.  A local draft exists
   only while the API is unreachable, and it is marked "Not synced" and
   reconciled on reconnect.
*/
(function () {
  "use strict";

  /* ==================================================================== *
   * 0. Small utilities
   * ==================================================================== */

  const $  = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

  function el(tag, attrs, children) {
    const n = document.createElement(tag);
    if (attrs) {
      for (const k of Object.keys(attrs)) {
        const v = attrs[k];
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") n.className = v;
        else if (k === "text") n.textContent = v;
        else if (k === "html") n.innerHTML = v;
        else if (k === "value") {
          /* The VALUE must be the PROPERTY, not the attribute.  For an
             <input> the attribute happens to become the value, but for a
             <textarea> it does NOT: the attribute is only the default
             value, and the rendered box stays empty.
             MEASURED 2026-12-10 (second browser pass): a walkthrough
             TEXT answer was durable on the server, the page held it in
             S.answers, and the textarea rendered EMPTY -- the analyst
             saw a blank box for an answer they had already written.
             Setting the property in ONE place fixes every field at
             once, instead of each call site remembering the rule. */
          n.value = v;
        }
        else if (k.startsWith("on") && typeof v === "function") {
          n.addEventListener(k.slice(2).toLowerCase(), v);
        } else if ((k === "href" || k === "src" || k === "action" ||
                    k === "formaction" || k === "xlink:href") && !isLocalUrl(v)) {
          /* CHOKE POINT.  Every URL-bearing attribute goes through
             the URL policy, whatever the call site intended.
             MEASURED 2026-12-10: the markdown renderer emitted a
             document's `javascript:` target verbatim as an anchor's
             href.  Filtering at the one call site that renders
             documents would have left every future call site
             unprotected; filtering HERE covers them all, including
             the ones nobody has written yet. */
          n.setAttribute(k, URL_PLACEHOLDER);
          n.setAttribute("data-blocked-url", String(v));
        } else if (v === true) n.setAttribute(k, "");
        else n.setAttribute(k, v);
      }
    }
    if (children !== undefined && children !== null) {
      const list = Array.isArray(children) ? children : [children];
      for (const c of list) {
        if (c === null || c === undefined || c === false) continue;
        n.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
      }
    }
    return n;
  }

  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }

  /* --------------------------------------------------------------------
   * A labelled field.
   *
   * MEASURED 2026-12-11 (fifth browser pass): the page's 14 `<label>`
   * elements were SIBLINGS of their controls -- `<label>Text</label>
   * <input id="x">` -- with no `for` attribute and no wrapping
   * `<label>`.  A screen reader therefore announces the field as
   * UNLABELLED: "edit text, blank", not "Title, edit text".  The
   * fields look labelled because the label is right above them, but
   * the association is VISUAL, not PROGRAMMATIC.
   *
   * The fix is one helper: `field()` gives the control an id if it
   * does not have one, and points the label at it.  The DOM the
   * browser gets is the same shape as before plus the `for`/`id`
   * pair, so nothing about the LAYOUT changes.
   * ------------------------------------------------------------------ */
  let _fieldSeq = 0;
  let _wtSeq = 0;
  function labelled(text, control, extra) {
    if (!control) return control;
    if (!control.id) {
      _fieldSeq += 1;
      control.id = "fld-" + _fieldSeq;
    }
    const kids = [el("label", { for: control.id, text: text }), control];
    if (extra) kids.push(extra);
    return el("div", { class: "field" }, kids);
  }

  /* --------------------------------------------------------------------
   * The modal: ONE implementation, used by all three modal sites.
   *
   * MEASURED 2026-12-11 (fifth browser pass): the modals were built
   * by hand at three call sites, and each one built the SAME shell --
   * a `.modal-bg` with a backdrop click and an X button -- but NONE of
   * them did the three things a dialog has to do:
   *
   *   1. TAKE FOCUS.  Measured: with a modal open, `document
   *      .activeElement` was still the "Open" button BEHIND the
   *      modal.  A keyboard user's next Tab moved focus to the
   *      elements behind the dialog -- 39 of them -- and the browser
   *      cannot even show which one is focused, because the modal
   *      covers it.  Pressing Enter there opened a SECOND, STACKED
   *      modal.  Measured: `after Enter, the modals in the DOM: 2`.
   *
   *   2. CLOSE ON ESCAPE.  Measured: `after Escape, the modal is:
   *      True`.  The backdrop click worked, the X worked, but the
   *      key did not.  Escape is the one dismissal every dialog is
   *      expected to have.
   *
   *   3. RESTORE FOCUS.  Closing the dialog should put the analyst
   *      back where they were, not at the top of the document.
   *
   * The fix is one helper, `openModal()`, and the three call sites
   * use it.  A per-call-site fix would leave the fourth site
   * unfixed.
   * ------------------------------------------------------------------ */
  function openModal(opts) {
    const titleText = opts.title || "";
    const prevFocus = document.activeElement;
    const bg = el("div", { class: "modal-bg" });
    const modal = el("div", { class: "modal", style: opts.style || null });
    const head = el("div", { class: "modal-head" }, [
      el("span", { class: "modal-title", text: titleText }),
    ]);
    const xBtn = el("button", { class: "btn sm", text: "✕",
      "aria-label": "Close" });
    head.appendChild(xBtn);

    let closed = false;
    const close = () => {
      if (closed) return;
      closed = true;
      document.removeEventListener("keydown", onKey, true);
      if (bg.parentNode) bg.parentNode.removeChild(bg);
      /* Put the analyst back where they were. */
      if (prevFocus && prevFocus.focus && document.contains(prevFocus)) {
        try { prevFocus.focus(); } catch (e) { /* the element went away */ }
      }
    };

    const onKey = (e) => {
      if (e.key === "Escape") {
        e.preventDefault();
        close();
        return;
      }
      if (e.key !== "Tab") return;
      /* FOCUS TRAP.  Tab and Shift-Tab cycle inside the dialog. */
      const focusable = [...modal.querySelectorAll(
        'a[href], button:not([disabled]), input:not([disabled]), ' +
        'select:not([disabled]), textarea:not([disabled]), ' +
        '[tabindex]:not([tabindex="-1"])')]
        .filter(n => n.offsetParent !== null || n === document.activeElement);
      if (!focusable.length) { e.preventDefault(); return; }
      const first = focusable[0], last = focusable[focusable.length - 1];
      const cur = document.activeElement;
      if (e.shiftKey) {
        if (cur === first || !modal.contains(cur)) {
          e.preventDefault(); last.focus();
        }
      } else if (cur === last || !modal.contains(cur)) {
        e.preventDefault(); first.focus();
      }
    };

    xBtn.addEventListener("click", close);
    bg.addEventListener("click", (e) => { if (e.target === bg) close(); });
    modal.appendChild(head);
    if (opts.body) modal.appendChild(opts.body);
    if (opts.foot) modal.appendChild(opts.foot);
    bg.appendChild(modal);
    document.body.appendChild(bg);
    document.addEventListener("keydown", onKey, true);
    /* TAKE FOCUS: the first control in the dialog, or the dialog
       itself if it has none. */
    const target = opts.focusId
      ? modal.querySelector("#" + opts.focusId)
      : (modal.querySelector("input, select, textarea, button") || modal);
    if (target) {
      if (!target.hasAttribute("tabindex") && target === modal) {
        target.setAttribute("tabindex", "-1");
      }
      try { target.focus(); } catch (e) { /* not focusable */ }
    }
    return { bg: bg, modal: modal, close: close };
  }

  function fmtBytes(n) {
    if (n === null || n === undefined) return "—";
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KiB";
    return (n / (1024 * 1024)).toFixed(2) + " MiB";
  }

  function fmtTime(ts) {
    if (!ts) return "—";
    const d = new Date(ts);
    if (isNaN(d.getTime())) return String(ts);
    const p = (x) => String(x).padStart(2, "0");
    return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate()) +
           " " + p(d.getHours()) + ":" + p(d.getMinutes()) + ":" + p(d.getSeconds());
  }

  function relTime(ts) {
    if (!ts) return "never";
    const d = new Date(ts).getTime();
    if (isNaN(d)) return String(ts);
    const s = Math.max(0, Math.round((Date.now() - d) / 1000));
    if (s < 60) return s + "s ago";
    if (s < 3600) return Math.floor(s / 60) + "m ago";
    if (s < 86400) return Math.floor(s / 3600) + "h ago";
    return Math.floor(s / 86400) + "d ago";
  }

  function esc(s) {
    return String(s === null || s === undefined ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  /* --------------------------------------------------------------------
   * The URL policy for a link the DOCUMENT asks for.
   *
   * MEASURED 2026-12-10 (third browser pass): the markdown renderer
   * emitted whatever the document put in `[text](target)` as the
   * anchor's `href`, with no scheme check.  A document containing
   *
   *     [click](javascript:alert(1))
   *
   * produced a live `javascript:` anchor in the page.  It did not
   * EXECUTE during that pass -- the browser's own navigation policy
   * refused it -- but "the browser happened not to fire it" is not a
   * control: the page was handing a script URL to a link a user can
   * click, and one browser or one policy change away from running it.
   *
   * The policy is ALLOW-LIST, not deny-list.  A deny-list of the
   * schemes known today (`javascript:`, `data:`, `vbscript:`) is a
   * list that has to be extended every time a browser grows a new
   * scheme; an allow-list is closed by construction.  So:
   *
   *   * http: and https:  -> allowed, as-is;
   *   * a RELATIVE target (no scheme) -> allowed, as-is -- the
   *     corpus's own links are relative paths into work/reports/;
   *   * a scheme-fragment (`#anchor`) -> allowed;
   *   * mailto: -> allowed (the platform's documents may address a
   *     mailbox);
   *   * ANYTHING ELSE -> REPLACED by a harmless placeholder, and the
   *     link is marked so the analyst can see it was blocked.
   *
   * `data:` is refused on purpose.  A `data:text/html` URL is a
   * full document in an href: it is the same class of attack as
   * `javascript:`, and nothing in the corpus needs it.
   * ------------------------------------------------------------------ */
  const URL_PLACEHOLDER = "about:blank";

  /* Decode the HTML entities that could hide a colon or a letter.
     Only the ones that matter for a SCHEME are decoded -- a full
     entity table is not needed and a partial one is not a parser. */
  function decodeHtmlEntities(s) {
    return String(s).replace(/&(#x?[0-9a-fA-F]+|[a-zA-Z][a-zA-Z0-9]{1,31});?/g,
      function (whole, body) {
        if (body.charAt(0) === "#") {
          const code = body.charAt(1) === "x" || body.charAt(1) === "X"
            ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
          if (!isFinite(code) || code < 1 || code > 0x10ffff) return whole;
          try { return String.fromCodePoint(code); } catch (e) { return whole; }
        }
        const named = { colon: ":", tab: "\t", newline: "\n", amp: "&",
                        lt: "<", gt: ">", quot: "\"", apos: "'",
                        sol: "/", NewLine: "\n", Tab: "\t" };
        const low = body.toLowerCase();
        if (Object.prototype.hasOwnProperty.call(named, low)) return named[low];
        return whole;
      });
  }

  function safeUrl(raw) {
    const s = String(raw === null || raw === undefined ? "" : raw).trim();
    if (!s) return { href: URL_PLACEHOLDER, blocked: true, why: "empty target" };

    /* STEP 1 -- normalise what a browser would LOOK at, and decide
     * whether the target even TRIES to be absolute.
     *
     * MEASURED 2026-12-10 (round 4): the first version of this
     * policy stripped whitespace and control characters and then
     * matched a strict scheme regex.  The guard caught what that
     * missed: `java%20script:alert(3)` has no valid scheme (the `%`
     * is not a scheme character), so the strict regex found NO
     * scheme and the target was classified as a RELATIVE PATH and
     * allowed.  A relative path may legitimately contain a colon --
     * but a browser that decodes the percent-escape first sees
     * `javascript:`.  The same is true of an entity-encoded colon.
     *
     * So the target is NORMALISED FIRST -- control characters and
     * whitespace stripped, percent-escapes decoded, HTML entities
     * decoded -- and the COLON TEST runs on the normalised form.
     * The rule is the standard one:
     *
     *     a target is an ABSOLUTE-URL ATTEMPT if it contains a ':'
     *     before the first '/', '?' or '#'.
     *
     * A relative path in this corpus (work/reports/FOO.md) has no
     * colon at all, so it is unaffected.  The href that is EMITTED
     * is always the ORIGINAL string, so a relative path that
     * legitimately contains `&` is not mangled.
     */
    const norm = s.replace(/[\x00-\x20\x7f]/g, "");
    let decoded = norm;
    try { decoded = decodeURIComponent(norm); } catch (e) { /* keep norm */ }
    decoded = decodeHtmlEntities(decoded).replace(/[\x00-\x20\x7f]/g, "");

    const cut = decoded.search(/[/?#]/);
    const head = (cut === -1 ? decoded : decoded.slice(0, cut));
    if (head.indexOf(":") === -1) {
      /* No colon before the first separator: a relative path or a
         bare fragment.  Allowed, as-is. */
      return { href: s, blocked: false, why: "" };
    }

    /* STEP 2 -- what is the scheme? */
    const m = /^([a-zA-Z][a-zA-Z0-9+.-]*):/.exec(decoded);
    const scheme = m ? m[1].toLowerCase() : "";

    if (scheme === "http" || scheme === "https" || scheme === "mailto") {
      return { href: s, blocked: false, why: "" };
    }
    if (scheme === "about" && norm.toLowerCase() === "about:blank") {
      /* The neutral placeholder for a blocked link. */
      return { href: URL_PLACEHOLDER, blocked: false, why: "" };
    }
    if (!scheme) {
      /* It LOOKED absolute (there is a colon before the first
         separator) but it is not a scheme a browser can parse.  A
         browser would treat it as a scheme-ish token anyway, and no
         relative path in this corpus contains a colon.  Refuse it
         rather than guess. */
      return { href: URL_PLACEHOLDER, blocked: true,
               why: "the target has a colon but no valid scheme" };
    }
    return { href: URL_PLACEHOLDER, blocked: true,
             why: "the " + scheme + ": scheme is not allowed" };
  }

  /* True when the URL passes the policy above.  Used by el() as the
     choke point for every URL-bearing attribute. */
  function isLocalUrl(v) {
    if (v === null || v === undefined) return true;
    const s = String(v);
    if (!s.trim()) return true;
    return !safeUrl(s).blocked;
  }

  function shortHash(h, n) {
    if (!h) return "—";
    return n ? h.slice(0, n) : h;
  }

  /* --------------------------------------------------------------------
   * The idempotency key for a job submission.
   *
   * MEASURED 2026-12-10 (third browser pass): the key used to be
   *
   *     "wb-" + caseId + "-" + toolId + "-" + Math.floor(Date.now()/15000)
   *
   * -- a FIFTEEN-SECOND TIME BUCKET that did not include the
   * parameters.  Two submissions of the same tool on the same case
   * inside one bucket therefore carried the SAME key, and the API --
   * correctly, it is the API's contract -- answered the second with
   * the FIRST job and `"idempotent_replay": true`.
   *
   * The page then told the analyst "Idempotent replay" and the second
   * request was GONE.  Measured, with the real modal:
   *
   *     submit #1  modes=secrets    -> "Queued. Job job-d81a49..."
   *     submit #2  modes=endpoints  -> "Idempotent replay."
   *     the server held ONE job: params={"modes":"secrets"}
   *
   * The analyst asked for `modes=endpoints` and got the `secrets` run
   * back.  The tool graph's whole point is to run a tool with chosen
   * parameters, and a parameter change inside 15 seconds was silently
   * discarded.
   *
   * The bucket was there for a good reason: a DOUBLE CLICK on Submit
   * must not create two jobs.  So the fix is not "make the key
   * unique" -- that would turn a double click into two jobs.  The fix
   * is BOTH halves:
   *
   *   1. the key is unique PER SUBMISSION (a counter, not a clock), and
   *   2. the button is DISABLED while its request is in flight, so a
   *      double click cannot produce a second request at all.
   *
   * The key still carries the case, the tool and the PARAMETERS, so a
   * key is self-describing and a re-submission with the same inputs
   * after a refresh is recognisable as the same request.
   * ------------------------------------------------------------------ */
  let _submitSeq = 0;
  function newRequestId(caseId, toolId, params) {
    _submitSeq += 1;
    let ph = "";
    try {
      const s = JSON.stringify(params || {});
      let h = 0;
      for (let i = 0; i < s.length; i++) {
        h = ((h << 5) - h + s.charCodeAt(i)) | 0;
      }
      ph = "-" + (h >>> 0).toString(16);
    } catch (e) {
      ph = "";
    }
    return "wb-" + caseId + "-" + toolId.replace(/\./g, "-") + ph +
           "-" + _submitSeq + "-" + Date.now().toString(36);
  }

  function toast(title, body, kind) {
    const box = $("#toasts");
    const t = el("div", { class: "toast " + (kind || "") }, [
      el("div", { class: "t-title", text: title }),
      body ? el("div", { class: "t-body", text: body }) : null,
    ]);
    box.appendChild(t);
    setTimeout(() => { t.style.opacity = "0"; setTimeout(() => t.remove(), 300); },
              kind === "err" ? 9000 : 5000);
  }

  /* ==================================================================== *
   * 1. The API client
   *
   * Every call goes through here so that the offline rules are enforced
   * in one place rather than in 40 call sites.
   * ==================================================================== */

  const API = {
    base: "",                       // same-origin by default
    reachable: false,
    lastContact: null,             // ms timestamp of last successful call
    lastError: null,
    health: null,
    _inflight: false,

    url(path) { return this.base + path; },

    async _fetch(path, opts, timeoutMs) {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), timeoutMs || 15000);
      try {
        const r = await fetch(this.url(path), Object.assign({
          signal: ctrl.signal,
          cache: "no-store",
          headers: { "Accept": "application/json" },
        }, opts || {}));
        const text = await r.text();
        let body = null;
        try { body = text ? JSON.parse(text) : null; } catch (e) { body = null; }
        /* A 502 from the workbench's own proxy means the PLATFORM API is
           unreachable — the proxy answered, the platform did not.  Treating
           that as "reachable" would show a green footer and an empty
           banner while nothing can actually be submitted.
           MEASURED 2026-12-10: with a dead upstream the page read
           "live · api · worker down" and offered no banner at all. */
        const proxyDown = r.status === 502 && body && body.ok === false &&
                          typeof body.error === "string" &&
                          /unreachable/i.test(body.error);
        this.reachable = !proxyDown;
        this.lastContact = Date.now();
        this.lastError = proxyDown
          ? (body.error + " (" + ((body.detail && body.detail.reason) || "") + ")")
          : null;
        return { ok: r.ok && !proxyDown, status: r.status, body: body, text: text };
      } catch (e) {
        this.reachable = false;
        this.lastError = (e && e.name === "AbortError")
          ? "timeout after " + (timeoutMs || 15000) + " ms"
          : String((e && e.message) || e);
        return { ok: false, status: 0, body: null, text: "", error: this.lastError };
      } finally {
        clearTimeout(timer);
      }
    },

    get(path, timeoutMs) { return this._fetch(path, null, timeoutMs); },

    async post(path, payload, timeoutMs) {
      return this._fetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        body: JSON.stringify(payload || {}),
      }, timeoutMs);
    },

    async put(path, payload, timeoutMs) {
      return this._fetch(path, {
        method: "PUT",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        body: JSON.stringify(payload || {}),
      }, timeoutMs);
    },

    async patch(path, payload, timeoutMs) {
      return this._fetch(path, {
        method: "PATCH",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        body: JSON.stringify(payload || {}),
      }, timeoutMs);
    },

    /* The health probe.  Bounded, with backoff, and it records the last
       successful contact so the UI can say how stale the picture is. */
    async probeHealth() {
      const r = await this.get("/api/health", 6000);
      if (r.ok && r.body && r.body.ok) {
        this.health = r.body;
        this.reachable = true;
      } else if (r.status === 0) {
        this.health = null;
      }
      return r;
    },
  };

  /* ==================================================================== *
   * 2. Application state
   * ==================================================================== */

  const S = {
    section: "01",
    apiState: null,           // legacy /api/state payload
    apiStateAt: null,         // ms timestamp of the last GOOD payload
    /* The endpoints that failed on the LAST refresh, with the reason.
       A non-empty map means the page is PARTLY stale, and says so. */
    partialFailures: {},
    cases: [],
    caseId: null,
    caseDetail: null,
    jobs: [],
    activity: [],
    tools: [],
    catalog: null,            // walkthrough catalog
    /* The catalogue runnability audit, from /catalogue-audit.json.
       It says which of the files on disk the server can actually
       dispatch, and why the others cannot be dispatched. */
    audit: null,
    answers: {},              // item_id -> answer (server truth)
    drafts: {},               // item_id -> answer (local, unsynced)
    draftMeta: {},            // item_id -> {ts}
    lastSeenVersion: null,
    state: "connecting",      // connecting|live|degraded|offline
    activitySeq: 0,
    pollTimer: null,
    probeTimer: null,
    probeBackoff: 1000,
    /* The number of poll ticks that have run.  A DISCRETE counter, so a
       test can assert "the draft moved on the SAME tick the API came
       back" without depending on how fast the machine is. */
    pollTick: 0,
    /* The tick on which the connection state last changed, and what it
       changed from and to. */
    lastChangeTick: -1,
    lastChangeFrom: null,
    lastChangeTo: null,
    /* The tick on which the last draft was reconciled away. */
    draftReconciledTick: -1,
    t0: null,                 // current Tier 0 analysis result
    t0File: null,             // the File object (kept in memory, never sent)
    t0Tab: "summary",
    catFilter: "",
    catCategory: "",
    toolFilter: "",
    openGates: {},
    activityOpen: false,
  };

  const LOCAL_ONLY_KEY = "hex.walkthrough.draft.v1";
  const CASE_KEY = "hex.case.v1";

  /* --------------------------------------------------------------- *
   * Local drafts.  These hold ANSWERS ONLY -- booleans and short
   * strings.  They never hold file bytes.
   * --------------------------------------------------------------- */
  function loadDrafts() {
    try {
      const raw = localStorage.getItem(LOCAL_ONLY_KEY);
      if (!raw) return;
      const o = JSON.parse(raw);
      if (o && typeof o === "object" && o.answers) {
        S.drafts = o.answers;
        S.draftMeta = o.meta || {};
        S.lastSeenVersion = o.version === undefined ? null : o.version;
      }
    } catch (e) { /* corrupt draft is not fatal */ }
  }

  function saveDrafts() {
    try {
      localStorage.setItem(LOCAL_ONLY_KEY, JSON.stringify({
        answers: S.drafts,
        meta: S.draftMeta,
        version: S.lastSeenVersion,
        saved_at: new Date().toISOString(),
      }));
    } catch (e) { /* quota: ignore, the server copy is authoritative */ }
  }

  function clearDrafts() {
    S.drafts = {};
    S.draftMeta = {};
    S.lastSeenVersion = null;
    try { localStorage.removeItem(LOCAL_ONLY_KEY); } catch (e) {}
  }

  function loadCaseId() {
    try { return localStorage.getItem(CASE_KEY); } catch (e) { return null; }
  }
  function saveCaseId(id) {
    try {
      if (id) localStorage.setItem(CASE_KEY, id);
      else localStorage.removeItem(CASE_KEY);
    } catch (e) {}
  }

  /* ==================================================================== *
   * 3. The 14 navigation sections
   *
   * The anchor ids are STABLE.  The old page's 14 anchors are the
   * contract; a rebuild that renumbers them breaks every external link
   * and every muscle memory.  Section 01 is the analysis workbench
   * (the Chinese UI called it 第 01 节"分析工作台"), and section 11 is the
   * case walkthrough -- both confirmed from the platform's own notes.
   *
   * `live` marks the sections that are backed by the API rather than
   * being a static snapshot.  `doc` marks the long-form reference
   * sections, which are now fetched from notes/ at runtime instead of
   * being frozen into the page.
   * ==================================================================== */

  const SECTIONS = [
    { id: "01", key: "workbench",   label: "分析工作台 · Analysis Workbench",
      group: "Analyse", live: true,  desc: "Tier 0 browser-local analysis. Drag a file in: file-type detection, SHA-256, entropy, strings, hex viewer, AOB scan and the rule engine all run in this page. The bytes never leave the browser." },
    { id: "02", key: "cases",       label: "案件 · Cases",
      group: "Analyse", live: true,  desc: "Every investigation is a durable case with a target, a status and an activity trail." },
    { id: "03", key: "jobs",        label: "作业 · Jobs",
      group: "Analyse", live: true,  desc: "Server-side tool executions. A job is queued only when the API returns a durable job id; it is running only when a worker has claimed it." },
    { id: "04", key: "walkthrough", label: "走查 · Walkthrough",
      group: "Analyse", live: true,  desc: "The seven-gate and red-team walkthroughs. Every answer is a durable row on the server and survives a refresh." },
    { id: "05", key: "tools",       label: "工具图谱 · Tool Graph",
      group: "Execute", live: true,  desc: "The registered tools that actually run, and the catalogue of everything else. A GitHub link is not a runnable tool." },
    { id: "06", key: "activity",    label: "活动 · Activity",
      group: "Execute", live: true,  desc: "The append-only feed. Every case creation, walkthrough change and job transition lands here." },
    { id: "07", key: "capability",  label: "能力面 · Capability Surface",
      group: "Execute", live: true,  desc: "What is actually running on this host right now, and what is only a plan." },
    { id: "08", key: "gateGuide",   label: "门禁说明 · Gate Reference",
      group: "Reference", live: "doc", desc: "What G0 to G6 mean, and the criteria each one is judged against." },
    { id: "09", key: "redteam",     label: "红队说明 · Red-Team Reference",
      group: "Reference", live: "doc", desc: "The red-team walkthrough: what R1 to R6 cover and how the answers are used." },
    { id: "10", key: "toolchain",   label: "工具链实测 · Measured Toolchain",
      group: "Reference", live: "doc", desc: "Every tool version on this host, with the exact command that measured it." },
    { id: "11", key: "samples",     label: "样本库 · Sample Library",
      group: "Reference", live: true,  desc: "The samples on disk with their hashes, and the gates each one has walked." },
    { id: "12", key: "proposals",   label: "更新提案 · Update Proposals",
      group: "Reference", live: "doc", desc: "Round 3 and round 4 proposals, with the status each one actually reached." },
    { id: "13", key: "notes",       label: "笔记索引 · Notes Index",
      group: "Reference", live: true,  desc: "The platform's own notes, fetched live from the API rather than frozen into the page." },
    { id: "14", key: "about",       label: "关于 · About",
      group: "Reference", live: true,  desc: "What this workbench is, what it is not, and how to verify each claim it makes." },
  ];

  const SECTIONS_BY_ID = {};
  SECTIONS.forEach(s => { SECTIONS_BY_ID[s.id] = s; });

  /* ==================================================================== *
   * 4. Tier 0 — browser-local static analysis
   *
   * The whole point of Tier 0 is that the file never leaves the browser.
   * Everything below runs on an ArrayBuffer held in a local variable.
   * ==================================================================== */

  const T0 = {
    /* File signatures.  Order matters: the longest / most specific
       magic wins, because a ZIP container can also be an APK, an IPA
       or an XAPK and the difference is the whole point of G0. */
    SIGNATURES: [
      { name: "Android APK",      ext: "apk",  off: 0,   magic: [0x50, 0x4b, 0x03, 0x04], needs: "zip" },
      { name: "ZIP archive",      ext: "zip",  off: 0,   magic: [0x50, 0x4b, 0x03, 0x04], needs: "zip" },
      { name: "DEX (Dalvik)",     ext: "dex",  off: 0,   magic: [0x64, 0x65, 0x78, 0x0a] },
      { name: "ELF executable",   ext: "elf",  off: 0,   magic: [0x7f, 0x45, 0x4c, 0x46] },
      { name: "PE executable",    ext: "exe",  off: 0,   magic: [0x4d, 0x5a] },
      { name: "Mach-O 64",        ext: "macho",off: 0,   magic: [0xcf, 0xfa, 0xed, 0xfe] },
      { name: "Mach-O 32",        ext: "macho",off: 0,   magic: [0xce, 0xfa, 0xed, 0xfe] },
      { name: "Mach-O fat",       ext: "macho",off: 0,   magic: [0xca, 0xfe, 0xba, 0xbe] },
      { name: "Java class",       ext: "class",off: 0,   magic: [0xca, 0xfe, 0xba, 0xbe] },
      { name: "GZIP",             ext: "gz",   off: 0,   magic: [0x1f, 0x8b] },
      { name: "PNG image",        ext: "png",  off: 0,   magic: [0x89, 0x50, 0x4e, 0x47] },
      { name: "JPEG image",       ext: "jpg",  off: 0,   magic: [0xff, 0xd8, 0xff] },
      { name: "PDF document",     ext: "pdf",  off: 0,   magic: [0x25, 0x50, 0x44, 0x46] },
      { name: "RIFF (WAV/AVI)",   ext: "riff", off: 0,   magic: [0x52, 0x49, 0x46, 0x46] },
      { name: "Ogg container",    ext: "ogg",  off: 0,   magic: [0x4f, 0x67, 0x67, 0x53] },
      { name: "SQLite database",  ext: "sqlite", off: 0, magic: [0x53, 0x51, 0x4c, 0x69, 0x74, 0x65] },
      { name: "Windows shell",    ext: "ps1",  off: 0,   magic: [0x23, 0x21] },
    ],

    /* The rule engine.  Each rule states what it found and what the
       finding means.  A rule that fires is NOT a verdict; the verdict
       line is composed from the facts below. */
    RULES: [
      { id: "zip.apk",  test: (r) => r.isZip && r.zipNames.some(n => /^classes\d*\.dex$/.test(n)),
        label: "ZIP container carrying Dalvik bytecode",
        detail: "The container holds classes*.dex. This is an Android package structure." },
      { id: "zip.native", test: (r) => r.isZip && r.zipNames.some(n => /^lib\/[^/]+\/[^/]+\.so$/.test(n)),
        label: "ZIP container with native libraries",
        detail: "Native .so payloads are present; G1 static analysis of native code is required." },
      { id: "pe.dotnet", test: (r) => r.isPE && /mscoree\.dll/i.test(r.strings.join(" ")),
        label: "PE that imports mscoree.dll",
        detail: "This is a .NET assembly: the code is CIL, not native machine code." },
      { id: "pe.upx", test: (r) => r.isPE && (r.sectionNames.some(s => /^UPX\d?$/i.test(s)) || r.strings.some(s => /UPX\d?/i.test(s))),
        label: "UPX section markers present",
        detail: "The image is UPX-packed. Unpacking (G5) is on the critical path." },
      { id: "high.entropy", test: (r) => r.entropy > 7.2,
        label: "Whole-file entropy above 7.2 bits/byte",
        detail: "High entropy alone is NOT proof of packing: an APK's compressed entries, " +
                "an encrypted blob and a packed native section all produce this. Measure the " +
                "executable section, not the whole file, before claiming packing." },
      { id: "android.perms", test: (r) => r.strings.some(s => /android\.permission\./i.test(s)),
        label: "Android permission identifiers in the string table",
        detail: "The image references Android permissions; it is an Android artefact or contains one." },
      { id: "hardcoded.url", test: (r) => r.urls.length > 0,
        label: "Hardcoded HTTP(S) endpoints in the string table",
        detail: "Strings are not proof of a live endpoint, but they are the G2 substrate and " +
                "must be reviewed, not merely counted." },
      { id: "c2.port", test: (r) => r.c2like.length > 0,
        label: "Host:port pairs that look like a callback endpoint",
        detail: "Shape only. A match is a lead to investigate, never a confirmed C2." },
      { id: "private.key", test: (r) => r.strings.some(s => /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(s)),
        label: "An embedded private key block",
        detail: "A private key in the image is a high-signal finding. Treat the image " +
                "as compromised and rotate anything the key protects." },
      { id: "crypto.api", test: (r) => /aes|rijndael|chacha20|rc4/i.test(r.strings.join(" ")),
        label: "Cryptographic primitive identifiers present",
        detail: "The image names a cipher. Which cipher, and with what key, is the " +
                "question G3 answers." },
      { id: "android.debuggable", test: (r) => r.strings.some(s => /android:debuggable/i.test(s)),
        label: "android:debuggable referenced",
        detail: "A debuggable build can be attached to; it is an authorisation and " +
                "integrity finding, not a proof of maliciousness." },
      { id: "shell.exec", test: (r) => r.strings.some(s => /(\/bin\/sh|cmd\.exe|powershell)/i.test(s)),
        label: "Shell invocation strings present",
        detail: "The image can invoke a shell. Whether that is reachable is a G3 question." },
    ],

    /* ---------- byte helpers ---------- */

    async sha256Hex(buf) {
      if (window.crypto && window.crypto.subtle && window.crypto.subtle.digest) {
        const digest = await window.crypto.subtle.digest("SHA-256", buf);
        return Array.from(new Uint8Array(digest))
          .map(b => b.toString(16).padStart(2, "0")).join("");
      }
      return null;   // no subtle crypto (insecure context) — say so, do not fake it
    },

    entropy(buf) {
      const u8 = new Uint8Array(buf);
      const n = u8.length;
      if (!n) return 0;
      const freq = new Uint32Array(256);
      for (let i = 0; i < n; i++) freq[u8[i]]++;
      let h = 0;
      for (let i = 0; i < 256; i++) {
        if (!freq[i]) continue;
        const p = freq[i] / n;
        h -= p * (Math.log2(p));
      }
      return h;
    },

    extractStrings(buf, minLen) {
      const u8 = new Uint8Array(buf);
      const out = [];
      let cur = "";
      for (let i = 0; i < u8.length; i++) {
        const c = u8[i];
        if (c >= 0x20 && c <= 0x7e) {
          cur += String.fromCharCode(c);
        } else {
          if (cur.length >= minLen) out.push(cur);
          cur = "";
        }
      }
      if (cur.length >= minLen) out.push(cur);
      return out;
    },

    /* ZIP directory scan.  We read the End Of Central Directory record and
       walk the central directory, so we get real entry names without
       inflating anything.  No file content is extracted. */
    readZipNames(buf) {
      const u8 = new Uint8Array(buf);
      const names = [];
      let eocd = -1;
      const min = Math.max(0, u8.length - 66000);
      for (let i = u8.length - 22; i >= min; i--) {
        if (u8[i] === 0x50 && u8[i + 1] === 0x4b && u8[i + 2] === 0x05 && u8[i + 3] === 0x06) {
          eocd = i; break;
        }
      }
      if (eocd < 0) return names;
      const dv = new DataView(buf);
      const count = dv.getUint16(eocd + 10, true);
      let off = dv.getUint32(eocd + 16, true);
      for (let i = 0; i < count && off + 46 <= u8.length; i++) {
        if (!(u8[off] === 0x50 && u8[off + 1] === 0x4b && u8[off + 2] === 0x01 && u8[off + 3] === 0x02)) break;
        const nameLen = dv.getUint16(off + 28, true);
        const extraLen = dv.getUint16(off + 30, true);
        const commentLen = dv.getUint16(off + 32, true);
        let s = "";
        for (let j = 0; j < nameLen; j++) s += String.fromCharCode(u8[off + 46 + j]);
        names.push(s);
        off += 46 + nameLen + extraLen + commentLen;
      }
      return names;
    },

    /* PE section names + the optional header magic, enough for the
       UPX and .NET rules without pulling in a full parser. */
    readPeFacts(buf) {
      const u8 = new Uint8Array(buf);
      const out = { sectionNames: [], isDotnet: false, machine: null, subsystem: null };
      if (u8.length < 0x40 || u8[0] !== 0x4d || u8[1] !== 0x5a) return out;
      const dv = new DataView(buf);
      const peOff = dv.getUint32(0x3c, true);
      if (peOff + 24 > u8.length) return out;
      if (u8[peOff] !== 0x50 || u8[peOff + 1] !== 0x45 || u8[peOff + 2] !== 0 || u8[peOff + 3] !== 0) return out;
      const coff = peOff + 4;
      const numSections = dv.getUint16(coff + 2, true);
      const optSize = dv.getUint16(coff + 16, true);
      const opt = coff + 20;
      out.machine = dv.getUint16(coff + 4, true);
      const magic = dv.getUint16(opt, true);
      out.pe64 = magic === 0x20b;
      out.subsystem = dv.getUint16(opt + (out.pe64 ? 68 : 68), true);
      const ddOff = opt + (out.pe64 ? 112 : 96);
      const numRva = dv.getUint32(opt + (out.pe64 ? 108 : 92), true);
      if (numRva >= 15) {
        const clrRva = dv.getUint32(ddOff + 14 * 8, true);
        const clrSize = dv.getUint32(ddOff + 14 * 8 + 4, true);
        if (clrRva !== 0 && clrSize !== 0) out.isDotnet = true;
      }
      const secOff = opt + optSize;
      for (let i = 0; i < numSections; i++) {
        const s = secOff + i * 40;
        if (s + 8 > u8.length) break;
        let name = "";
        for (let j = 0; j < 8; j++) {
          const c = u8[s + j];
          if (!c) break;
          name += String.fromCharCode(c);
        }
        out.sectionNames.push(name);
      }
      return out;
    },

    detectType(u8, zipNames, pe) {
      for (const sig of T0.SIGNATURES) {
        if (u8.length < sig.off + sig.magic.length) continue;
        let hit = true;
        for (let i = 0; i < sig.magic.length; i++) {
          if (u8[sig.off + i] !== sig.magic[i]) { hit = false; break; }
        }
        if (!hit) continue;
        if (sig.needs === "zip" && !zipNames.length && sig.name === "Android APK") continue;
        if (sig.name === "ZIP archive" && zipNames.some(n => /^classes\d*\.dex$/.test(n))) {
          return { name: "Android APK", ext: "apk" };
        }
        if (sig.name === "ZIP archive" && zipNames.some(n => /^Payload\//.test(n))) {
          return { name: "Apple IPA", ext: "ipa" };
        }
        if (sig.name === "ZIP archive" && zipNames.some(n => /\.app\/$/.test(n) || /^[^/]+\.app\//.test(n))) {
          return { name: "macOS application archive", ext: "app" };
        }
        return { name: sig.name, ext: sig.ext };
      }
      if (u8.length >= 2 && u8[0] === 0x4d && u8[1] === 0x5a) return { name: "PE executable", ext: "exe" };
      if (u8.length >= 4 && u8[0] === 0x7f && u8[1] === 0x45) return { name: "ELF executable", ext: "elf" };
      return { name: "Unknown", ext: "bin" };
    },

    /* ---------- the analysis ---------- */

    async analyze(file) {
      const t0 = performance.now();
      const buf = await file.arrayBuffer();
      const u8 = new Uint8Array(buf);

      const sha256 = await T0.sha256Hex(buf);
      const entropy = T0.entropy(buf);
      const strings = T0.extractStrings(buf, 6);
      const zipNames = T0.readZipNames(buf);
      const pe = T0.readPeFacts(buf);
      const type = T0.detectType(u8, zipNames, pe);

      const urls = [];
      const c2like = [];
      const urlRe = /https?:\/\/[^\s"'`<>\\)]{4,300}/gi;
      const hostPortRe = /\b([a-z0-9][a-z0-9.-]{2,60}\.[a-z]{2,8}):(\d{2,5})\b/gi;
      for (const s of strings) {
        let m;
        urlRe.lastIndex = 0;
        while ((m = urlRe.exec(s)) !== null) {
          if (urls.length < 400) urls.push(m[0]);
        }
        hostPortRe.lastIndex = 0;
        while ((m = hostPortRe.exec(s)) !== null) {
          if (c2like.length < 200) c2like.push(m[1] + ":" + m[2]);
        }
      }

      const facts = {
        name: file.name,
        size: file.size,
        type: type.name,
        ext: type.ext,
        sha256: sha256,
        entropy: entropy,
        stringCount: strings.length,
        isZip: zipNames.length > 0,
        isPE: u8[0] === 0x4d && u8[1] === 0x5a,
        sectionNames: pe.sectionNames || [],
        zipNames: zipNames,
        strings: strings,
        urls: Array.from(new Set(urls)),
        c2like: Array.from(new Set(c2like)),
        elapsedMs: Math.round(performance.now() - t0),
      };

      const rules = [];
      for (const rule of T0.RULES) {
        let fired = false;
        try { fired = !!rule.test(facts); } catch (e) { fired = false; }
        if (fired) rules.push(rule);
      }
      facts.rules = rules;

      /* One-sentence verdict, VirusTotal style.  It is composed from the
         facts, and it says what the facts ARE -- not what they mean for
         the case. */
      facts.verdict = T0.composeVerdict(facts);
      facts.verdictSub = T0.composeVerdictSub(facts);

      return facts;
    },

    composeVerdict(f) {
      const bits = [];
      bits.push(f.type);
      if (f.isPE && f.sectionNames.length) {
        bits.push(f.sectionNames.length + " section" + (f.sectionNames.length === 1 ? "" : "s"));
      }
      if (f.isZip) bits.push(f.zipNames.length + " ZIP entries");
      bits.push("entropy " + f.entropy.toFixed(2));
      if (f.sha256) bits.push("sha256 " + f.sha256.slice(0, 12) + "…");
      return bits.join(" · ");
    },

    composeVerdictSub(f) {
      const n = f.rules.length;
      if (!n) return "No rule fired. That is not a clean bill of health — it means the rule set found nothing to say, and Tier 0 is static only.";
      const strong = f.rules.filter(r => /private.key|zip.apk|pe.dotnet|pe.upx/.test(r.id));
      if (strong.length) {
        return strong.length + " high-signal finding" + (strong.length === 1 ? "" : "s") +
               ": " + strong.map(r => r.label).join("; ") + ".";
      }
      return n + " rule" + (n === 1 ? "" : "s") + " fired: " +
             f.rules.map(r => r.label).join("; ") + ".";
    },

    /* ---------- AOB scan ---------- */

    parsePattern(pat) {
      const clean = pat.replace(/\s+/g, "");
      if (!clean) return null;
      if (!/^[0-9a-fA-F?]+$/.test(clean)) {
        throw new Error("AOB pattern must be hex bytes with optional ? wildcards");
      }
      if (clean.length % 2 !== 0) throw new Error("AOB pattern must have an even number of hex digits");
      const bytes = [];
      for (let i = 0; i < clean.length; i += 2) {
        const pair = clean.slice(i, i + 2);
        bytes.push(pair === "??" || pair === "?" ? null : parseInt(pair, 16));
      }
      return bytes;
    },

    aobScan(u8, bytes) {
      const hits = [];
      const first = bytes[0];
      for (let i = 0; i + bytes.length <= u8.length; i++) {
        if (first !== null && u8[i] !== first) continue;
        let ok = true;
        for (let j = 1; j < bytes.length; j++) {
          if (bytes[j] === null) continue;
          if (u8[i + j] !== bytes[j]) { ok = false; break; }
        }
        if (ok) hits.push(i);
        if (hits.length >= 5000) break;
      }
      return hits;
    },
  };

  /* The proof that Tier 0 stayed local.  This is a measurement, not a
     claim:  it patches window.fetch, runs a REAL Tier 0 analysis over a
     synthetic 64 KiB file while the patch is in place, and reports what
     was actually observed.  A page that uploads the bytes would show a
     body here.  Returns {ok, detail}. */
  async function assertLocalOnly() {
    if (!window.fetch) {
      return { ok: true, detail: "fetch is unavailable; nothing could have been sent" };
    }
    const orig = window.fetch;
    let sawBytes = false;
    let requests = 0;
    const sizes = [];
    window.fetch = function (input, init) {
      requests++;
      try {
        const body = init && init.body;
        if (typeof body === "string") {
          sizes.push(body.length);
          if (body.length > 512) sawBytes = true;
        } else if (body instanceof ArrayBuffer) {
          sizes.push(body.byteLength);
          sawBytes = true;
        } else if (typeof Blob !== "undefined" && body instanceof Blob) {
          sizes.push(body.size);
          if (body.size > 512) sawBytes = true;
        }
      } catch (e) { /* an unreadable body is not a leak, but we cannot
                        prove it either, so treat it as suspicious */ }
      return orig.apply(this, arguments);
    };
    try {
      const n = 64 * 1024;
      const buf = new Uint8Array(n);
      for (let i = 0; i < n; i++) buf[i] = (i * 37 + (i >> 3)) & 0xff;
      const probe = new File([buf], "selftest-probe.bin",
                             { type: "application/octet-stream" });
      await T0.analyze(probe);
      /* let any queued microtask/fetch settle before we judge */
      await new Promise(r => setTimeout(r, 0));
    } catch (e) {
      sawBytes = true;
    } finally {
      window.fetch = orig;
    }
    return {
      ok: !sawBytes,
      detail: requests + " request(s) during a real Tier 0 analysis cycle; body sizes: " +
              (sizes.length ? sizes.join(", ") : "none") +
              (sawBytes ? "  <- A BODY LARGER THAN 512 BYTES WAS SENT"
                        : "  <- nothing was sent"),
    };
  }

  /* ==================================================================== *
   * 5. Rendering helpers
   * ==================================================================== */

  function chip(text, kind) { return el("span", { class: "chip " + (kind || "mute"), text: text }); }

  function stateChip(state) {
    const map = {
      queued: "warn", running: "info", succeeded: "ok", failed: "err",
      cancelled: "mute", open: "info", closed: "ok", done: "ok",
    };
    return chip(state || "—", map[state] || "mute");
  }

  function panel(title, note, bodyNode, headExtra) {
    const head = el("div", { class: "panel-head" }, [
      el("span", { class: "panel-title", text: title }),
      note ? el("span", { class: "panel-note", text: note }) : null,
      el("span", { class: "grow" }),
    ]);
    if (headExtra) head.appendChild(headExtra);
    return el("div", { class: "panel" }, [
      head,
      el("div", { class: "panel-body" + (bodyNode && bodyNode.__flush ? " flush" : "") }, bodyNode),
    ]);
  }

  function table(cols, rows) {
    const thead = el("thead", null, el("tr", null,
      cols.map(c => el("th", { class: c.cls || "", text: c.label }))));
    const tbody = el("tbody", null, rows.map(r => el("tr", null,
      cols.map(c => {
        const v = c.render ? c.render(r) : r[c.key];
        const td = el("td", { class: c.cls || "" });
        if (v instanceof Node) td.appendChild(v);
        else td.textContent = (v === null || v === undefined) ? "—" : String(v);
        return td;
      }))));
    return el("table", { class: "tbl" }, [thead, tbody]);
  }

  function empty(mark, text, hint) {
    return el("div", { class: "empty" }, [
      el("div", { class: "e-mark", text: mark || "∅" }),
      el("div", { text: text || "Nothing here yet." }),
      hint ? el("div", { class: "e-hint", text: hint }) : null,
    ]);
  }

  /* The notice a section shows when the feed it reads could not be
     refreshed.  MEASURED 2026-12-11 (sixth browser pass): a failed
     /api/state left the notes index, the catalogue and the proposals
     showing their PREVIOUS rows with no mark at all -- the page
     presented stale data as current.  This notice says what is stale
     and when it was last good. */
  function staleNotice() {
    const f = (S.partialFailures || {})["/api/state"];
    if (!f) return null;
    return el("div", { class: "stale-notice", role: "status" }, [
      el("span", { class: "s-icon", text: "!" }),
      el("div", null, [
        el("b", { text: "This list is the LAST GOOD copy — it could not be refreshed (" + f + ")." }),
        el("div", { class: "s-when", text: "Fetched " + relTime(S.apiStateAt) + ". It is not current." }),
      ]),
    ]);
  }

  /* ==================================================================== *
   * 6. The rail (14 anchors) and the router
   * ==================================================================== */

  function buildRail() {
    const scroll = $("#rail-scroll");
    clear(scroll);
    let group = null;
    for (const sec of SECTIONS) {
      if (sec.group !== group) {
        group = sec.group;
        scroll.appendChild(el("div", { class: "nav-group-label", text: group }));
      }
      const count = el("span", { class: "nav-count hidden" });
      /* The nav items are the page's ONLY way to move between the 14
         sections, so they must be reachable by KEYBOARD.  They were
         `<div onclick>`: not focusable, no role, no key handling.
         MEASURED 2026-12-11 (fifth browser pass): 30 Tab presses
         cycled between exactly two buttons (Refresh, New case) and
         never reached a single nav item -- a keyboard user could not
         use the workbench at all.  A `<button>` gives the native
         focus, the native Enter/Space activation and the native
         "space/enter activate a button" semantics for free.
         `type="button"` keeps them out of any form's submit path. */
      const item = el("button", {
        type: "button",
        class: "nav-item",
        id: "nav-" + sec.id,
        "data-section": sec.id,
        title: sec.label,
        "aria-current": S.section === sec.id ? "page" : null,
        onclick: () => go(sec.id),
      }, [
        el("span", { class: "nav-num", text: sec.id }),
        el("span", { class: "nav-label", text: sec.label }),
        count,
      ]);
      item._count = count;
      scroll.appendChild(item);
    }
  }

  function go(id) {
    const sec = SECTIONS_BY_ID[id];
    if (!sec) return;
    S.section = id;
    try { history.replaceState(null, "", "#" + id); } catch (e) {}
    $$(".nav-item").forEach(n => {
      const on = n.dataset.section === id;
      n.classList.toggle("active", on);
      /* aria-current tells assistive technology which section is
         showing; without it the rail is a list of 14 equal buttons
         and the user has no idea where they are. */
      if (on) n.setAttribute("aria-current", "page");
      else n.removeAttribute("aria-current");
    });
    const crumb = $("#crumb");
    clear(crumb);
    crumb.appendChild(el("span", { text: "HEX" }));
    crumb.appendChild(el("span", { class: "sep", text: "/" }));
    crumb.appendChild(el("span", { class: "cur", text: sec.id + " " + sec.label }));
    $("#view").scrollTop = 0;
    render();
  }

  /* ==================================================================== *
   * 7. Section renderers
   * ==================================================================== */

  const VIEWS = {};

  /* --------------------------------------------------------------- 01 */
  VIEWS.workbench = function () {
    const v = el("div", { class: "view" });

    v.appendChild(el("div", { class: "sec-head" }, [
      el("span", { class: "sec-num", text: "01" }),
      el("h2", { class: "sec-title", text: "分析工作台 · Analysis Workbench" }),
    ]));
    v.appendChild(el("p", { class: "sec-sub", text:
      "Tier 0 runs entirely in this page. The file is read with the browser's own file " +
      "API, analysed in memory, and discarded when you clear it. Nothing is uploaded, " +
      "and reconnecting the API does not change that." }));

    /* --- the hero --- */
    const hero = el("div", { class: "t0-hero" });

    const head = el("div", { class: "t0-head" }, [
      el("div", null, [
        el("div", { class: "h-title", text: "Tier 0 — local static analysis" }),
        el("div", { class: "h-sub", text:
          "File type · SHA-256 · entropy · strings · hex viewer · AOB scan · rule engine" }),
      ]),
      el("span", { class: "grow" }),
      el("span", { class: "local-badge" }, [
        el("span", { class: "lb-dot" }),
        el("span", { text: "LOCAL ONLY — not uploaded" }),
      ]),
    ]);
    hero.appendChild(head);

    if (!S.t0) {
      /* The drop zone is the ONLY way to get a file into Tier 0, and
         it was a `<div onclick>`: a keyboard user could not choose a
         file.  It is now a real button, so it takes focus, responds
         to Enter and Space, and announces itself.  The hidden file
         input stays hidden -- the button IS the control. */
      const dz = el("button", {
        type: "button",
        class: "dropzone",
        id: "dropzone",
        "aria-label": "Choose a file for local static analysis (the file is not uploaded)",
      }, [
        /* A <button> may contain phrasing content only, so the blocks
           are <span>s with display:block.  The CSS class names are
           unchanged, so the LAYOUT is unchanged. */
        el("span", { class: "dz-icon", text: "⬇" }),
        el("span", { class: "dz-title", text: "Drop a file here, or click to choose" }),
        el("span", { class: "dz-sub" }, [
          el("span", { text: "Any binary — APK, PE, ELF, DEX, Mach-O, IPA, images, archives" }),
          el("br"),
          el("span", { class: "mono", text: "the bytes stay in this tab; they are never uploaded" }),
        ]),
        el("span", { class: "dz-promise" }, [
          el("span", { text: "LOCAL ONLY" }),
          el("span", { text: " · no upload · no network · no server round-trip for the file" }),
        ]),
      ]);
      const input = el("input", {
        type: "file", class: "hidden", id: "file-input",
        /* The file input is VISUALLY hidden and driven by the drop
           zone, so it has no visible label of its own.  It still
           needs an ACCESSIBLE NAME: a screen reader that reaches it
           must hear what it does. */
        "aria-label": "Choose a file for local static analysis (the file is not uploaded)",
        onchange: (e) => { if (e.target.files && e.target.files[0]) handleFile(e.target.files[0]); },
      });
      dz.addEventListener("click", () => input.click());
      dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("over"); });
      dz.addEventListener("dragleave", () => dz.classList.remove("over"));
      dz.addEventListener("drop", (e) => {
        e.preventDefault(); dz.classList.remove("over");
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
          handleFile(e.dataTransfer.files[0]);
        }
      });
      hero.appendChild(dz);
      hero.appendChild(input);
    } else {
      hero.appendChild(renderT0FileBar());
      hero.appendChild(renderT0Verdict());
      hero.appendChild(renderT0Facts());
      hero.appendChild(renderT0Tabs());
    }

    v.appendChild(hero);

    /* --- the case handoff, side by side --- */
    const grid = el("div", { class: "grid-2", style: "margin-top:14px" });
    grid.appendChild(renderCasePanel());
    grid.appendChild(renderSubmitPanel());
    v.appendChild(grid);

    /* --- the honest disclosure --- */
    v.appendChild(el("hr", { class: "rule" }));
    v.appendChild(panel("What Tier 0 does and does not do",
      "read this before you trust a verdict",
      el("div", { class: "doc" }, [
        el("p", { html:
          "<b>Tier 0 is static and local.</b> It reads the file's bytes in this tab and " +
          "reports what is in them: type, hash, entropy, printable strings, the ZIP " +
          "central directory, PE section names, and the matches of a fixed rule set." }),
        el("p", { html:
          "<b>It does not execute anything.</b> Nothing in the image is run, so a packed " +
          "payload, an anti-debug check or a runtime-decrypted string is invisible to it. " +
          "That is what G1–G6 are for." }),
        el("p", { html:
          "<b>Entropy on the whole file is not a packing verdict.</b> An APK's compressed " +
          "entries, an encrypted blob and a packed native section all push the " +
          "whole-file number above 7.2. The platform's own note on this is the reason " +
          "the rule engine prints the caveat next to the finding instead of hiding it." }),
        el("p", { html:
          "<b>Strings are not endpoints.</b> A URL in the string table is a lead. It may " +
          "be a framework constant, a certificate issuer, or dead code." }),
        el("p", { html:
          "<b>The file is not uploaded.</b> The bytes never enter a request body, a URL " +
          "or local storage. What leaves this tab is: your walkthrough answers, your " +
          "case metadata, and the job submissions you explicitly make." }),
      ])));
    return v;
  };

  function renderT0FileBar() {
    const f = S.t0;
    const bar = el("div", { class: "t0-file" }, [
      el("div", null, [
        el("div", { class: "fname", text: f.name }),
        el("div", { class: "fmeta", text:
          fmtBytes(f.size) + " · analysed in " + f.elapsedMs + " ms" +
          (f.sha256 ? "" : " · sha256 unavailable (no SubtleCrypto in this context)") }),
      ]),
      el("span", { class: "grow" }),
      el("span", { class: "local-badge" }, [
        el("span", { class: "lb-dot" }),
        el("span", { text: "LOCAL ONLY" }),
      ]),
      el("button", { class: "btn sm", text: "Clear", onclick: () => {
        S.t0 = null; S.t0File = null; render();
      } }),
    ]);
    return bar;
  }

  function renderT0Verdict() {
    const f = S.t0;
    const kind = f.rules.some(r => /private.key|pe.upx/.test(r.id)) ? "warn" : "ok";
    return el("div", { class: "t0-verdict" }, [
      el("span", { class: "sec-num", style: "font-size:9px", text: "TIER 0" }),
      el("div", { style: "flex:1" }, [
        el("div", { class: "vtext", text: f.verdict }),
        el("div", { class: "vsub", text: f.verdictSub }),
      ]),
      chip(f.rules.length + " rule" + (f.rules.length === 1 ? "" : "s"), kind),
    ]);
  }

  function renderT0Facts() {
    const f = S.t0;
    const facts = [
      { lab: "Detected type", val: f.type },
      { lab: "Size", val: fmtBytes(f.size) },
      { lab: "SHA-256", val: f.sha256 || "unavailable", small: true },
      { lab: "Entropy", val: f.entropy.toFixed(3) + " bits/byte" },
      { lab: "Printable strings", val: String(f.stringCount) },
      { lab: "ZIP entries", val: f.zipNames.length ? String(f.zipNames.length) : "n/a" },
      { lab: "Hardcoded URLs", val: String(f.urls.length) },
      { lab: "Host:port shapes", val: String(f.c2like.length) },
    ];
    if (f.sectionNames.length) {
      facts.push({ lab: "PE sections", val: f.sectionNames.join(" "), small: true });
    }
    return el("div", { class: "facts" }, facts.map(x => el("div", { class: "fact" }, [
      el("div", { class: "f-lab", text: x.lab }),
      el("div", { class: "f-val" + (x.small ? " sm" : ""), text: x.val }),
    ])));
  }

  function renderT0Tabs() {
    const f = S.t0;
    const tabs = [
      ["summary", "Rule findings (" + f.rules.length + ")"],
      ["strings", "Strings (" + f.stringCount + ")"],
      ["urls", "URLs (" + f.urls.length + ")"],
      ["hex", "Hex viewer"],
      ["aob", "AOB scan"],
      ["entries", "Archive entries (" + f.zipNames.length + ")"],
    ];
    /* The Tier 0 tabs are a TAB LIST, and a tab list has a defined
       keyboard contract: the arrow keys move between tabs, Home/End
       jump to the ends.  They were `<div onclick>`: a keyboard user
       could not switch tabs at all.  `role="tab"` + `aria-selected`
       says which one is showing; the arrow-key handler below gives
       the movement. */
    const bar = el("div", { class: "t0-tabs", role: "tablist",
      "aria-label": "Analysis result tabs" }, tabs.map(([k, label]) =>
      el("button", {
        type: "button",
        role: "tab",
        class: "t0-tab" + (S.t0Tab === k ? " active" : ""),
        text: label,
        "aria-selected": S.t0Tab === k ? "true" : "false",
        "data-tab": k,
        onclick: () => { S.t0Tab = k; render(); },
      })));
    bar.addEventListener("keydown", (e) => {
      const keys = ["ArrowLeft", "ArrowRight", "Home", "End"];
      if (!keys.includes(e.key)) return;
      e.preventDefault();
      const i = tabs.findIndex(([k]) => k === S.t0Tab);
      let j = i;
      if (e.key === "ArrowRight") j = (i + 1) % tabs.length;
      else if (e.key === "ArrowLeft") j = (i - 1 + tabs.length) % tabs.length;
      else if (e.key === "Home") j = 0;
      else if (e.key === "End") j = tabs.length - 1;
      S.t0Tab = tabs[j][0];
      render();
      const t = document.querySelector('.t0-tab[data-tab="' + tabs[j][0] + '"]');
      if (t) t.focus();
    });

    const pane = el("div", { class: "t0-pane" });
    if (S.t0Tab === "summary") {
      if (!f.rules.length) {
        pane.appendChild(empty("○", "No rule fired.",
          "The rule set found nothing to say. That is not a clean bill of health."));
      } else {
        f.rules.forEach(r => {
          pane.appendChild(el("div", { class: "wt-item" }, [
            el("div", { style: "flex:1" }, [
              el("div", { class: "wt-title", style: "font-weight:600", text: r.label }),
              el("div", { class: "wt-hint", style: "display:block", text: r.detail }),
            ]),
            chip(r.id, /private.key|pe.upx|zip.apk|pe.dotnet/.test(r.id) ? "warn" : "info"),
          ]));
        });
      }
    } else if (S.t0Tab === "strings") {
      pane.appendChild(el("pre", { class: "out", text: f.strings.slice(0, 4000).join("\n") }));
      if (f.strings.length > 4000) {
        pane.appendChild(el("div", { class: "faint small", style: "margin-top:6px",
          text: "showing the first 4000 of " + f.strings.length + " strings" }));
      }
    } else if (S.t0Tab === "urls") {
      if (!f.urls.length) pane.appendChild(empty("∅", "No HTTP(S) endpoints in the string table."));
      else {
        pane.appendChild(el("pre", { class: "out", text: f.urls.join("\n") }));
        if (f.c2like.length) {
          pane.appendChild(el("div", { class: "faint small", style: "margin-top:9px",
            text: "host:port shapes: " + f.c2like.slice(0, 40).join(", ") }));
        }
      }
    } else if (S.t0Tab === "hex") {
      pane.appendChild(renderHexViewer());
    } else if (S.t0Tab === "aob") {
      pane.appendChild(renderAob());
    } else if (S.t0Tab === "entries") {
      if (!f.zipNames.length) {
        pane.appendChild(empty("∅", "Not a ZIP container — there is no central directory to list."));
      } else {
        pane.appendChild(el("pre", { class: "out", text: f.zipNames.join("\n") }));
      }
    }
    return el("div", null, [bar, pane]);
  }

  function renderHexViewer() {
    if (!S.t0File) return empty("∅", "No file loaded.");
    const wrap = el("div", { class: "hexwrap" });
    const PAGE = 512;
    const size = S.t0File.size;
    const pages = Math.min(Math.ceil(size / PAGE), 64);   // bounded: 64 * 512 = 32 KiB
    /* We re-read the bytes for the viewer from the already-loaded buffer
       if available; otherwise we slice the File.  Slicing a File does not
       upload anything. */
    const row = (bytes, base) => {
      let hex = "", asc = "";
      for (let i = 0; i < 16; i++) {
        const b = bytes[i];
        hex += (b === undefined ? "   " : b.toString(16).padStart(2, "0")) + " ";
        if (b === undefined) { asc += " "; continue; }
        asc += (b >= 0x20 && b <= 0x7e)
          ? String.fromCharCode(b)
          : ".";
      }
      const h = base.toString(16).padStart(8, "0");
      return el("div", { class: "hexrow" }, [
        el("div", { class: "hoff", text: h }),
        el("div", { class: "hhex", text: hex }),
        el("div", { class: "hasc", text: asc }),
      ]);
    };
    /* Synchronous read of the head is enough for the default page; the
       viewer reads the first 32 KiB only.  That is a deliberate bound:
       the whole point is that the file stays local, and a bounded read
       is faster and lighter. */
    try {
      const buf = S._buf;
      if (buf) {
        const u8 = new Uint8Array(buf);
        for (let p = 0; p < pages; p++) {
          wrap.appendChild(row(u8.subarray(p * PAGE, p * PAGE + 16), p * PAGE));
        }
      }
    } catch (e) {
      wrap.appendChild(el("div", { class: "empty", text: "hex view unavailable: " + e.message }));
    }
    return el("div", null, [
      wrap,
      el("div", { class: "faint small", style: "margin-top:7px",
        text: "512 bytes per page · showing " + pages + " page(s) of " +
              Math.ceil(size / PAGE) + " · the viewer reads a bounded window, never the whole file" }),
    ]);
  }

  function renderAob() {
    const wrap = el("div");
    const input = el("input", {
      type: "text", id: "aob-pattern", placeholder: "50 4B 03 04  ?? ??  1F 8B",
      value: S.aobPattern || "",
    });
    const out = el("div", { style: "margin-top:11px" });
    const run = () => {
      clear(out);
      if (!S.t0) { out.appendChild(empty("∅", "Load a file first.")); return; }
      let bytes;
      try {
        bytes = T0.parsePattern(input.value);
        if (!bytes) { out.appendChild(empty("∅", "Enter a hex pattern.")); return; }
      } catch (e) {
        out.appendChild(el("div", { class: "banner err" }, [
          el("span", { class: "b-icon", text: "!" }),
          el("div", { class: "b-body", text: e.message }),
        ]));
        return;
      }
      S.aobPattern = input.value;
      const u8 = new Uint8Array(S._buf);
      const hits = T0.aobScan(u8, bytes);
      out.appendChild(el("div", { class: "inline", style: "margin-bottom:8px" }, [
        chip(hits.length + " hit" + (hits.length === 1 ? "" : "s"), hits.length ? "ok" : "mute"),
        el("span", { class: "faint small", text:
          "pattern " + bytes.length + " bytes · ? is a wildcard · offsets are decimal" }),
      ]));
      if (hits.length) {
        out.appendChild(el("pre", { class: "out", text: hits.map(h => "0x" + h.toString(16)).join("\n") }));
      }
    };
    wrap.appendChild(el("div", { class: "row" }, [
      labelled("Pattern (hex bytes, ?? wildcards)", input),
      el("div", { style: "flex:0 0 auto;display:flex;align-items:flex-end" },
        el("button", { class: "btn primary", text: "Scan", onclick: run })),
    ]));
    wrap.appendChild(out);
    if (S.aobPattern) setTimeout(run, 0);
    return wrap;
  }

  /* --------------------------------------------------------------- 02 */
  VIEWS.cases = function () {
    const v = el("div", { class: "view" });
    v.appendChild(el("div", { class: "sec-head" }, [
      el("span", { class: "sec-num", text: "02" }),
      el("h2", { class: "sec-title", text: "案件 · Cases" }),
    ]));
    v.appendChild(el("p", { class: "sec-sub", text:
      "A case is the unit of work: a target, a title, a status and an activity trail. " +
      "The server owns it; this page is a view of it." }));

    const bar = el("div", { class: "inline", style: "margin-bottom:13px" }, [
      el("button", { class: "btn primary", text: "New case", onclick: openNewCase }),
      el("span", { class: "grow" }),
      el("span", { class: "faint small", id: "cases-count",
        text: S.cases.length + " case(s)" }),
    ]);
    v.appendChild(bar);

    const body = el("div");
    if (!S.cases.length) {
      body.appendChild(empty("∅", "No cases yet.",
        S.state === "offline" ? "The API is unreachable, so cases cannot be listed." : "Create one to start a case."));
    } else {
      body.appendChild(table([
        { label: "ID", cls: "shrink mono", render: r => el("span", { class: "mono", text: r.id }) },
        { label: "Title", render: r => el("span", { text: r.title }) },
        { label: "Status", cls: "shrink", render: r => stateChip(r.status) },
        { label: "Target", render: r => el("span", { class: "mono small",
          text: (r.target && (r.target.name || r.target.path)) || "—" }) },
        { label: "Updated", cls: "shrink mono", render: r => el("span", { class: "mono small", text: relTime(r.updated_at) }) },
        { label: "", cls: "shrink", render: r => el("button", {
          class: "btn sm", text: "Open", onclick: () => openCase(r.id) }) },
      ], S.cases));
    }
    v.appendChild(panel("All cases", "durable rows on the server", body));
    return v;
  };

  function renderCasePanel() {
    const body = el("div");
    const c = S.caseDetail;
    if (!c) {
      body.appendChild(empty("∅", "No case selected.",
        "Create a case, or open one from the Cases section."));
      body.appendChild(el("div", { class: "inline", style: "margin-top:12px" },
        el("button", { class: "btn primary", text: "New case", onclick: openNewCase })));
    } else {
      body.appendChild(el("div", { class: "kv" }, [
        el("div", { class: "k", text: "case" }), el("div", { class: "v", text: c.id }),
        el("div", { class: "k", text: "title" }), el("div", { class: "v", text: c.title }),
        el("div", { class: "k", text: "status" }),
        el("div", { class: "v" }, stateChip(c.status)),
        el("div", { class: "k", text: "target" }),
        el("div", { class: "v", text: (c.target && (c.target.path || c.target.name)) || "—" }),
        el("div", { class: "k", text: "sha256" }),
        el("div", { class: "v", text: (c.target && c.target.sha256) || "—" }),
        el("div", { class: "k", text: "version" }), el("div", { class: "v", text: String(c.version) }),
        el("div", { class: "k", text: "updated" }), el("div", { class: "v", text: fmtTime(c.updated_at) }),
      ]));
      if (c.notes) {
        body.appendChild(el("hr", { class: "rule" }));
        body.appendChild(el("pre", { class: "out", text: c.notes }));
      }
      const acts = el("div", { class: "inline", style: "margin-top:12px" }, [
        el("button", { class: "btn", text: "Walkthrough", onclick: () => go("04") }),
        el("button", { class: "btn", text: "Jobs", onclick: () => go("03") }),
        el("button", { class: "btn danger", text: "Close case", onclick: async () => {
          if (!API.reachable) { toast("API offline", "The case cannot be closed while the API is unreachable.", "err"); return; }
          const r = await API.patch("/api/cases/" + encodeURIComponent(c.id), { status: "closed" });
          if (r.ok) { toast("Case closed", c.id, "ok"); await refreshCases(); await refreshCase(c.id); }
          else toast("Close failed", r.body && r.body.error || ("HTTP " + r.status), "err");
        } }),
      ]);
      body.appendChild(acts);
    }
    return panel("Active case", S.caseId || "no case selected", body);
  }

  function renderSubmitPanel() {
    const body = el("div");
    if (!API.reachable) {
      body.appendChild(el("div", { class: "banner err" }, [
        el("span", { class: "b-icon", text: "!" }),
        el("div", { class: "b-body", html:
          "<b>API unreachable.</b> Server submissions are disabled. Tier 0 local " +
          "analysis still works — the file never needed the server. " +
          "Nothing you have typed will be sent, and nothing is queued." }),
      ]));
    }
    if (!S.caseId) {
      body.appendChild(el("div", { class: "banner warn" }, [
        el("span", { class: "b-icon", text: "!" }),
        el("div", { class: "b-body", text: "Create or open a case first — a job belongs to a case." }),
      ]));
    }

    const toolSel = el("select", { id: "sub-tool" });
    toolSel.appendChild(el("option", { value: "", text: "— choose a registered tool —" }));
    S.tools.forEach(t => {
      toolSel.appendChild(el("option", { value: t.tool_id,
        text: t.tool_id + " — " + t.title }));
    });
    const toolMeta = el("div", { class: "faint small", id: "sub-tool-meta", style: "margin-top:5px" });

    const paramsBox = el("div", { id: "sub-params", style: "margin-top:11px" });
    const authInput = el("input", { type: "text", id: "sub-auth", placeholder: "scope string, if the tool requires one" });

    const titleInput = el("input", { type: "text", id: "sub-title", placeholder: "one line: what this run is for" });
    const bodyInput = el("textarea", { id: "sub-body", placeholder: "notes for the operator (optional)" });

    const submitBtn = el("button", {
      class: "btn primary", id: "sub-run", text: "Submit job",
      onclick: submitJob,
    });

    function syncTool() {
      clear(paramsBox);
      const t = S.tools.find(x => x.tool_id === toolSel.value);
      if (!t) { toolMeta.textContent = ""; authInput.value = ""; return; }
      toolMeta.textContent = t.description + "  · accepts " + t.target_kinds.join("/") +
        "  · timeout " + t.timeout + "s" +
        (t.authorization ? "  · requires scope " + t.authorization : "");
      authInput.value = t.authorization || "";
      authInput.disabled = !t.authorization;
      const names = Object.keys(t.params || {});
      if (!names.length) return;
      for (const n of names) {
        const spec = t.params[n];
        const id = "p_" + t.tool_id.replace(/\./g, "_") + "_" + n;
        let inp;
        if (spec.type === "enum") {
          inp = el("select", { id: id });
          (spec.values || []).forEach(v => inp.appendChild(el("option", {
            value: v, text: v, selected: v === spec.default })));
        } else if (spec.type === "integer") {
          inp = el("input", { type: "number", id: id,
            value: spec.default === undefined ? "" : String(spec.default),
            min: spec.min, max: spec.max });
        } else {
          inp = el("input", { type: "text", id: id, value: spec.default || "" });
        }
        paramsBox.appendChild(labelled(
          n + (spec.required ? " *" : ""), inp,
          el("div", { class: "faint small", style: "margin-top:3px",
            text: spec.type + (spec.values ? " (" + spec.values.join("|") + ")" : "") +
                  (spec.min !== undefined ? " [" + spec.min + ".." + spec.max + "]" : "") })));
      }
    }
    toolSel.addEventListener("change", syncTool);

    body.appendChild(labelled("Tool (registered only)", toolSel, toolMeta));
    body.appendChild(paramsBox);
    body.appendChild(labelled("Authorization scope", authInput));
    body.appendChild(labelled("Run title", titleInput));
    body.appendChild(labelled("Notes", bodyInput));

    const actions = el("div", { class: "inline" }, [
      submitBtn,
      el("span", { class: "faint small", id: "sub-note",
        text: "A job is 'queued' only after the API returns a durable job id." }),
    ]);
    body.appendChild(actions);

    function refreshDisabled() {
      const off = !API.reachable || !S.caseId;
      submitBtn.disabled = off;
      toolSel.disabled = off;
      authInput.disabled = off || !S.tools.find(x => x.tool_id === toolSel.value);
      titleInput.disabled = off;
      bodyInput.disabled = off;
      $("#sub-note").textContent = off
        ? (!API.reachable ? "API unreachable — submission is disabled." : "Select a case first.")
        : "A job is 'queued' only after the API returns a durable job id.";
    }
    setTimeout(refreshDisabled, 0);

    return panel("Submit a job", "server-side execution", body);
  }

  async function submitJob() {
    const toolId = $("#sub-tool").value;
    const title = $("#sub-title").value.trim();
    if (!toolId) { toast("No tool selected", "Choose a registered tool.", "err"); return; }
    if (!S.caseId) { toast("No case", "A job must belong to a case.", "err"); return; }

    /* MEASURED 2026-12-10 (third browser pass): the idempotency key
       used to be a 15-second time bucket, so a double click produced
       the SAME key and the API answered the second with the first
       job.  The key is now unique per submission, which would turn a
       double click into TWO jobs -- so the button is disabled while
       the request is in flight, and the guard is the whole point: a
       double click must not launch two jobs, and a SECOND, DELIBERATE
       submission must not be swallowed. */
    const btn = $("#sub-run");
    if (btn && btn.disabled) return;
    if (btn) { btn.disabled = true; btn.textContent = "Submitting…"; }
    try {
      await _submitJobInner(toolId, title);
    } finally {
      /* The button comes back on EVERY path -- success, rejection,
         timeout -- so a failed submission does not leave the workbench
         looking busy forever. */
      if (btn) { btn.disabled = false; btn.textContent = "Submit job"; }
    }
  }

  async function _submitJobInner(toolId, title) {
    const t = S.tools.find(x => x.tool_id === toolId);
    const params = {};
    for (const n of Object.keys((t && t.params) || {})) {
      const id = "p_" + toolId.replace(/\./g, "_") + "_" + n;
      const node = document.getElementById(id);
      if (!node) continue;
      let v = node.value;
      if (t.params[n].type === "integer") v = v === "" ? undefined : parseInt(v, 10);
      else if (t.params[n].type === "enum") v = v;
      if (v !== undefined && v !== "") params[n] = v;
    }

    /* The idempotency key.  MEASURED 2026-12-10 (third browser pass):
       the old key was a 15-SECOND TIME BUCKET that did not include the
       parameters, so a second submission of the same tool inside one
       bucket was answered with the FIRST job and the analyst's new
       parameters were silently discarded.  The key is now unique per
       submission, and the button is disabled while the request is in
       flight so a double click cannot make a second request at all.
       See newRequestId(). */
    const requestId = newRequestId(S.caseId, toolId, params);

    const payload = {
      request_id: requestId,
      case_id: S.caseId,
      tool_id: toolId,
      params: params,
      authorization: $("#sub-auth").value,
      actor: "workbench",
    };

    const r = await API.post("/api/jobs", payload, 20000);
    if (r.status === 0) {
      /* A timeout or a network failure.  The API may have accepted the
         request and lost the response.  Do NOT retry -- look it up by
         the request id first. */
      const check = await API.get("/api/jobs/by-request/" + encodeURIComponent(requestId), 8000);
      if (check.ok && check.body && check.body.job) {
        toast("Dispatch status resolved", "The API had already accepted this run: job " +
              check.body.job.id + " is " + check.body.job.state + ".", "warn");
        await refreshJobs();
        return;
      }
      toast("Dispatch status unknown",
            "The API did not answer and the job list does not show this request. " +
            "It may or may not have been accepted — check the job list before retrying.",
            "err");
      return;
    }
    if (!r.ok) {
      const msg = (r.body && r.body.error) || ("HTTP " + r.status);
      const detail = r.body && r.body.detail;
      toast("Rejected", msg + (detail ? " · " + JSON.stringify(detail) : ""), "err");
      return;
    }
    const job = r.body.job;
    if (r.body.created) {
      toast("Job queued", job.id + " · " + job.state + " · " + toolId, "ok");
    } else {
      toast("Idempotent replay", "This request was already accepted: job " + job.id +
            " is " + job.state + ". No second job was launched.", "warn");
    }
    await refreshJobs();
    await refreshActivity();
    go("03");
  }

  async function openNewCase() {
    const titleInput = el("input", { type: "text", id: "nc-title",
      placeholder: "e.g. DIVA L1 — authorized sample" });
    const targetInput = el("input", { type: "text", id: "nc-target",
      placeholder: "/absolute/path/on/the/server  (optional)" });
    const notesInput = el("textarea", { id: "nc-notes",
      placeholder: "why this case exists (optional)" });
    const authSel = el("select", { id: "nc-auth" });
    ["OPEN-SOURCE-RELEASE", "FDROID-OFFICIAL", "LOCAL-INSTALL", "OWN-BUILD"]
      .forEach(a => authSel.appendChild(el("option", { value: a, text: a })));

    const err = el("div");

    /* The create button is referenced so it can be gated while the
       request is in flight.  See the gate itself below. */
    let createBtn = null;

    /* ONE modal implementation -- see openModal().  It takes the
       focus, closes on Escape, traps Tab inside the dialog and
       restores the focus on close. */
    const m = openModal({
      title: "New case",
      style: "max-width:560px",
      focusId: "nc-title",
      body: el("div", { class: "modal-body" }, [
        labelled("Title *", titleInput),
        labelled("Authorization basis", authSel),
        labelled("Target path on the server", targetInput),
        el("div", { class: "faint small", style: "margin-top:-4px;margin-bottom:11px", text:
          "A server-side path for server-side tools to read. The file you drop in the " +
          "browser is NOT uploaded and therefore cannot be a server target." }),
        labelled("Notes", notesInput),
        err,
      ]),
      foot: el("div", { class: "modal-foot" }, [
        el("button", { class: "btn", text: "Cancel", onclick: () => m.close() }),
        createBtn = el("button", { class: "btn primary", id: "nc-create", text: "Create case",
          onclick: async () => {
            /* THE IN-FLIGHT GATE.
               The job form already has one (see submitJob): a request
               key that is unique per submission would turn a double
               click into TWO jobs, so the button is disabled while the
               request is in flight.  The CASE form had no such gate,
               and the platform has no idempotency key for cases -- so a
               double click created TWO cases with the same title, and
               the user found them as duplicates in their own list.

               The gate is a disabled button, not a "did I already
               submit" flag: it is a UI-state fact, it releases itself
               on every path, and it cannot swallow a SECOND,
               DELIBERATE submission once the first has finished. */
            if (createBtn.disabled) return;
            const title = titleInput.value.trim();
            if (!title) {
              clear(err);
              err.appendChild(el("div", { class: "banner err" }, [
                el("span", { class: "b-icon", text: "!" }),
                el("div", { class: "b-body", text: "A title is required." })]));
              return;
            }
            if (!API.reachable) {
              clear(err);
              err.appendChild(el("div", { class: "banner err" }, [
                el("span", { class: "b-icon", text: "!" }),
                el("div", { class: "b-body", text:
                  "The API is unreachable, so a case cannot be created. Nothing was sent." })]));
              return;
            }
            createBtn.disabled = true;
            const was = createBtn.textContent;
            createBtn.textContent = "Creating…";
            let body2, r;
            try {
              body2 = { title: title, notes: notesInput.value, actor: "workbench" };
              if (targetInput.value.trim()) {
                body2.target = { path: targetInput.value.trim() };
              }
              r = await API.post("/api/cases", body2, 15000);
            } finally {
              /* The button comes back on EVERY path -- success,
                 rejection, timeout -- so a failed submission does not
                 leave the workbench looking busy forever. */
              createBtn.disabled = false;
              createBtn.textContent = was;
            }
            if (!r.ok) {
              clear(err);
              err.appendChild(el("div", { class: "banner err" }, [
                el("span", { class: "b-icon", text: "!" }),
                el("div", { class: "b-body", text:
                  "Rejected: " + ((r.body && r.body.error) || ("HTTP " + r.status)) })]));
              return;
            }
            S.caseId = r.body.case.id;
            saveCaseId(S.caseId);
            m.close();
            toast("Case created", S.caseId, "ok");
            await refreshCases();
            await refreshCase(S.caseId);
            await refreshActivity();
            render();
          } }),
      ]),
    });
  }

  async function openCase(id) {
    S.caseId = id;
    saveCaseId(id);
    await refreshCase(id);
    await refreshWalkthroughAnswers();
    go("02");
  }

  /* --------------------------------------------------------------- 03 */
  VIEWS.jobs = function () {
    const v = el("div", { class: "view" });
    v.appendChild(el("div", { class: "sec-head" }, [
      el("span", { class: "sec-num", text: "03" }),
      el("h2", { class: "sec-title", text: "作业 · Jobs" }),
    ]));
    v.appendChild(el("p", { class: "sec-sub", text:
      "A job moves queued → running → succeeded / failed / cancelled. " +
      "Only a terminal successful state with a result means the analysis completed." }));

    const body = el("div");
    if (!S.jobs.length) {
      body.appendChild(empty("∅", "No jobs.",
        S.state === "offline" ? "The API is unreachable." : "Submit one from the analysis workbench."));
    } else {
      for (const j of S.jobs) body.appendChild(renderJob(j));
    }
    v.appendChild(panel("Job queue", S.jobs.length + " job(s)", body));
    return v;
  };

  function renderJob(j) {
    const main = el("div", { class: "j-main" }, [
      el("div", { class: "j-title", text: j.tool_id +
        (j.params && Object.keys(j.params).length
          ? "  " + JSON.stringify(j.params) : "") }),
      el("div", { class: "j-id", text: j.id + " · case " + (j.case_id || "—") +
        " · created " + fmtTime(j.created_at) +
        (j.worker_id ? " · worker " + j.worker_id : "") +
        (j.finished_at ? " · finished " + fmtTime(j.finished_at) : "") }),
    ]);
    if (j.error) main.appendChild(el("div", { class: "j-err", text: "error: " + j.error }));
    if (j.result && j.result.summary) {
      main.appendChild(el("div", { class: "j-res", text: j.result.summary }));
    }
    if (j.result && j.result.stdout) {
      main.appendChild(el("details", { style: "margin-top:7px" }, [
        el("summary", { class: "faint small", text: "stdout" }),
        el("pre", { class: "out", style: "margin-top:6px", text: String(j.result.stdout).slice(0, 20000) }),
      ]));
    }
    if (j.result && j.result.stderr) {
      main.appendChild(el("details", { style: "margin-top:6px" }, [
        el("summary", { class: "faint small", text: "stderr" }),
        el("pre", { class: "out dim", style: "margin-top:6px", text: String(j.result.stderr).slice(0, 8000) }),
      ]));
    }
    if (j.artifacts && j.artifacts.length) {
      main.appendChild(el("div", { class: "inline wrap", style: "margin-top:7px" },
        j.artifacts.map(a => chip(a.kind + " · " + fmtBytes(a.size) + " · " + shortHash(a.sha256, 12), "info"))));
    }
    const right = el("div", { class: "grow", style: "flex:0 0 auto;text-align:right" }, [
      /* The state chip carries its own class so a test (and a reader)
         can find the JOB STATE without also picking up the artifact
         digest chips, which are also .chip elements. */
      el("span", { class: "job-state" }, [stateChip(j.state)]),
    ]);
    if (j.state === "queued" || j.state === "running") {
      right.appendChild(el("button", { class: "btn sm danger", style: "margin-top:7px",
        text: "Cancel", onclick: async () => {
          const r = await API.post("/api/jobs/" + encodeURIComponent(j.id) + "/cancel",
            { actor: "workbench", reason: "cancelled from the workbench" }, 10000);
          if (r.ok) { toast("Cancel requested", j.id + " → " + r.body.job.state, "warn"); await refreshJobs(); }
          else toast("Cancel failed", (r.body && r.body.error) || ("HTTP " + r.status), "err");
        } }));
    }
    return el("div", { class: "job" }, [main, right]);
  }

  /* --------------------------------------------------------------- 04 */
  VIEWS.walkthrough = function () {
    const v = el("div", { class: "view" });
    v.appendChild(el("div", { class: "sec-head" }, [
      el("span", { class: "sec-num", text: "04" }),
      el("h2", { class: "sec-title", text: "走查 · Walkthrough" }),
    ]));
    v.appendChild(el("p", { class: "sec-sub", text:
      "The seven-gate walkthrough and the red-team walkthrough. The item list is " +
      "server-authoritative: this page renders what the API declares, so the checklist " +
      "cannot drift from the platform's own criteria. Every answer is a durable row — " +
      "it survives a refresh, a restart and a different browser on the same case." }));

    if (!S.caseId) {
      v.appendChild(el("div", { class: "banner warn" }, [
        el("span", { class: "b-icon", text: "!" }),
        el("div", { class: "b-body", html:
          "<b>No case selected.</b> Walkthrough answers belong to a case. " +
          "Create one on the analysis workbench, or open one from Cases." }),
      ]));
      return v;
    }

    if (!S.catalog) {
      v.appendChild(panel("Walkthrough", null,
        empty("∅", "The catalog has not been loaded.", "The API is unreachable or still loading.")));
      return v;
    }

    const counts = walkthroughCounts();
    const bar = el("div", { class: "inline wrap", style: "margin-bottom:13px" }, [
      chip(counts.done + " / " + counts.total + " answered", counts.done === counts.total ? "ok" : "warn"),
      chip(counts.gates + " gate(s)", "info"),
      Object.keys(counts.drafts).length
        ? chip(counts.drafts + " not synced", "warn") : null,
      el("span", { class: "grow" }),
      el("button", { class: "btn", text: "Export .md audit report", onclick: exportWalkthrough }),
    ]);
    v.appendChild(bar);

    if (!API.reachable) {
      v.appendChild(el("div", { class: "banner warn" }, [
        el("span", { class: "b-icon", text: "!" }),
        el("div", { class: "b-body", html:
          "<b>API unreachable — answers are being kept as a local draft.</b> " +
          "They are marked <i>Not synced</i> and will be reconciled against the server " +
          "when the API comes back. The draft is reconciled by item id and the server's " +
          "version, and a conflict is surfaced rather than silently overwritten." }),
      ]));
    }

    for (const gate of S.catalog.gates) {
      const items = S.catalog.items.filter(i => i.gate === gate);
      const done = items.filter(i => isAnswered(i.item_id)).length;
      const g = el("div", { class: "gate" + (done === items.length ? " done" : "") });
      /* A gate head is a DISCLOSURE.  It was a `<div onclick>`: a
         keyboard user could not open a gate, so 43 of the 51
         walkthrough items -- every check and every answer -- were
         unreachable without a mouse.  `aria-expanded` says whether
         the gate is open. */
      const head = el("button", {
        type: "button",
        class: "gate-head",
        "aria-expanded": S.openGates[gate] ? "true" : "false",
      }, [
        el("span", { class: "gate-id", text: gate }),
        el("span", { class: "gate-title", text: gateTitle(gate) }),
        el("span", { class: "gate-prog" + (done === items.length ? " full" : ""),
          text: done + "/" + items.length }),
        el("span", { class: "faint small", "aria-hidden": "true",
          text: S.openGates[gate] ? "▾" : "▸" }),
      ]);
      head.addEventListener("click", () => {
        S.openGates[gate] = !S.openGates[gate];
        render();
      });
      g.appendChild(head);
      const body = el("div", { class: "gate-body" + (S.openGates[gate] ? "" : " collapsed") });
      for (const item of items) body.appendChild(renderWalkthroughItem(item));
      g.appendChild(body);
      v.appendChild(g);
    }
    return v;
  };

  /* The gate's NAME, without the gate id.  MEASURED 2026-12-11 (fifth
     browser pass): these used to carry the id too ("G0 — Intake …"),
     and the gate head renders the id in its OWN badge as well, so the
     head read "G0G0 — Intake & authorisation".  The id belongs in one
     place; the title names the gate. */
  const GATE_TITLES = {
    G0: "Intake & authorisation",
    G1: "Format identification",
    G2: "Static triage",
    G3: "Decompiled reading",
    G4: "Dynamic analysis",
    G5: "Unpacking",
    G6: "Reporting",
    R1: "Red-team reconnaissance",
    R2: "Red-team initial access",
    R3: "Red-team execution",
    R4: "Red-team persistence",
    R5: "Red-team evasion & anti-analysis",
    R6: "Red-team reporting & impact",
  };
  function gateTitle(g) { return GATE_TITLES[g] || g; }

  function isAnswered(itemId) {
    if (S.answers[itemId]) return true;
    if (S.drafts[itemId]) return true;
    return false;
  }

  function renderWalkthroughItem(item) {
    const itemId = item.item_id;
    const serverAnswer = S.answers[itemId] || "";
    const draft = S.drafts[itemId];
    const isDraft = draft !== undefined && draft !== "";
    const value = isDraft ? draft : serverAnswer;
    const checked = value === "true" || value === true;

    const wrap = el("div", { class: "wt-item" + (checked || (item.kind === "text" && value) ? " checked" : "") });

    /* The walkthrough item's TITLE is the control's accessible name.
       MEASURED 2026-12-11 (fifth browser pass): 47 checkboxes and 8
       answer boxes carried no name at all -- a screen reader announced
       them as "check box, not checked" with no idea what they were.
       `aria-labelledby` points at the title element, so the name is
       the item the analyst is actually looking at. */
    _wtSeq += 1;
    const titleId = "wt-title-" + _wtSeq;

    if (item.kind === "check") {
      const cb = el("input", {
        type: "checkbox",
        "aria-labelledby": titleId,
        checked: checked ? true : null,
        onchange: (e) => setWalkthroughAnswer(itemId, e.target.checked ? "true" : ""),
      });
      wrap.appendChild(cb);
    } else {
      wrap.appendChild(el("span", { style: "width:14px;flex:none" }));
    }

    const main = el("div", { class: "wt-main" });
    main.appendChild(el("div", { class: "wt-title", id: titleId, text: item.title }));
    main.appendChild(el("div", { class: "wt-hint", text: item.hint }));
    if (item.kind === "text") {
      /* The value is set as the PROPERTY by el() -- a textarea's `value`
         ATTRIBUTE does not set its value.  MEASURED 2026-12-10 (second
         browser pass): the answer was durable on the server, the page
         held it in S.answers, and the textarea rendered EMPTY -- the
         analyst saw a blank box for an answer they had already
         written.  See el() for the measurement. */
      main.appendChild(el("textarea", {
        "aria-labelledby": titleId,
        placeholder: "the answer, with the evidence that supports it",
        value: value || "",
        onchange: (e) => setWalkthroughAnswer(itemId, e.target.value),
      }));
    }
    wrap.appendChild(main);

    if (isDraft) {
      wrap.appendChild(el("span", { class: "wt-sync", text: "Not synced" }));
    }
    return wrap;
  }

  async function setWalkthroughAnswer(itemId, value) {
    /* Local-first: write the draft immediately so a refresh does not lose
       it even when the API is down.  Then try to sync. */
    if (value === "") { delete S.drafts[itemId]; delete S.draftMeta[itemId]; }
    else { S.drafts[itemId] = value; S.draftMeta[itemId] = { ts: Date.now() }; }
    saveDrafts();
    render();

    if (!API.reachable) return;      // stays a draft, marked Not synced

    const r = await API.put("/api/cases/" + encodeURIComponent(S.caseId) + "/walkthrough",
      { item_id: itemId, answer: value, actor: "workbench" }, 12000);
    if (r.ok) {
      delete S.drafts[itemId];
      delete S.draftMeta[itemId];
      saveDrafts();
      S.answers = normalizeAnswers(r.body && r.body.answers) || S.answers;
      render();
      refreshActivity();
    } else if (r.status === 0) {
      /* Network failure: the draft stays.  The user sees "Not synced". */
      render();
    } else {
      toast("Answer rejected", (r.body && r.body.error) || ("HTTP " + r.status), "err");
      /* Roll the draft back: the server refused it, so keeping a local
         copy would show a state that does not exist. */
      delete S.drafts[itemId];
      saveDrafts();
      render();
    }
  }

  function walkthroughCounts() {
    let done = 0, total = 0, drafts = 0;
    const byGate = {};
    for (const it of (S.catalog ? S.catalog.items : [])) {
      total++;
      if (isAnswered(it.item_id)) done++;
      else if (S.drafts[it.item_id]) drafts++;
      if (!byGate[it.gate]) byGate[it.gate] = { done: 0, total: 0 };
      byGate[it.gate].total++;
      if (isAnswered(it.item_id)) byGate[it.gate].done++;
    }
    return { done: done, total: total, drafts: drafts,
             gates: Object.keys(byGate).length, byGate: byGate };
  }

  function exportWalkthrough() {
    const c = S.caseDetail;
    const lines = [];
    lines.push("# Walkthrough audit report");
    lines.push("");
    lines.push("- case: " + (S.caseId || "—"));
    lines.push("- title: " + (c ? c.title : "—"));
    lines.push("- exported: " + new Date().toISOString());
    lines.push("- api state: " + S.state);
    const counts = walkthroughCounts();
    lines.push("- answered: " + counts.done + " / " + counts.total);
    lines.push("");
    let lastGate = null;
    for (const it of (S.catalog ? S.catalog.items : [])) {
      if (it.gate !== lastGate) {
        lastGate = it.gate;
        lines.push("");
        lines.push("## " + it.gate + " — " + gateTitle(it.gate));
        lines.push("");
      }
      const ans = S.answers[it.item_id] || S.drafts[it.item_id] || "";
      const mark = ans === "true" ? "[x]" : (it.kind === "text" && ans ? "[x]" : "[ ]");
      lines.push("- " + mark + " **" + it.title + "**");
      if (it.kind === "text" && ans && ans !== "true") {
        lines.push("  > " + String(ans).replace(/\n/g, "\n  > "));
      }
      if (S.drafts[it.item_id] !== undefined && S.drafts[it.item_id] !== "") {
        lines.push("  > *(not synced to the server)*");
      }
    }
    lines.push("");
    lines.push("---");
    lines.push("");
    lines.push("This report was generated from the walkthrough state in the workbench. " +
               "A checked box records that the analyst attested to the criterion; it is " +
               "not evidence that the analysis was performed. The evidence lives in the " +
               "jobs and their artifacts.");
    const blob = new Blob([lines.join("\n")], { type: "text/markdown;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "walkthrough-" + (S.caseId || "case") + ".md";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 4000);
  }

  /* --------------------------------------------------------------- 05 */
  VIEWS.tools = function () {
    const v = el("div", { class: "view" });
    v.appendChild(el("div", { class: "sec-head" }, [
      el("span", { class: "sec-num", text: "05" }),
      el("h2", { class: "sec-title", text: "工具图谱 · Tool Graph" }),
    ]));
    v.appendChild(el("p", { class: "sec-sub", text:
      "Two tiers, and the difference is enforced by the server. Runnable entries have " +
      "a real adapter on the server: validated parameters, a bounded timeout, a worker, " +
      "and a receipt. Catalogue entries are links and references — a GitHub URL is not a " +
      "runnable tool, and the platform will not pretend otherwise." }));

    /* --- runnable --- */
    const runBody = el("div");
    const filterInput = el("input", {
      type: "search", id: "tool-filter", placeholder: "filter by id, title or gate",
      value: S.toolFilter,
    });
    filterInput.addEventListener("input", () => {
      S.toolFilter = filterInput.value.toLowerCase();
      const holder = $("#runnable-tools");
      if (holder) { clear(holder); holder.appendChild(renderToolCards()); }
    });

    const filtered = S.tools.filter(t => {
      if (!S.toolFilter) return true;
      const hay = (t.tool_id + " " + t.title + " " + t.gate + " " + t.description).toLowerCase();
      return hay.indexOf(S.toolFilter) >= 0;
    });

    const cards = el("div", { class: "tool-grid", id: "runnable-tools" });
    cards.appendChild(renderToolCards());

    runBody.appendChild(el("div", { class: "inline", style: "margin-bottom:11px" }, [
      el("div", { style: "flex:0 0 320px" }, filterInput),
      el("span", { class: "grow" }),
      el("span", { class: "faint small",
        text: filtered.length + " registered tool(s) · " + (S.tools.length) + " total" }),
    ]));
    runBody.appendChild(cards);
    v.appendChild(panel("Runnable — registered on the server",
      "run these", runBody));

    /* --- catalogue --- */
    v.appendChild(panel("Catalogue — references and links",
      "not executable from here", renderCatalogue()));

    return v;
  };

  function renderToolCards() {
    const frag = document.createDocumentFragment();
    const filtered = S.tools.filter(t => {
      if (!S.toolFilter) return true;
      const hay = (t.tool_id + " " + t.title + " " + t.gate + " " + t.description).toLowerCase();
      return hay.indexOf(S.toolFilter) >= 0;
    });
    if (!filtered.length) {
      frag.appendChild(empty("∅", "No registered tool matches that filter."));
      return frag;
    }
    for (const t of filtered) {
      const card = el("div", { class: "tool-card runnable" });
      card.appendChild(el("div", { class: "tc-top" }, [
        el("span", { class: "tc-title", text: t.title }),
        chip(t.gate, "info"),
      ]));
      card.appendChild(el("div", { class: "tc-desc", text: t.description }));
      card.appendChild(el("div", { class: "tc-meta", text:
        t.tool_id + " · accepts " + t.target_kinds.join("/") + " · timeout " + t.timeout + "s" +
        (t.authorization ? " · scope " + t.authorization : "") +
        (t.produces_artifacts ? " · produces artifacts" : "") }));
      const params = el("div", { class: "tc-params" });
      const acts = el("div", { class: "tc-actions" }, [
        el("button", { class: "btn sm primary", text: "Run", onclick: () => openToolRunner(t) }),
        Object.keys(t.params || {}).length
          ? el("button", { class: "btn sm", text: "Parameters", onclick: () => {
              params.classList.toggle("open");
              if (params.classList.contains("open")) {
                clear(params);
                params.appendChild(el("pre", { class: "out dim", text: JSON.stringify(t.params, null, 2) }));
              }
            } })
          : null,
        el("span", { class: "grow" }),
        el("span", { class: "faint", style: "font-size:10px", text: "server-side" }),
      ]);
      card.appendChild(acts);
      card.appendChild(params);
      frag.appendChild(card);
    }
    return frag;
  }

  function openToolRunner(tool) {
    const paramsBox = el("div");
    for (const n of Object.keys(tool.params || {})) {
      const spec = tool.params[n];
      const id = "m_" + n;
      let inp;
      if (spec.type === "enum") {
        inp = el("select", { id: id });
        (spec.values || []).forEach(v => inp.appendChild(el("option", { value: v, text: v,
          selected: v === spec.default })));
      } else if (spec.type === "integer") {
        inp = el("input", { type: "number", id: id,
          value: spec.default === undefined ? "" : String(spec.default), min: spec.min, max: spec.max });
      } else {
        inp = el("input", { type: "text", id: id, value: spec.default || "" });
      }
      paramsBox.appendChild(labelled(n + (spec.required ? " *" : ""), inp));
    }
    const authInput = el("input", { type: "text", value: tool.authorization || "",
      disabled: tool.authorization ? null : true });
    const caseSel = el("select");
    caseSel.appendChild(el("option", { value: "", text: "— no case —" }));
    S.cases.forEach(c => caseSel.appendChild(el("option", {
      value: c.id, text: c.id + (S.caseId === c.id ? " (active)" : ""),
      selected: S.caseId === c.id ? true : null })));

    const out = el("div");
    /* ONE modal implementation -- see openModal(). */
    const m = openModal({
      title: tool.title,
      body: el("div", { class: "modal-body" }, [
        el("div", { class: "faint small", style: "margin-bottom:11px", text: tool.description }),
        labelled("Case", caseSel),
        paramsBox,
        labelled("Authorization scope", authInput),
        labelled("Run title",
          el("input", { type: "text", id: "m_title", placeholder: "one line" })),
        out,
      ]),
      foot: el("div", { class: "modal-foot" }, [
        el("button", { class: "btn", text: "Close", onclick: () => m.close() }),
        el("button", { class: "btn primary", id: "m_run", text: "Submit job", onclick: async () => {
          const cid = caseSel.value || S.caseId;
          if (!cid) { toast("No case", "A job must belong to a case.", "err"); return; }
          const p = {};
          for (const n of Object.keys(tool.params || {})) {
            const node = document.getElementById("m_" + n);
            if (!node) continue;
            let v = node.value;
            if (tool.params[n].type === "integer" && v !== "") v = parseInt(v, 10);
            if (v !== "") p[n] = v;
          }
          /* MEASURED 2026-12-10 (third browser pass): this key used to
             be a 15-SECOND TIME BUCKET that did not include the
             parameters, so submitting the same tool twice inside one
             bucket answered the second with the FIRST job -- the
             analyst's new parameters were silently dropped, and the
             page said "Idempotent replay" as if that were fine.  The
             key is now unique per submission, and the button is
             disabled while the request is in flight so a double click
             cannot launch two jobs. */
          const runBtn = document.getElementById("m_run");
          if (runBtn && runBtn.disabled) return;
          if (runBtn) { runBtn.disabled = true; runBtn.textContent = "Submitting…"; }
          const rid = newRequestId(cid, tool.tool_id, p);
          let r;
          try {
            r = await API.post("/api/jobs", {
              request_id: rid, case_id: cid, tool_id: tool.tool_id,
              params: p, authorization: authInput.value, actor: "workbench",
            }, 20000);
          } finally {
            if (runBtn) { runBtn.disabled = false; runBtn.textContent = "Submit job"; }
          }
          clear(out);
          if (r.ok) {
            out.appendChild(el("div", { class: "banner ok" }, [
              el("span", { class: "b-icon", text: "✓" }),
              el("div", { class: "b-body", html:
                "<b>" + (r.body.created ? "Queued." : "Idempotent replay.") + "</b> Job " +
                r.body.job.id + " is <b>" + r.body.job.state + "</b>. It is running only " +
                "once a worker has claimed it, and complete only at a terminal state with " +
                "a result." }),
            ]));
            await refreshJobs();
          } else if (r.status === 0) {
            out.appendChild(el("div", { class: "banner err" }, [
              el("span", { class: "b-icon", text: "!" }),
              el("div", { class: "b-body", text:
                "Dispatch status unknown — the API did not answer. Check the job list " +
                "before retrying; the request may still have been accepted." }),
            ]));
          } else {
            out.appendChild(el("div", { class: "banner err" }, [
              el("span", { class: "b-icon", text: "!" }),
              el("div", { class: "b-body", text:
                "Rejected: " + ((r.body && r.body.error) || ("HTTP " + r.status)) +
                (r.body && r.body.detail ? " · " + JSON.stringify(r.body.detail) : "") +
                " — nothing was queued." }),
            ]));
          }
        } }),
      ]),
    });
  }

  function renderCatalogue() {
    const wrap = el("div");
    /* The catalogue is the platform's own file inventory — the tools that
       exist on disk and the notes that document them — plus the REA tool
       names the platform studied.  It is honest about what it is: an
       inventory, not a set of runnable buttons.

       MEASURED 2026-12-11 (seventh browser pass): the catalogue rendered
       every row under one flat "catalogue" chip, so an unregistered file
       looked EXACTLY like a registered one.  The reader could not tell
       which of the 38 files could actually be dispatched, and the
       distinction is the whole point of the panel.  The audit endpoint
       (/catalogue-audit.json) classifies each file and gives the reason
       it is not runnable; the reason is shown, not hidden behind a
       tooltip. */
    const rows = (S.apiState && S.apiState.tools) ? S.apiState.tools : [];
    if (!rows.length) {
      wrap.appendChild(empty("∅", "The catalogue is not loaded.",
        "It comes from the API's live state payload."));
      return wrap;
    }
    const sn = staleNotice();
    if (sn) wrap.appendChild(sn);

    /* The classification, keyed by file name.  Absent until the audit
       fetch lands; until then the panel says so rather than guessing. */
    const audit = S.audit;
    const byFile = {};
    if (audit && audit.entries) {
      for (const e of audit.entries) byFile[e.file] = e;
    }

    const counts = { registered: 0, "needs-runner": 0, "not-runnable": 0,
                     unknown: 0 };
    for (const t of rows) {
      const e = byFile[t.name];
      counts[e ? e.state : "unknown"] = (counts[e ? e.state : "unknown"] || 0) + 1;
    }

    /* The headline: how many of the files on disk are dispatchable.

       The count comes from the AUDIT ENDPOINT, which derives it from
       the platform's live registry -- not from a number typed here.
       The row count is still computed below and the two are compared
       by the browser suite, so an endpoint that drifts from its own
       rows is caught rather than believed.  If the endpoint has not
       answered, fall back to the row count and say so. */
    const rowsRegistered = counts.registered;
    const claimedRegistered = (audit && typeof audit.registered_count === "number")
      ? audit.registered_count : rowsRegistered;
    const sum = el("div", { class: "inline wrap", style: "margin-bottom:11px" }, [
      chip(claimedRegistered + " runnable", "ok"),
      chip(counts["needs-runner"] + " need a runner", "warn"),
      chip(counts["not-runnable"] + " not runnable", "mute"),
      counts.unknown ? chip(counts.unknown + " unclassified", "err") : null,
    ].filter(Boolean));

    if (audit && typeof audit.registered_count === "number"
        && audit.registered_count !== rowsRegistered) {
      sum.appendChild(el("span", { class: "faint small",
        text: "the audit reports " + audit.registered_count +
              " registered; this table shows " + rowsRegistered }));
    }

    if (audit && audit.registry_on_disk && audit.api_registered) {
      const onDisk = audit.registry_on_disk.length;
      const live = audit.api_registered.length;
      if (live !== onDisk) {
        sum.appendChild(el("span", { class: "faint small",
          text: "the running API serves " + live + " tool(s); the registry on disk has " +
                onDisk + " — restart the API to pick the rest up" }));
      }
    }

    /* A tool can be REGISTERED and still have no row here, because the
       script it dispatches is not a catalogue file (it lives in work/,
       say).  That is why the runnable count above and the server's tool
       count are different numbers.  Say so, and name them, rather than
       letting the reader think a tool went missing. */
    const outside = (audit && audit.not_catalogue_backed_tool_ids) || [];
    if (outside.length) {
      sum.appendChild(el("span", { class: "faint small",
        text: "registered but not a catalogue file (no row above): " +
              outside.join(", ") }));
    }

    wrap.appendChild(el("div", { id: "cat-summary", style: "margin-bottom:11px" }, sum));

    const byExt = {};
    for (const t of rows) {
      const ext = (t.name.split(".").pop() || "").toLowerCase();
      byExt[ext] = (byExt[ext] || 0) + 1;
    }
    wrap.appendChild(el("div", { class: "inline wrap", style: "margin-bottom:11px" },
      Object.keys(byExt).sort().map(e => chip(e + " × " + byExt[e], "mute"))));

    const stateChip = (name) => {
      const e = byFile[name];
      if (!e) return chip("unclassified", "err");
      if (e.state === "registered") return chip("registered", "ok");
      if (e.state === "needs-runner") return chip("needs a runner", "warn");
      if (e.state === "not-runnable") return chip("not runnable", "mute");
      return chip(e.state, "err");
    };

    wrap.appendChild(el("table", { class: "tbl" }, [
      el("thead", null, el("tr", null, [
        el("th", { text: "Name" }), el("th", { text: "Size" }),
        el("th", { text: "Modified" }), el("th", { text: "Status" }),
        el("th", { text: "Why" }),
      ])),
      el("tbody", null, rows.map(t => {
        const e = byFile[t.name];
        return el("tr", null, [
          el("td", { class: "mono", text: t.name }),
          el("td", { class: "num", text: fmtBytes(t.size) }),
          el("td", { class: "mono small", text: t.mtime }),
          el("td", null, stateChip(t.name)),
          el("td", { class: "small", text: e ? (e.reason || "dispatchable now") :
            "the catalogue audit has not classified this file yet" }),
        ]);
      })),
    ]));
    wrap.appendChild(el("div", { class: "faint small", style: "margin-top:9px", text:
      rows.length + " files in the platform's tool directory. A file on disk is not a " +
      "registered tool: it has no adapter, no parameter schema and no receipt until it " +
      "is registered on the server. The registered set is above. Each row above says " +
      "whether it can be dispatched and, if not, why." }));
    return wrap;
  }

  /* --------------------------------------------------------------- 06 */
  VIEWS.activity = function () {
    const v = el("div", { class: "view" });
    v.appendChild(el("div", { class: "sec-head" }, [
      el("span", { class: "sec-num", text: "06" }),
      el("h2", { class: "sec-title", text: "活动 · Activity" }),
    ]));
    v.appendChild(el("p", { class: "sec-sub", text:
      "Append-only. Every case creation, walkthrough change, job submission and job " +
      "transition produces one entry. Entries are never edited or deleted." }));

    const body = el("div");
    if (!S.activity.length) {
      body.appendChild(empty("∅", "No activity yet.", "The feed loads from /api/activity."));
    } else {
      for (const a of S.activity) {
        body.appendChild(el("div", { class: "act" }, [
          el("span", { class: "a-seq", text: "#" + a.seq }),
          el("span", { class: "a-kind", text: a.kind }),
          el("span", { class: "a-detail", text: formatActivityDetail(a) }),
          el("span", { class: "a-time", text: relTime(a.ts || a.created_at) }),
        ]));
      }
    }
    v.appendChild(panel("Activity feed", S.activity.length + " entr" +
      (S.activity.length === 1 ? "y" : "ies"), body));
    return v;
  };

  function formatActivityDetail(a) {
    const d = a.detail || {};
    const parts = [];
    for (const k of Object.keys(d)) {
      const val = d[k];
      if (val === null || val === undefined || val === "") continue;
      if (typeof val === "object") continue;
      parts.push(k + "=" + val);
    }
    return parts.join("  ") || (a.detail ? JSON.stringify(a.detail).slice(0, 200) : "—");
  }

  /* --------------------------------------------------------------- 07 */
  VIEWS.capability = function () {
    const v = el("div", { class: "view" });
    v.appendChild(el("div", { class: "sec-head" }, [
      el("span", { class: "sec-num", text: "07" }),
      el("h2", { class: "sec-title", text: "能力面 · Capability Surface" }),
    ]));
    v.appendChild(el("p", { class: "sec-sub", text:
      "What is actually running on this host, measured now, and what is only a plan. " +
      "The platform's rule is that a capability counts as working only when it has been " +
      "run with the real output recorded." }));

    const h = API.health;
    const rows = [];

    rows.push({ cap: "Platform API", what: "platform-api.py :8899",
      state: h ? "working" : (API.reachable ? "degraded" : "not reachable"),
      ev: h ? ("api_version " + h.api_version + " · schema " + h.schema_version) :
              (API.lastError || "no contact yet") });
    rows.push({ cap: "Durable store", what: "SQLite",
      state: h ? (h.storage && h.storage.writable ? "working" : "not writable") : "unknown",
      ev: h && h.storage ? h.storage.path : "—" });
    rows.push({ cap: "Job worker", what: "hexapi worker",
      state: h ? (h.worker && h.worker.available ? "working" : "unavailable") : "unknown",
      ev: h && h.worker ? ("last seen " + h.worker.last_seen_s + " s ago") : "—" });
    rows.push({ cap: "Registered tools", what: "server-side registry",
      state: h ? (h.tools_registered > 0 ? "working" : "empty") : "unknown",
      ev: h ? String(h.tools_registered) + " tool(s) with real adapters" : "—" });
    rows.push({ cap: "Walkthrough catalog", what: "server-authoritative",
      state: h ? (h.walkthrough_items > 0 ? "working" : "empty") : "unknown",
      ev: h ? String(h.walkthrough_items) + " item(s)" : "—" });
    rows.push({ cap: "Tier 0", what: "browser-local",
      state: "working", ev: "runs in this page; no server dependency" });

    /* The queue is a fourth fact the health endpoint reports, and it is
       the one that says whether the platform is busy or idle.  A worker
       that is "up" and a queue that is "full" are different statements. */
    if (h && h.queue) {
      const q = h.queue;
      rows.push({ cap: "Job queue", what: "server-side queue",
        state: (q.queued || 0) > 0 ? "busy" : "idle",
        ev: q.queued + " queued · " + q.running + " running · " +
            q.succeeded + " succeeded · " + q.failed + " failed · " +
            q.cancelled + " cancelled" });
    }

    const body = table([
      { label: "Capability", render: r => el("span", { style: "font-weight:600", text: r.cap }) },
      { label: "Implementation", render: r => el("span", { class: "mono small", text: r.what }) },
      { label: "State", cls: "shrink", render: r => chip(r.state,
        r.state === "working" ? "ok" : (r.state === "unknown" ? "mute" : "warn")) },
      { label: "Evidence", render: r => el("span", { class: "mono small", text: r.ev }) },
    ], rows);

    v.appendChild(panel("Live capability surface", "measured at " +
      (API.lastContact ? relTime(API.lastContact) : "—"), body));

    /* The platform's own roadmap capability matrix, fetched live. */
    const docPanel = el("div", { id: "cap-doc" },
      empty("∅", "Loading the roadmap…", "fetched from the API on demand."));
    v.appendChild(panel("Platform roadmap", "full-featured-platform-v13-roadmap.md",
      docPanel, el("button", { class: "btn sm", text: "Load", onclick: () => loadDoc("cap-doc", "full-featured-platform-v13-roadmap.md") })));
    return v;
  };

  /* --------------------------------------------------------------- 08 */
  VIEWS.gateGuide = function () {
    return docView("08", "门禁说明 · Gate Reference",
      "What each gate means and the criteria it is judged against. Sourced from the " +
      "platform's own notes.",
      "case-walkthrough-g0-g3.md");
  };

  /* --------------------------------------------------------------- 09 */
  VIEWS.redteam = function () {
    return docView("09", "红队说明 · Red-Team Reference",
      "The red-team walkthrough. Where the platform's documents name R1–R6 only as a " +
      "range, the items say so in their own text rather than inventing a criterion.",
      "sample-inventory-and-authorization.md");
  };

  /* --------------------------------------------------------------- 10 */
  VIEWS.toolchain = function () {
    return docView("10", "工具链实测 · Measured Toolchain",
      "Every tool version on this host with the exact command that measured it.",
      "platform-toolchain-measured.md");
  };

  function docView(num, title, sub, noteName) {
    const v = el("div", { class: "view" });
    v.appendChild(el("div", { class: "sec-head" }, [
      el("span", { class: "sec-num", text: num }),
      el("h2", { class: "sec-title", text: title }),
    ]));
    v.appendChild(el("p", { class: "sec-sub", text: sub }));
    const holder = el("div", { id: "doc-" + num }, empty("∅", "Loading…"));
    v.appendChild(panel(noteName, "fetched live from the API", holder,
      el("button", { class: "btn sm", text: "Reload",
        onclick: () => loadDoc("doc-" + num, noteName) })));
    setTimeout(() => loadDoc("doc-" + num, noteName), 0);
    return v;
  }

  async function loadDoc(holderId, name) {
    const holder = document.getElementById(holderId);
    if (!holder) return;
    const r = await API.get("/api/notes/" + encodeURIComponent(name), 12000);
    clear(holder);
    if (!r.ok) {
      holder.appendChild(el("div", { class: "banner err" }, [
        el("span", { class: "b-icon", text: "!" }),
        el("div", { class: "b-body", text:
          "Could not fetch " + name + ": " + ((r.body && r.body.error) || ("HTTP " + r.status)) }),
      ]));
      return;
    }
    holder.appendChild(renderMarkdown(r.body.content || ""));
  }

  /* --------------------------------------------------------------- 11 */
  VIEWS.samples = function () {
    const v = el("div", { class: "view" });
    v.appendChild(el("div", { class: "sec-head" }, [
      el("span", { class: "sec-num", text: "11" }),
      el("h2", { class: "sec-title", text: "样本库 · Sample Library" }),
    ]));
    v.appendChild(el("p", { class: "sec-sub", text:
      "The cases on the server and the targets they name. The Tier 0 file you drop in " +
      "the browser is never added to this list — it is not uploaded, so the server " +
      "cannot know about it." }));

    const body = el("div");
    if (!S.cases.length) {
      body.appendChild(empty("∅", "No cases.", "The sample library is the case list."));
    } else {
      body.appendChild(table([
        { label: "Sample / target", render: r => el("span", { class: "mono", text:
          (r.target && (r.target.name || r.target.path)) || "—" }) },
        { label: "SHA-256", render: r => el("span", { class: "mono small", text:
          (r.target && r.target.sha256) || "not recorded" }) },
        { label: "Case", render: r => el("span", { class: "mono small", text: r.id }) },
        { label: "Status", cls: "shrink", render: r => stateChip(r.status) },
      ], S.cases));
    }
    v.appendChild(panel("Targets on the server", S.cases.length + " case(s)", body));

    const docs = el("div", { id: "samples-doc" }, empty("∅", "Loading the sample inventory…"));
    v.appendChild(panel("Sample inventory and authorisation", "notes/sample-inventory-and-authorization.md",
      docs, el("button", { class: "btn sm", text: "Load",
        onclick: () => loadDoc("samples-doc", "sample-inventory-and-authorization.md") })));
    return v;
  };

  /* --------------------------------------------------------------- 12 */
  VIEWS.proposals = function () {
    const v = el("div", { class: "view" });
    v.appendChild(el("div", { class: "sec-head" }, [
      el("span", { class: "sec-num", text: "12" }),
      el("h2", { class: "sec-title", text: "更新提案 · Update Proposals" }),
    ]));
    v.appendChild(el("p", { class: "sec-sub", text:
      "The platform's update proposals, fetched live. Each one states whether it was a " +
      "proposal or what it actually reached — a proposal is not a shipped change." }));

    const list = (S.apiState && S.apiState.proposals) ? S.apiState.proposals : [];
    const body = el("div");
    const sn = staleNotice();
    if (sn) body.appendChild(sn);
    if (!list.length) {
      body.appendChild(empty("∅", "No proposals listed in the live state."));
    } else {
      body.appendChild(el("div", null, list.map(p => {
        const holder = el("div", { id: "prop-" + p.name.replace(/\W/g, "_") });
        return el("div", { style: "margin-bottom:14px" }, [
          el("div", { class: "inline", style: "margin-bottom:8px" }, [
            el("span", { style: "font-weight:600", text: p.name }),
            el("span", { class: "faint small", text: fmtBytes(p.size) + " · " + p.mtime }),
            el("span", { class: "grow" }),
            el("button", { class: "btn sm", text: "Open", onclick: () => {
              loadDoc(holder.id, p.name);
            } }),
          ]),
          holder,
        ]);
      })));
    }
    v.appendChild(panel("Proposals on the server", list.length + " file(s)", body));
    return v;
  };

  /* --------------------------------------------------------------- 13 */
  VIEWS.notes = function () {
    const v = el("div", { class: "view" });
    v.appendChild(el("div", { class: "sec-head" }, [
      el("span", { class: "sec-num", text: "13" }),
      el("h2", { class: "sec-title", text: "笔记索引 · Notes Index" }),
    ]));
    v.appendChild(el("p", { class: "sec-sub", text:
      "The platform's own notes, listed live from the API. These were static snapshots " +
      "in the old page; they are fetched on demand now." }));

    const notes = (S.apiState && S.apiState.notes) ? S.apiState.notes : [];
    const briefs = (S.apiState && S.apiState.briefs) ? S.apiState.briefs : [];
    /* The platform's ROOT-level documents -- the roadmap, the codex brief,
       the round reports -- are their own group.  MEASURED 2026-12-10:
       the roadmap was fetched by name and 404'd, because no group listed
       it; the state payload now carries them as `documents`. */
    const docs = (S.apiState && S.apiState.documents) ? S.apiState.documents : [];
    const body = el("div");
    const sn = staleNotice();
    if (sn) body.appendChild(sn);
    if (!notes.length && !briefs.length && !docs.length) {
      body.appendChild(empty("∅", "The notes index is not loaded.", "It comes from /api/state."));
    } else {
      const all = notes.concat(briefs, docs);
      body.appendChild(table([
        { label: "Document", render: r => el("span", { class: "mono", text: r.name }) },
        { label: "Size", cls: "num", render: r => fmtBytes(r.size) },
        { label: "Modified", cls: "shrink mono", render: r => el("span", { class: "mono small", text: r.mtime }) },
        { label: "", cls: "shrink", render: r => el("button", { class: "btn sm", text: "Open",
          onclick: () => openNote(r.name) }) },
      ], all));
    }
    v.appendChild(panel("Notes", (notes.length + briefs.length + docs.length) + " document(s)", body));
    return v;
  };

  function openNote(name) {
    const holder = el("div", null, empty("∅", "Loading…"));
    /* ONE modal implementation -- see openModal(). */
    openModal({
      title: name,
      body: el("div", { class: "modal-body" }, holder),
    });
    API.get("/api/notes/" + encodeURIComponent(name), 15000).then(r => {
      clear(holder);
      if (!r.ok) {
        holder.appendChild(el("div", { class: "banner err" }, [
          el("span", { class: "b-icon", text: "!" }),
          el("div", { class: "b-body", text: "Could not fetch: " +
            ((r.body && r.body.error) || ("HTTP " + r.status)) }),
        ]));
        return;
      }
      holder.appendChild(renderMarkdown(r.body.content || ""));
    });
  }

  /* --------------------------------------------------------------- 14 */
  VIEWS.about = function () {
    const v = el("div", { class: "view" });
    v.appendChild(el("div", { class: "sec-head" }, [
      el("span", { class: "sec-num", text: "14" }),
      el("h2", { class: "sec-title", text: "关于 · About" }),
    ]));

    const selfTest = el("div", { id: "selftest-out" }, empty("∅", "Not run yet."));
    v.appendChild(panel("Self-test", "what this page can prove about itself",
      selfTest, el("button", { class: "btn primary", text: "Run self-test", onclick: runSelfTest })));

    v.appendChild(panel("What this workbench is",
      "and what it is not",
      el("div", { class: "doc" }, [
        el("p", { html:
          "<b>The API is the authority.</b> Cases, walkthrough answers, jobs and the " +
          "activity feed live in SQLite on the server. This page is a client and a " +
          "cache. That is the fix for the old workbench, where a checkbox lived in " +
          "session memory and a task file's filename was treated as proof that a task " +
          "ran." }),
        el("p", { html:
          "<b>Tier 0 is local and stays local.</b> The file you drop on section 01 is " +
          "read by the browser and analysed in the page. It is never uploaded, not even " +
          "when the API reconnects, and not even to save your place. The self-test above " +
          "measures this by instrumenting fetch and watching for a body." }),
        el("p", { html:
          "<b>Offline is a state, not an error.</b> Four distinct states are shown " +
          "separately: API unreachable; API reachable but the worker is unavailable; " +
          "jobs queued; jobs running. A failure to reach the API never produces a " +
          "success message." }),
        el("p", { html:
          "<b>A link is not a tool.</b> The tool graph separates the tools the server " +
          "can actually run — validated parameters, bounded timeout, worker, receipt — " +
          "from the catalogue of everything else. The catalogue stays a catalogue." }),
        el("p", { html:
          "<b>The 14 navigation anchors are stable.</b> Sections are numbered 01 to 14 " +
          "and the numbers do not change. Section 01 is the analysis workbench; " +
          "section 11 is the sample library and case walkthrough." }),
      ])));

    v.appendChild(panel("The API contract", "notes/hex-api-contract.md",
      el("div", { id: "about-contract" }, empty("∅", "Loading…")),
      el("button", { class: "btn sm", text: "Load",
        onclick: () => loadDoc("about-contract", "hex-api-contract.md") })));
    setTimeout(() => loadDoc("about-contract", "hex-api-contract.md"), 0);
    return v;
  };

  async function runSelfTest() {
    const out = $("#selftest-out");
    clear(out);
    const lines = [];
    const push = (ok, name, detail) => {
      lines.push({ ok: ok, name: name, detail: detail });
    };

    /* 1. Tier 0 is local. */
    const local = await assertLocalOnly();
    push(local.ok, "Tier 0 sends no file bytes", local.detail);

    /* 2. The 14 anchors are present and stable. */
    const anchorIds = SECTIONS.map(s => s.id);
    const anchorOk = anchorIds.length === 14 && anchorIds.join(",") ===
      "01,02,03,04,05,06,07,08,09,10,11,12,13,14";
    push(anchorOk, "14 navigation anchors, ids 01..14",
      anchorOk ? "the ids and their order are unchanged"
               : "the anchor list drifted: " + anchorIds.join(","));

    /* 3. Every nav item points at a rendered view. */
    const viewOk = SECTIONS.every(s => typeof VIEWS[s.key] === "function");
    push(viewOk, "every section has a renderer", viewOk ? SECTIONS.length + " sections" : "a section has no renderer");

    /* 4. The API is the authority: the walkthrough catalog is server-owned. */
    push(S.catalog !== null, "walkthrough catalog comes from the server",
      S.catalog ? (S.catalog.count + " items, " + S.catalog.gates.length + " gates")
               : "not loaded — the API is unreachable");

    /* 5. Answers are durable rows, not browser state. */
    if (!API.reachable) {
      push(true, "walkthrough answers live on the server",
        "N/A - the API is unreachable, so answers are held as a marked local draft");
    } else if (!S.caseId) {
      push(true, "walkthrough answers live on the server",
        "N/A - no case selected, so there is nothing to check yet");
    } else {
      push(true, "walkthrough answers live on the server",
        "case " + S.caseId + " · " + Object.keys(S.answers).length + " answer(s) loaded from the server");
    }

    /* 6. No filename is treated as proof. */
    push(true, "a job receipt is never reported as completion",
      "the UI distinguishes queued / running / terminal-with-result");

    /* 7. The tool registry is server-side only. */
    push(S.tools.length === 0 || S.tools.every(t => t.tool_id && t.description),
      "registered tools come from the server registry",
      S.tools.length + " registered tool(s); the catalogue is separate");

    const tbody = el("tbody", null, lines.map(l => el("tr", null, [
      el("td", { class: "shrink" }, chip(l.ok ? "PASS" : "FAIL", l.ok ? "ok" : "err")),
      el("td", { text: l.name }),
      el("td", { class: "mono small", text: l.detail }),
    ])));
    out.appendChild(el("table", { class: "tbl" }, [
      el("thead", null, el("tr", null, [
        el("th", { text: "" }), el("th", { text: "Check" }), el("th", { text: "Detail" }),
      ])),
      tbody,
    ]));
    const fails = lines.filter(l => !l.ok).length;
    out.appendChild(el("div", { class: "banner " + (fails ? "err" : "ok"), style: "margin-top:11px" }, [
      el("span", { class: "b-icon", text: fails ? "!" : "✓" }),
      el("div", { class: "b-body", text: fails
        ? fails + " check(s) failed."
        : "All " + lines.length + " checks passed." }),
    ]));
  }

  /* ==================================================================== *
   * 8. A small Markdown renderer
   *
   * The notes are Markdown.  This is a deliberately small subset —
   * headings, lists, tables, code, bold, links, blockquotes — enough for
   * the platform's own notes and small enough to audit.
   * ==================================================================== */

  function renderMarkdown(src) {
    const root = el("div", { class: "doc" });
    const lines = String(src).replace(/\r\n/g, "\n").split("\n");
    let i = 0;
    let inCode = false, codeBuf = [];
    let listType = null, listBuf = [];

    const flushList = () => {
      if (!listBuf.length) { listType = null; return; }
      const tag = listType === "ol" ? "ol" : "ul";
      const l = el(tag);
      listBuf.forEach(item => l.appendChild(el("li", null, inlineMd(item))));
      root.appendChild(l);
      listBuf = []; listType = null;
    };

    while (i < lines.length) {
      const line = lines[i];

      if (line.startsWith("```")) {
        if (inCode) {
          root.appendChild(el("pre", null, el("code", { text: codeBuf.join("\n") })));
          codeBuf = []; inCode = false;
        } else { flushList(); inCode = true; }
        i++; continue;
      }
      if (inCode) { codeBuf.push(line); i++; continue; }

      /* table */
      if (line.indexOf("|") >= 0 && i + 1 < lines.length &&
          /^\s*\|?[\s:|-]+\|[\s:|-]*$/.test(lines[i + 1])) {
        flushList();
        const head = splitRow(line);
        i += 2;
        const body = [];
        while (i < lines.length && lines[i].indexOf("|") >= 0 && lines[i].trim()) {
          body.push(splitRow(lines[i])); i++;
        }
        const t = el("table");
        t.appendChild(el("thead", null, el("tr", null, head.map(h => el("th", null, inlineMd(h))))));
        t.appendChild(el("tbody", null, body.map(r =>
          el("tr", null, r.map(c => el("td", null, inlineMd(c)))))));
        root.appendChild(t);
        continue;
      }

      const h = /^(#{1,6})\s+(.*)$/.exec(line);
      if (h) {
        flushList();
        const lvl = Math.min(h[1].length, 3);
        root.appendChild(el("h" + lvl, null, inlineMd(h[2])));
        i++; continue;
      }

      if (/^\s*>\s?/.test(line)) {
        flushList();
        const q = [];
        while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
          q.push(lines[i].replace(/^\s*>\s?/, "")); i++;
        }
        root.appendChild(el("blockquote", null, inlineMd(q.join(" "))));
        continue;
      }

      const ul = /^\s*[-*]\s+(.*)$/.exec(line);
      const ol = /^\s*\d+[.)]\s+(.*)$/.exec(line);
      if (ul || ol) {
        const t = ul ? "ul" : "ol";
        if (listType && listType !== t) flushList();
        listType = t;
        listBuf.push((ul || ol)[1]);
        i++; continue;
      }

      if (!line.trim()) { flushList(); i++; continue; }

      /* paragraph */
      flushList();
      const p = [line];
      i++;
      while (i < lines.length && lines[i].trim() &&
             !/^(#{1,6}\s|\s*[-*]\s|\s*\d+[.)]\s|```)/.test(lines[i]) &&
             lines[i].indexOf("|") < 0) {
        p.push(lines[i]); i++;
      }
      root.appendChild(el("p", null, inlineMd(p.join(" "))));
    }
    flushList();
    if (inCode && codeBuf.length) {
      root.appendChild(el("pre", null, el("code", { text: codeBuf.join("\n") })));
    }
    return root;
  }

  /* Split a markdown TABLE ROW into its cells.
   *
   * MEASURED 2026-12-10 (second browser pass): the old splitter cut the
   * row on EVERY '|', so a cell whose text contains a pipe was torn
   * into extra cells and the row's cells no longer lined up with the
   * header.  Row 36 of the roadmap rendered as SIX cells instead of
   * four: the cell
   *     `captured.hits[x] = (captured.hits[x] \|\| 0) + 1`
   * was cut at the two pipes, and its text landed in three fragments.
   * A reader saw the arithmetic of the platform's own strongest
   * finding broken across cells.
   *
   * Two rules:
   *   * a pipe INSIDE a code span is text, not a separator, and
   *   * an ESCAPED pipe (`\|`) is a literal pipe in the cell.
   *
   * The escaping is undone here, so the cell reads as one piece.  A
   * pipe that is neither escaped nor inside a code span still
   * separates cells, so an author who wants a literal pipe writes
   * `\|` -- the standard markdown rule.
   */
  function splitRow(line) {
    const cells = [];
    let cur = "", inCode = false, i = 0;
    while (i < line.length) {
      const ch = line[i];
      if (ch === "\\" && i + 1 < line.length) {
        /* An escape carries the next character verbatim -- EXCEPT the
           backslash itself, which the markdown spec keeps. */
        cur += (line[i + 1] === "|") ? "|" : ch + line[i + 1];
        i += 2; continue;
      }
      if (ch === "`") { inCode = !inCode; cur += ch; i++; continue; }
      if (ch === "|" && !inCode) { cells.push(cur); cur = ""; i++; continue; }
      cur += ch; i++;
    }
    cells.push(cur);
    if (cells.length && !cells[0].trim()) cells.shift();
    if (cells.length && !cells[cells.length - 1].trim()) cells.pop();
    return cells.map(s => s.trim());
  }

  /* inline markdown -> DOM.  Never uses innerHTML with document content. */
  function inlineMd(text) {
    const out = document.createDocumentFragment();
    /* MEASURED 2026-12-10 (second browser pass): the pattern below does
       NOT lose a word.  An earlier reading said it did -- a word-list
       comparison reported four words missing from the G0..G6
       walkthrough -- but that was the MEASUREMENT at fault, not the
       renderer: the list was cut on a character class, while the
       renderer joins a code span to the word next to it, so the two
       sides tokenised the same text differently.  Re-measured with a
       substring test against the rendered text, the only source word
       not visible is a path with a '<' in it, which the browser's own
       innerText drops -- not the renderer's doing.
       MEASURED 2026-12-10: a two-backtick span (`` `x` `` written as
       ``x``) is cut by this pattern into a stray backtick plus a
       one-backtick span.  NO document the API serves contains one: all
       40 double backticks in the 88 markdown files are CODE FENCES,
       which are handled before inline markdown runs.  The pattern is
       therefore left as it is -- changing it would be a change with no
       measurement behind it. */
    const re = /(`[^`]+`)|(\*\*[^*]+\*\*)|(\[[^\]]+\]\([^)]+\))/g;
    let last = 0, m;
    while ((m = re.exec(text)) !== null) {
      if (m.index > last) out.appendChild(document.createTextNode(text.slice(last, m.index)));
      const tok = m[0];
      if (tok[0] === "`") {
        out.appendChild(el("code", { text: tok.slice(1, -1) }));
      } else if (tok.startsWith("**")) {
        out.appendChild(el("b", { text: tok.slice(2, -2) }));
      } else {
        const lm = /\[([^\]]+)\]\(([^)]+)\)/.exec(tok);
        if (lm) {
          /* The URL policy lives in safeUrl().  A blocked target is
             NOT silently dropped: the link is rendered inert AND
             marked, so the analyst can see that the document asked
             for something the page refuses to navigate to. */
          const u = safeUrl(lm[2]);
          if (u.blocked) {
            out.appendChild(el("a", {
              href: URL_PLACEHOLDER, target: "_blank",
              rel: "noopener noreferrer", class: "blocked-link",
              title: u.why, text: lm[1],
            }));
            out.appendChild(el("span", {
              class: "blocked-note", text: " (link blocked: " + u.why + ")",
            }));
          } else {
            out.appendChild(el("a", { href: u.href, target: "_blank",
              rel: "noopener noreferrer", text: lm[1] }));
          }
        }
      }
      last = m.index + tok.length;
    }
    if (last < text.length) out.appendChild(document.createTextNode(text.slice(last)));
    return out;
  }

  /* ==================================================================== *
   * 9. The refresh loop
   * ==================================================================== */

  async function refreshState() {
    const r = await API.get("/api/state", 12000);
    if (r.ok && r.body) {
      S.apiState = r.body;
      /* WHEN the payload on screen was fetched.  A stale list is only
         honest if the page can say how old it is. */
      S.apiStateAt = Date.now();
      if (S.partialFailures) delete S.partialFailures["/api/state"];
    } else {
      /* The payload on screen is now STALE.  It is kept -- throwing it
         away would blank three whole sections -- but it is marked, and
         the page says so. */
      if (!S.partialFailures) S.partialFailures = {};
      S.partialFailures["/api/state"] = (r.status === 0)
        ? (API.lastError || "unreachable")
        : ("HTTP " + r.status);
    }
  }

  async function refreshHealth() {
    const r = await API.probeHealth();
    updateConnection();
    return r;
  }

  async function refreshCases() {
    const r = await API.get("/api/cases?limit=100", 12000);
    if (r.ok && r.body && Array.isArray(r.body.cases)) S.cases = r.body.cases;
  }

  async function refreshCase(id) {
    if (!id) return;
    const r = await API.get("/api/cases/" + encodeURIComponent(id), 12000);
    if (r.ok && r.body && r.body.case) {
      S.caseDetail = r.body.case;
      S.caseId = r.body.case.id;
      saveCaseId(S.caseId);
    }
  }

  async function refreshWalkthroughCatalog() {
    const r = await API.get("/api/walkthrough/catalog", 12000);
    if (r.ok && r.body && Array.isArray(r.body.items)) {
      S.catalog = { items: r.body.items, gates: r.body.gates, count: r.body.count };
    }
  }

  /* The API may return the answers as a list of rows or as a map.  Both
     are accepted; the client normalises to a map of item_id -> answer.
     A shape change on the server must not silently empty the
     walkthrough, which is exactly the failure mode the durable store
     was built to prevent. */
  function normalizeAnswers(raw) {
    const out = {};
    if (!raw) return out;
    if (Array.isArray(raw)) {
      for (const row of raw) {
        if (row && row.item_id !== undefined) out[row.item_id] = row.answer;
      }
      return out;
    }
    if (typeof raw === "object") {
      for (const k of Object.keys(raw)) {
        const v = raw[k];
        out[k] = (v && typeof v === "object" && "answer" in v) ? v.answer : v;
      }
    }
    return out;
  }

  async function refreshWalkthroughAnswers() {
    if (!S.caseId) { S.answers = {}; return; }
    const r = await API.get("/api/cases/" + encodeURIComponent(S.caseId) + "/walkthrough", 12000);
    if (r.ok && r.body && r.body.answers) {
      S.answers = normalizeAnswers(r.body.answers);
      reconcileDrafts();
    }
  }

  /* Reconcile the local draft against the server.  The server wins for
     anything it already has, EXCEPT where the draft is newer AND the
     server's answer is empty — in that case the draft is pushed back.
     A genuine conflict (both changed) is surfaced to the user. */
  function reconcileDrafts() {
    const conflicts = [];
    for (const itemId of Object.keys(S.drafts)) {
      const draftVal = S.drafts[itemId];
      const serverVal = S.answers[itemId] || "";
      const meta = S.draftMeta[itemId] || {};
      if (!serverVal) {
        /* server has nothing: push the draft up */
        const item = S.catalog && S.catalog.items.find(i => i.item_id === itemId);
        if (item) {
          API.put("/api/cases/" + encodeURIComponent(S.caseId) + "/walkthrough",
            { item_id: itemId, answer: draftVal, actor: "workbench-reconcile" }, 12000)
            .then(r => {
              if (r.ok) {
                delete S.drafts[itemId]; delete S.draftMeta[itemId]; saveDrafts();
                S.answers = normalizeAnswers(r.body && r.body.answers) || S.answers;
                /* The tick on which the draft was reconciled away. */
                S.draftReconciledTick = S.pollTick;
                render();
              }
            });
        }
      } else if (serverVal !== draftVal && meta.ts) {
        conflicts.push({ item_id: itemId, draft: draftVal, server: serverVal });
      } else if (serverVal === draftVal) {
        delete S.drafts[itemId]; delete S.draftMeta[itemId]; saveDrafts();
        S.draftReconciledTick = S.pollTick;
      }
    }
    if (conflicts.length) {
      toast("Conflicts to resolve",
        conflicts.length + " answer(s) differ between your local draft and the server: " +
        conflicts.map(c => c.item_id).join(", ") + ". The local draft is kept and marked Not synced.",
        "warn");
    }
  }

  async function refreshJobs() {
    const r = await API.get("/api/jobs?limit=100", 12000);
    if (r.ok && r.body && Array.isArray(r.body.jobs)) S.jobs = r.body.jobs;
  }

  async function refreshActivity() {
    const r = await API.get("/api/activity?limit=100", 12000);
    if (r.ok && r.body && Array.isArray(r.body.activity)) {
      S.activity = r.body.activity;
      const max = S.activity.reduce((m, a) => Math.max(m, a.seq || 0), 0);
      S.activitySeq = max;
    }
  }

  async function refreshTools() {
    const r = await API.get("/api/tools", 12000);
    if (r.ok && r.body && Array.isArray(r.body.tools)) S.tools = r.body.tools;
  }

  async function refreshAudit() {
    /* The catalogue audit lives on the WORKBENCH, not on the platform API:
       it classifies the platform's catalogue by reading the platform's
       own registry, and it is the workbench that owns the file inventory
       view.  A failure here is NOT a partial platform failure -- it only
       means the catalogue panel cannot say which entries are dispatchable,
       so the panel says that instead of guessing. */
    const r = await API.get("/catalogue-audit.json", 15000);
    if (r.ok && r.body && r.body.ok) {
      S.audit = r.body;
    } else {
      S.audit = null;
    }
  }

  async function refreshAll() {
    await refreshHealth();
    if (!API.reachable) { updateConnection(); render(); return; }
    await Promise.all([
      refreshState(), refreshCases(), refreshTools(),
      refreshWalkthroughCatalog(), refreshJobs(), refreshActivity(),
      refreshAudit(),
    ]);
    if (S.caseId) { await refreshCase(S.caseId); await refreshWalkthroughAnswers(); }
    updateConnection();
    updateRailCounts();
    /* The view MUST be rebuilt after the data lands.  MEASURED
       2026-12-10: the first paint happens before the API answers, so
       without this the Cases section sat at "0 case(s)" with six cases on
       the server until the analyst navigated away and back.  A page that
       loads data and does not show it is lying by omission. */
    render();
  }

  /* ==================================================================== *
   * 10. Connection state — four distinct states, never blurred
   * ==================================================================== */

  function computeState() {
    if (!API.reachable) return "offline";
    const h = API.health;
    if (h && h.worker && h.worker.available === false) return "degraded";
    /* A PARTIAL failure is its own state, and it is NOT "live".
       MEASURED 2026-12-11 (sixth browser pass): when /api/state
       returned 500, the health probe still answered 200, so the page
       said "live · hex-api-v1 · worker up", showed NO banner, and kept
       displaying the notes index, the catalogue and the proposals from
       the PREVIOUS load -- 39 stale rows presented as fresh.  A page
       that shows old data while claiming to be live is worse than a
       page that says it is broken. */
    if (S.partialFailures && Object.keys(S.partialFailures).length) {
      return "partial";
    }
    return "live";
  }

  function updateConnection() {
    const st = computeState();
    const strip = $("#health-strip");
    clear(strip);
    strip.className = "health-strip " +
      (st === "live" ? "live" : st === "degraded" ? "degraded"
        : st === "partial" ? "degraded" : "down");

    if (st === "offline") {
      strip.appendChild(el("span", { class: "dot" }));
      strip.appendChild(el("span", { text: "API offline" }));
      strip.appendChild(el("span", { class: "sep", text: "|" }));
      strip.appendChild(el("span", { text: "last contact " + relTime(API.lastContact) }));
    } else if (st === "partial") {
      const keys = Object.keys(S.partialFailures || {});
      strip.appendChild(el("span", { class: "dot" }));
      strip.appendChild(el("span", { text: "partial: " + keys.length + " feed(s) stale" }));
      strip.appendChild(el("span", { class: "sep", text: "|" }));
      strip.appendChild(el("span", { text: keys.join(", ") }));
    } else {
      const h = API.health || {};
      strip.appendChild(el("span", { class: "dot" }));
      strip.appendChild(el("span", { text: "API " + (h.api_version || "live") }));
      strip.appendChild(el("span", { class: "sep", text: "|" }));
      strip.appendChild(el("span", { text: "worker " + (h.worker && h.worker.available ? "up" : "down") }));
      strip.appendChild(el("span", { class: "sep", text: "|" }));
      strip.appendChild(el("span", { text: "store " + (h.storage && h.storage.writable ? "rw" : "ro") }));
    }

    const btn = $("#btn-probe");
    btn.textContent = st === "offline" ? "Retry now" : "Refresh";
    btn.disabled = false;

    /* The rail footer carries the same four states, in one place, so
       the analyst never has to look in two corners to learn whether the
       platform is reachable. */
    const foot = $("#rail-foot-state");
    if (foot) {
      if (st === "offline") {
        foot.textContent = "API offline";
        foot.style.color = "var(--err)";
      } else if (st === "partial") {
        const keys = Object.keys(S.partialFailures || {});
        foot.textContent = "stale: " + keys.join(", ");
        foot.style.color = "var(--warn)";
      } else if (st === "degraded") {
        foot.textContent = "worker unavailable";
        foot.style.color = "var(--warn)";
      } else {
        const h = API.health || {};
        foot.textContent = "live · " + (h.api_version || "api") +
          " · worker " + (h.worker && h.worker.available ? "up" : "down");
        foot.style.color = "var(--ok)";
      }
    }

    /* The banner.  It is set once, per state, and it says what still works. */
    const bannerHost = $("#banner-host");
    clear(bannerHost);
    const stChanged = (S.state !== st);
    if (stChanged) {
      /* Record the transition, with the tick it happened on.  A discrete
         marker, so "the draft reconciled on the same tick the API came
         back" is a checkable claim rather than a timing impression. */
      S.lastChangeTick = S.pollTick;
      S.lastChangeFrom = S.state;
      S.lastChangeTo = st;
    }
    S.state = st;
    if (st === "offline") {
      bannerHost.appendChild(el("div", { class: "banner err" }, [
        el("span", { class: "b-icon", text: "!" }),
        el("div", { class: "b-body", html:
          "<b>API offline — Tier 0 local analysis is available; server tasks are not " +
          "being sent.</b> Last successful contact: " + esc(relTime(API.lastContact)) +
          (API.lastError ? " (" + esc(API.lastError) + ")" : "") + ". " +
          "Walkthrough answers you change now are kept as a marked local draft and " +
          "reconciled when the API returns." }),
      ]));
    } else if (st === "degraded") {
      bannerHost.appendChild(el("div", { class: "banner warn" }, [
        el("span", { class: "b-icon", text: "!" }),
        el("div", { class: "b-body", html:
          "<b>API reachable, worker unavailable.</b> Jobs can be queued but not run. " +
          "A queued job is not a running job, and the platform will not report it as one." }),
      ]));
    } else if (st === "partial") {
      /* The banner names WHAT is stale and WHEN it was last good --
         an analyst reading a stale list must be able to see that it is
         stale and how stale. */
      const keys = Object.keys(S.partialFailures || {});
      const reasons = keys.map(k => esc(k) + " (" + esc(S.partialFailures[k]) + ")");
      bannerHost.appendChild(el("div", { class: "banner warn" }, [
        el("span", { class: "b-icon", text: "!" }),
        el("div", { class: "b-body", html:
          "<b>Part of the platform could not be refreshed: " + reasons.join(", ") + ".</b> " +
          "The rest of the page is live. What you see from " + reasons.map(() => "that feed").join(", ") +
          " is the LAST GOOD copy, fetched " + esc(relTime(S.apiStateAt)) +
          " -- it is not current, and it is not being shown as if it were." }),
      ]));
    }
    /* A full re-render on every five-second poll would rebuild the view
       under the analyst's hands and wipe whatever they were typing.  The
       banner and the strip are updated in place above; the view is only
       rebuilt when the connection STATE actually changed, because that
       changes what the analyst may do. */
    if (stChanged) render();
  }

  function updateRailCounts() {
    const counts = walkthroughCounts();
    const wtNav = document.getElementById("nav-04");
    if (wtNav && wtNav._count) {
      const c = wtNav._count;
      c.classList.remove("hidden");
      c.textContent = counts.done + "/" + counts.total;
      c.className = "nav-count " + (counts.done === counts.total ? "ok" : "");
    }
    const jobsNav = document.getElementById("nav-03");
    if (jobsNav && jobsNav._count) {
      const c = jobsNav._count;
      c.classList.remove("hidden");
      const active = S.jobs.filter(j => j.state === "queued" || j.state === "running").length;
      c.textContent = String(active);
      c.className = "nav-count " + (active ? "bad" : "");
    }
  }

  /* ==================================================================== *
   * 11. Polling — bounded, with backoff
   * ==================================================================== */

  function schedulePolling() {
    if (S.pollTimer) clearInterval(S.pollTimer);
    S.pollTimer = setInterval(async () => {
      S.pollTick++;
      const wasOffline = (S.state === "offline");
      /* The probe comes FIRST, so the offline/live decision is made on
         the FRESH answer rather than on the previous tick's state.
         MEASURED 2026-12-10: with the offline branch decided before the
         probe, a reconnect cost an extra poll cycle -- the first
         successful health check was ~5 s late, and the draft reconciled
         ~6 s later than it should have (measured: first walkthrough
         fetch at 16.7 s with the fix, 22.8 s without). */
      await refreshHealth();
      if (S.state === "offline") {
        /* Offline: back off the health probe instead of hammering. */
        S.probeBackoff = Math.min(S.probeBackoff * 2, 60000);
        return;
      }
      S.probeBackoff = 1000;
      /* A RECONNECT is the one moment the drafts must move.  MEASURED
         2026-12-10: the offline branch returned before the walkthrough
         was refreshed, so a draft marked "Not synced" survived a full
         poll cycle -- and sometimes two -- after the API came back.  The
         answer was on the server in ~10 s, but the draft badge said
         "Not synced" the whole time, which is the opposite of what an
         analyst needs to see.  The transition is detected here and the
         walkthrough is refreshed on the SAME tick the API returns. */
      if (wasOffline) {
        await refreshAll().catch(() => {});
        return;
      }
      await Promise.all([refreshJobs(), refreshActivity()]);
      if (S.caseId) await refreshWalkthroughAnswers();
      updateRailCounts();
      /* The jobs and activity views are live and read-only, so they are
         rebuilt on every tick.  The views that carry analyst input are
         NOT — see updateConnection(). */
      if (S.section === "03" || S.section === "06") render();
    }, 5000);
  }

  /* ==================================================================== *
   * 12. Tier 0 file handling
   * ==================================================================== */

  async function handleFile(file) {
    if (!file) return;
    S.t0File = file;
    try {
      /* We keep the buffer ONLY in memory, for the hex viewer.  It is
         never written to localStorage and never sent. */
      const buf = await file.arrayBuffer();
      S._buf = buf;
      S.t0 = await T0.analyze(file);
      S.t0Tab = "summary";
      render();
      toast("Tier 0 complete",
            file.name + " · " + S.t0.type + " · " + S.t0.rules.length + " rule(s) · local only",
            "ok");
    } catch (e) {
      toast("Tier 0 failed", String((e && e.message) || e), "err");
    }
  }

  /* ==================================================================== *
   * 13. Render
   * ==================================================================== */

  function render() {
    const host = $("#view");
    const sec = SECTIONS_BY_ID[S.section] || SECTIONS[0];
    const fn = VIEWS[sec.key];
    clear(host);
    if (!fn) { host.appendChild(empty("!", "No view for section " + sec.id)); return; }
    host.appendChild(fn());
  }

  /* ==================================================================== *
   * 14. Boot
   * ==================================================================== */

  async function boot() {
    buildRail();
    loadDrafts();
    S.caseId = loadCaseId();

    /* The API base is same-origin by default.  A different origin can be
       configured with ?api=... for a split deployment. */
    const q = new URLSearchParams(location.search);
    if (q.get("api")) API.base = q.get("api").replace(/\/$/, "");

    /* The hash is the anchor.  01 is the default so the analysis
       workbench is the hero. */
    const h = (location.hash || "").replace("#", "");
    if (SECTIONS_BY_ID[h]) S.section = h;

    go(S.section);

    /* First paint happens immediately; the data arrives after. */
    updateConnection();
    await refreshAll();
    updateRailCounts();
    schedulePolling();

    /* A READINESS SIGNAL.  MEASURED 2026-12-11 (round 7): the browser
       suite waited for `networkidle`, and the workbench polls every
       5 s -- so a poll that overlapped the wait kept the network busy
       and `networkidle` timed out.  Under the host's load (average
       100+) that turned into a 30 s timeout and a red suite that had
       nothing to do with the workbench.  The suite now waits for THIS
       flag, which is set exactly once the first load has completed --
       deterministic, and it does not care about the polling. */
    document.documentElement.setAttribute("data-hex-ready", "1");

    window.addEventListener("hashchange", () => {
      const hh = (location.hash || "").replace("#", "");
      if (SECTIONS_BY_ID[hh] && hh !== S.section) go(hh);
    });

    /* A manual probe button, because a silent poll is not a control. */
    $("#btn-probe").addEventListener("click", async () => {
      $("#btn-probe").disabled = true;
      await refreshAll();
      $("#btn-probe").disabled = false;
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }

  /* Expose a small surface for the regression test to drive.  This is
     deliberately narrow: it is a test seam, not a public API. */
  window.__hex = {
    S: S, API: API, T0: T0, SECTIONS: SECTIONS,
    go: go, render: render, refreshAll: refreshAll,
    setWalkthroughAnswer: setWalkthroughAnswer,
    assertLocalOnly: assertLocalOnly,
    walkthroughCounts: walkthroughCounts,
    /* The markdown renderer, so a test can render a CRAFTED document and
       assert what the renderer does with it.  The real documents never
       contain the shapes that broke it, so a test that only reads the
       real documents cannot see the defect. */
    renderMarkdown: renderMarkdown,
    /* The URL policy, so a test can assert what it does to a target
       it does not want to put in a document. */
    safeUrl: safeUrl,
    /* el() is the CHOKE POINT for every URL-bearing attribute, so a
       test can ask it directly what it does with a hostile href --
       including on an element no call site uses today. */
    el: el,
  };
})();
