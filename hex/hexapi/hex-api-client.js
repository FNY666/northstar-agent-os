/* hex-api-client.js -- the browser's client for the Hex workbench API.
 *
 * The API on 140 (port 8899) is the AUTHORITY for durable state.  This
 * client is what the workbench page uses to talk to it.  It exists
 * because the old workbench had an ambiguous hard-coded offline/retry
 * path, and because the rules about what may be claimed about dispatch
 * are easy to get wrong and must live in ONE place.
 *
 * The rules this file enforces:
 *
 *   1. Tier 0 stays local.  Nothing here uploads file bytes.  The client
 *      never sends sample content -- only a path the SERVER already knows
 *      about, or metadata.
 *   2. A job is "dispatched" only when the API returned a durable job id
 *      and the `queued` state.  A filename is not a dispatch.
 *   3. A duplicate request_id returns the SAME job.  The client uses the
 *      request_id as the idempotency key and never retries a submit
 *      blindly.
 *   4. On a submit timeout the dispatch status is UNKNOWN.  The client
 *      queries by request_id before offering a retry.
 *   5. Offline is a distinct, visible state -- not a silent failure.  The
 *      health probe is bounded and backs off; the last successful contact
 *      time is retained.
 *
 * It is dependency-free and has no build step: the workbench page is a
 * single static file, and this file is loaded by it.
 */
(function (global) {
  "use strict";

  var DEFAULT_BASE = "http://127.0.0.1:8899";

  /* The client's default request timeout.
   *
   * MEASURED 2026-12-12 on this host (4 cores), driving the SAME two
   * calls the client makes -- createCase then submitJob -- against an
   * in-process API, through node, at a range of host loads:
   *
   *   load   1.6    createCase    68 ms   submitJob     9 ms   total     77 ms
   *   load  33.2   createCase  2023 ms   submitJob   214 ms   total   2237 ms
   *   load  54.0   createCase  2271 ms (worst of 3)                total   2271 ms
   *   load  85.7   createCase  4894 ms   submitJob   356 ms   total   5250 ms
   *   load  91.8   createCase  4894 ms   submitJob   356 ms   total   5250 ms
   *   load 129.6   createCase  5207 ms (worst of 3)                total   5207 ms
   *   load 186.6   createCase  7110 ms (worst of 3)                total   7110 ms
   *   load 192.7   createCase 10259 ms   submitJob  1966 ms   total  12225 ms
   *   load 227.8   createCase  9291 ms (worst of 3)                total   9291 ms
   *   load 276.0   createCase  8819 ms (worst of 3)                total   8819 ms
   *
   * The old default was 8000 ms.  The MEASURED worst case at load 192.7
   * is 12225 ms, so the old default was EXCEEDED on this host -- and
   * MEASURED 2026-12-11, the item `hexapi.client.dispatch.claims`
   * failed with exactly `FATAL:timeout after 8000ms` at load average 273.
   * The bound was not generous; it was negative.
   *
   * The bound is derived from the measurement, with a stated margin.
   * The worst measured total is 12225 ms; the derived bound is
   *
   *     12225 ms  x  3 (margin)  =  36675 ms
   *
   * 36675 ms is exactly 3x the worst measured total, so the client
   * survives the load this host reaches routinely.  It costs nothing
   * when the API is healthy: the request returns as soon as the server
   * answers, and the bound only matters when the server does NOT
   * answer.
   *
   * It is OVERRIDABLE three ways, in order of precedence:
   *   1. the constructor's `options.timeoutMs` (what the tests use);
   *   2. `window.HEX_API_TIMEOUT_MS`, set by the page;
   *   3. this default.
   * A global read is tried once, at construction, so the value cannot
   * change under a request in flight.
   */
  var DEFAULT_TIMEOUT_MS = 36675;

  function _timeoutOverride() {
    /* The page may set the bound; a bad value is ignored, not fatal. */
    var raw = (global.HEX_API_TIMEOUT_MS);
    if (raw === undefined || raw === null || raw === "") { return null; }
    var v = parseInt(raw, 10);
    return (isFinite(v) && v > 0) ? v : null;
  }

  /* The five states the UI must be able to tell apart.  A UI that cannot
   * distinguish "API unreachable" from "worker unavailable" will lie to
   * the analyst about whether their work is running. */
  var STATE = {
    UNREACHABLE: "api-unreachable",
    NO_WORKER: "worker-unavailable",
    READY: "ready"
  };

  var JOB = {
    QUEUED: "queued",
    RUNNING: "running",
    SUCCEEDED: "succeeded",
    FAILED: "failed",
    CANCELLED: "cancelled"
  };

  var TERMINAL = [JOB.SUCCEEDED, JOB.FAILED, JOB.CANCELLED];

  function nowIso() {
    return new Date().toISOString();
  }

  function uuid() {
    if (global.crypto && global.crypto.randomUUID) {
      return global.crypto.randomUUID();
    }
    return "req-" + Date.now() + "-" +
      Math.random().toString(16).slice(2, 10);
  }

  /* ------------------------------------------------------------- client */

  function HexApiClient(options) {
    options = options || {};
    this.base = (options.base || DEFAULT_BASE).replace(/\/+$/, "");
    this.timeoutMs = options.timeoutMs || _timeoutOverride() ||
      DEFAULT_TIMEOUT_MS;
    this.fetchImpl = options.fetch || (global.fetch
      ? global.fetch.bind(global) : null);
    this.now = options.now || function () { return Date.now(); };

    this.state = STATE.UNREACHABLE;
    this.lastContactAt = null;       // last successful API contact
    this.lastError = null;
    this.lastHealth = null;          // the last health payload, kept so
                                     // the banner can read the QUEUE
                                     // state without a second probe
    this.probeDelayMs = 1000;        // backoff, bounded
    this.maxProbeDelayMs = 30000;
    this._probeTimer = null;
    this._listeners = [];
  }

  HexApiClient.STATE = STATE;
  HexApiClient.JOB = JOB;
  /* The default bound, exposed so a test can ASSERT on it.  A bound
   * that lives only inside a closure cannot be checked without timing
   * something, and a timing test on a loaded host is a flaky test. */
  HexApiClient.DEFAULT_TIMEOUT_MS = DEFAULT_TIMEOUT_MS;

  HexApiClient.prototype.on = function (fn) {
    this._listeners.push(fn);
    return this;
  };

  HexApiClient.prototype._emit = function () {
    for (var i = 0; i < this._listeners.length; i++) {
      try {
        this._listeners[i](this.state, this);
      } catch (e) { /* a listener must not break the client */ }
    }
  };

  HexApiClient.prototype._setState = function (s) {
    if (this.state !== s) {
      this.state = s;
      this._emit();
    }
  };

  /* ---------------------------------------------------------- transport */

  /* Every request goes through here, so there is exactly one place where
   * "the API is unreachable" is decided and one place where a timeout is
   * reported as a timeout (rather than as an error the analyst has to
   * interpret). */
  HexApiClient.prototype._request = function (method, path, body) {
    var self = this;
    if (!this.fetchImpl) {
      return Promise.reject(new Error("no fetch implementation"));
    }
    var ctrl = (global.AbortController) ? new global.AbortController() : null;
    var timer = null;
    var opts = {
      method: method,
      headers: { "Accept": "application/json" }
    };
    if (body !== undefined && body !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    if (ctrl) {
      opts.signal = ctrl.signal;
      timer = global.setTimeout(function () {
        ctrl.abort();
      }, this.timeoutMs);
    }
    return this.fetchImpl(this.base + path, opts).then(function (res) {
      if (timer) { global.clearTimeout(timer); }
      return res.text().then(function (text) {
        var data = null;
        try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
        if (!res.ok) {
          var err = new Error((data && data.error) ||
            ("HTTP " + res.status));
          err.status = res.status;
          err.data = data;
          err.kind = "http";
          throw err;
        }
        return data;
      });
    }).catch(function (err) {
      if (timer) { global.clearTimeout(timer); }
      if (err && err.kind === "http") { throw err; }
      var e = new Error(err && err.name === "AbortError"
        ? "timeout after " + self.timeoutMs + "ms"
        : ("network error: " + (err && err.message ? err.message : err)));
      e.kind = (err && err.name === "AbortError") ? "timeout" : "network";
      throw e;
    });
  };

  /* ------------------------------------------------------------- health */

  /* A SHORT BOUNDED probe with backoff -- not an unconditional 30-second
   * poll.  The state is reported to the caller so the UI can show a
   * banner; the probe does not run itself. */
  HexApiClient.prototype.health = function () {
    var self = this;
    return this._request("GET", "/api/health").then(function (data) {
      self.lastContactAt = nowIso();
      self.lastError = null;
      self.probeDelayMs = 1000;
      var worker = (data && data.worker) || {};
      var storage = (data && data.storage) || {};
      var queue = (data && data.queue) || {};
      self.lastHealth = data || null;
      if (worker.available) {
        self._setState(STATE.READY);
      } else {
        self._setState(STATE.NO_WORKER);
      }
      /* The queue is a THIRD fact, separate from API reachability and
       * worker liveness.  "The API is down", "the worker is down" and
       * "the queue is deep" are three different problems, and the UI
       * needs to be able to say which one it is looking at.  A deep
       * queue does NOT change the dispatch state -- a job can still be
       * submitted -- so the counts are reported, not folded into
       * `state`. */
      return {
        state: self.state,
        apiVersion: data && data.api_version,
        storageWritable: storage.writable === true,
        workerAvailable: worker.available === true,
        queue: {
          queued: typeof queue.queued === "number" ? queue.queued : null,
          running: typeof queue.running === "number" ? queue.running : null,
          oldestQueuedAgeS:
            typeof queue.oldest_queued_age_s === "number"
              ? queue.oldest_queued_age_s : null
        },
        lastContactAt: self.lastContactAt,
        raw: data
      };
    }).catch(function (err) {      self.lastError = err.message;
      self._setState(STATE.UNREACHABLE);
      throw err;
    });
  };

  /* A probe loop that keeps the UI's knowledge fresh, with backoff.  It
   * NEVER submits anything: a queued task is not flushed on reconnect
   * (the analyst must review and resubmit it, because target state and
   * authorization may have changed). */
  HexApiClient.prototype.startProbing = function () {
    var self = this;
    if (this._probeTimer) { return; }
    function tick() {
      self.health().catch(function () { /* state already updated */ })
        .then(function () {
          self._probeTimer = global.setTimeout(tick, self.probeDelayMs);
          self.probeDelayMs = Math.min(self.probeDelayMs * 2,
            self.maxProbeDelayMs);
        });
    }
    tick();
  };

  HexApiClient.prototype.stopProbing = function () {
    if (this._probeTimer) {
      global.clearTimeout(this._probeTimer);
      this._probeTimer = null;
    }
  };

  /* -------------------------------------------------------------- cases */

  HexApiClient.prototype.createCase = function (spec) {
    return this._request("POST", "/api/cases", {
      title: spec.title,
      notes: spec.notes || "",
      target: spec.target || null
    }).then(function (data) {
      return data.case;
    });
  };

  HexApiClient.prototype.getCase = function (caseId) {
    return this._request("GET", "/api/cases/" + encodeURIComponent(caseId))
      .then(function (data) { return data.case; });
  };

  HexApiClient.prototype.listCases = function (opts) {
    opts = opts || {};
    var q = "?limit=" + (opts.limit || 100);
    if (opts.status) { q += "&status=" + encodeURIComponent(opts.status); }
    return this._request("GET", "/api/cases" + q)
      .then(function (data) { return data.cases; });
  };

  HexApiClient.prototype.updateCase = function (caseId, patch, expectedVersion) {
    var body = {};
    if (patch.title !== undefined) { body.title = patch.title; }
    if (patch.notes !== undefined) { body.notes = patch.notes; }
    if (patch.status !== undefined) { body.status = patch.status; }
    if (expectedVersion !== undefined && expectedVersion !== null) {
      body.expected_version = expectedVersion;
    }
    return this._request("PATCH", "/api/cases/" + encodeURIComponent(caseId),
      body).then(function (data) {
        return { case: data.case, conflict: false };
      }).catch(function (err) {
        if (err.status === 409) {
          /* A lost update.  The server changed nothing.  The caller must
           * surface this to the analyst -- it is not safe to overwrite
           * blindly. */
          return {
            case: err.data && err.data.detail && err.data.detail.case,
            conflict: true
          };
        }
        throw err;
      });
  };

  /* -------------------------------------------------------- walkthrough */

  HexApiClient.prototype.getWalkthrough = function (caseId) {
    return this._request("GET",
      "/api/cases/" + encodeURIComponent(caseId) + "/walkthrough")
      .then(function (data) { return data.answers; });
  };

  /* One answer.  It is persisted SERVER-SIDE, so it survives a refresh
   * and a server restart -- the thing the old session-memory checkboxes
   * did not do. */
  HexApiClient.prototype.setWalkthrough = function (caseId, itemId, answer,
                                                    actor) {
    return this._request("PUT",
      "/api/cases/" + encodeURIComponent(caseId) + "/walkthrough",
      { item_id: itemId, answer: answer, actor: actor || "workbench" })
      .then(function (data) { return data.answers; });
  };

  HexApiClient.prototype.getWalkthroughCatalog = function () {
    return this._request("GET", "/api/walkthrough/catalog")
      .then(function (data) { return data; });
  };

  /* --------------------------------------------------------------- jobs */

  /* Submit a job.  The request_id is the idempotency key: the SAME
   * request_id never produces a second job.
   *
   * Returns {job, created, idempotentReplay}.
   *
   * On a TIMEOUT the dispatch status is unknown -- the API may have
   * accepted the request and lost the response.  The returned error
   * carries `dispatchUnknown: true` and the request_id, so the caller
   * can query by request_id before offering a retry. */
  HexApiClient.prototype.submitJob = function (spec) {
    var self = this;
    var requestId = spec.request_id || uuid();
    var body = {
      request_id: requestId,
      case_id: spec.case_id,
      tool_id: spec.tool_id,
      params: spec.params || {},
      authorization: spec.authorization || "",
      actor: spec.actor || "workbench"
    };
    return this._request("POST", "/api/jobs", body).then(function (data) {
      return {
        job: data.job,
        created: data.created === true,
        idempotentReplay: data.idempotent_replay === true,
        requestId: requestId
      };
    }).catch(function (err) {
      if (err.kind === "timeout" || err.kind === "network") {
        err.dispatchUnknown = true;
        err.requestId = requestId;
      }
      throw err;
    });
  };

  /* Look a job up by its idempotency key.  This is the FIRST thing to do
   * after a submit timeout: it decides whether a retry is needed at all. */
  HexApiClient.prototype.findJobByRequest = function (requestId) {
    return this._request("GET",
      "/api/jobs/by-request/" + encodeURIComponent(requestId))
      .then(function (data) { return data.job; })
      .catch(function (err) {
        if (err.status === 404) { return null; }
        throw err;
      });
  };

  HexApiClient.prototype.getJob = function (jobId) {
    return this._request("GET", "/api/jobs/" + encodeURIComponent(jobId))
      .then(function (data) { return data.job; });
  };

  HexApiClient.prototype.listJobs = function (opts) {
    opts = opts || {};
    var q = "?limit=" + (opts.limit || 100);
    if (opts.case_id) { q += "&case_id=" + encodeURIComponent(opts.case_id); }
    if (opts.state) { q += "&state=" + encodeURIComponent(opts.state); }
    return this._request("GET", "/api/jobs" + q)
      .then(function (data) { return data.jobs; });
  };

  HexApiClient.prototype.cancelJob = function (jobId, reason) {
    return this._request("POST",
      "/api/jobs/" + encodeURIComponent(jobId) + "/cancel",
      { reason: reason || "", actor: "workbench" })
      .then(function (data) { return data.job; });
  };

  /* ------------------------------------------------------------ activity */

  HexApiClient.prototype.getActivity = function (opts) {
    opts = opts || {};
    var q = "?limit=" + (opts.limit || 100);
    if (opts.case_id) { q += "&case_id=" + encodeURIComponent(opts.case_id); }
    if (opts.since_seq !== undefined && opts.since_seq !== null) {
      q += "&since_seq=" + opts.since_seq;
    }
    return this._request("GET", "/api/activity" + q)
      .then(function (data) { return data.activity; });
  };

  HexApiClient.prototype.getTools = function () {
    return this._request("GET", "/api/tools")
      .then(function (data) { return data.tools; });
  };

  /* ------------------------------------------------------- UI helpers */

  /* The banner text for the current state.  Each state says what IS
   * available and what is NOT, because "offline" alone makes the analyst
   * think nothing works. */
  HexApiClient.prototype.statusBanner = function () {
    /* The QUEUE is a third fact, separate from API reachability and
     * worker liveness.  "The API is down", "the worker is down" and
     * "the queue is deep" are three different problems, so the queue is
     * reported on EVERY branch: work that is waiting is worth saying
     * about even when the API is fine and even when the worker is down
     * (a backlog with no worker is the worst combination of the three).
     *
     * A backlog does not change the dispatch state -- a job can still be
     * submitted and will still be queued -- so it is a note, not a new
     * state and not a refusal. */
    var q = (this.lastHealth && this.lastHealth.queue) || {};
    var backlog = (typeof q.queued === "number" && q.queued > 0)
      ? (q.queued + " job(s) queued" +
         (typeof q.running === "number" && q.running > 0
           ? ", " + q.running + " running." : "."))
      : null;
    var suffix = backlog ? ("  " + backlog) : "";
    if (this.state === STATE.UNREACHABLE) {
      return {
        severity: "error",
        title: "API offline — Tier 0 local analysis is available; " +
          "server tasks are not being sent.",
        detail: this.lastContactAt
          ? ("Last successful API contact: " + this.lastContactAt)
          : "No successful API contact recorded yet.",
        canSubmitJobs: false,
        canRetry: true
      };
    }
    if (this.state === STATE.NO_WORKER) {
      return {
        severity: "warn",
        title: "API reachable, worker unavailable — jobs can be queued but " +
          "will not run until a worker starts." + suffix,
        detail: this.lastContactAt
          ? ("Last successful API contact: " + this.lastContactAt)
          : null,
        canSubmitJobs: true,
        canRetry: true
      };
    }
    return {
      severity: backlog ? "info" : "ok",
      title: backlog
        ? ("API connected — " + backlog)
        : "API connected.",
      detail: this.lastContactAt
        ? ("Last successful API contact: " + this.lastContactAt) : null,
      canSubmitJobs: true,
      canRetry: false
    };
  };

  /* A job's human-readable state label.  "Dispatched", "running" and
   * "complete" are three DIFFERENT claims and the UI must not conflate
   * them. */
  HexApiClient.prototype.jobLabel = function (job) {
    if (!job) { return "unknown"; }
    switch (job.state) {
      case JOB.QUEUED:
        return "Dispatched (queued) — accepted by the API, not yet running";
      case JOB.RUNNING:
        return "Running — a worker has claimed this job";
      case JOB.SUCCEEDED:
        return "Complete — succeeded, with result references";
      case JOB.FAILED:
        return "Failed — " + (job.error || "no reason recorded");
      case JOB.CANCELLED:
        return "Cancelled — " + (job.error || "no reason recorded");
      default:
        return "Unknown state: " + job.state;
    }
  };

  HexApiClient.prototype.isTerminal = function (job) {
    return !!job && TERMINAL.indexOf(job.state) !== -1;
  };

  global.HexApiClient = HexApiClient;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = HexApiClient;
  }
})(typeof globalThis !== "undefined" ? globalThis
   : (typeof window !== "undefined" ? window : this));
