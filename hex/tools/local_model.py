#!/usr/bin/env python3
"""Minimal Ollama client for Hex (local uncensored models).

Talks to an Ollama ``/api/chat`` endpoint over plain HTTP.  Standard
library only -- no third-party packages, no secrets, no downloads.

The endpoint is configurable because the model host moves: today it is the
dorm PC's Windows-native Ollama (RTX 3060 Ti, over Tailscale, see
work/reports/dorm-ollama-deploy-2026-12-10.md).  The client never assumes
which host it talks to beyond the documented default; it fails loudly when
the endpoint is down instead of silently falling back to a different model.

Usage:
  python3 local_model.py --health [--url http://100.94.41.20:11434]
  python3 local_model.py --models [--url ...]
  python3 local_model.py --model llama31-abliterated --ask "What is 2+2?"
  python3 local_model.py --model llama31-abliterated --ask "..." --json

Environment:
  HEX_LOCAL_MODEL_URL   default endpoint when --url is not given.

Retry policy: HTTP 5xx, timeouts and connection errors are retried
``--retries`` times (default 2) with exponential backoff (2s, 4s).
HTTP 4xx (unknown model, bad request) and malformed responses fail fast
-- retrying a deterministic failure only burns time.
"""
import argparse
import http.client
import json
import os
import time
import urllib.error
import urllib.request

#: The DEFAULT endpoint is the DORM PC's Ollama, over Tailscale.
#:
#: MEASURED 2026-12-13: this host has NO local Ollama.  The supervisor
#: stopped it and wrote `STOP-140-LOCAL-MODEL.md`: "Local inference
#: migrated to dorm RTX 3060 Ti GPU ... Do NOT docker start/run ollama
#: or llama-server on 140 again."  `curl http://127.0.0.1:11434/api/tags`
#: from this host gives no answer at all, while
#: `curl http://100.94.41.20:11434/api/tags` gives 200 in ~0.5 s.
#:
#: WHY A DEFAULT AND NOT A CONSTANT TRUTH: the endpoint is a
#: configuration question.  `HEX_LOCAL_MODEL_URL` overrides this, and
#: the `--url` PARAMETER overrides that, so nothing here hard-codes a
#: belief that a host is up -- the health check MEASURES it.
DEFAULT_URL = "http://100.94.41.20:11434"
DEFAULT_TIMEOUT = 120
DEFAULT_RETRIES = 2

#: The AUTO timeout.  `timeout="auto"` measures the endpoint and
#: derives the timeout from the MEASURED runtime.
#:
#: WHY: a timeout BELOW the runtime it bounds is not a verdict, it is
#: a self-inflicted failure.  MEASURED 2026-12-12 on this host (4 CPU
#: cores, no GPU, load average ~20): an 8B model took 283.7 s for a
#: 500-token generation, i.e. under 2 tok/s.  The 120 s default is
#: below that, so a long generation reliably timed out -- and the
#: Ollama server answers an abandoned request with **HTTP 500**, which
#: is why this looked like a server fault.  It is not: see
#: tools/g6_ollama_500_diagnosis.py.
#:
#: So the timeout is DERIVED from the host, not hardcoded.  The
#: measurement is a short generation against the same endpoint, and the
#: timeout is the per-token rate scaled to the requested length, with a
#: safety factor.
AUTO = "auto"
AUTO_SAFETY = 3.0
AUTO_FLOOR = 300.0
AUTO_MEASURE_TOKENS = 64


class LocalModelError(Exception):
    """The model endpoint could not serve this request."""


def _request(url, path, payload, timeout):
    """POST payload to url+path, return parsed JSON.

    Raises LocalModelError with a human-readable reason on any failure.
    The ``retryable`` attribute on the exception says whether a retry
    could plausibly help (5xx / timeout / connection error: yes;
    4xx / malformed response: no).
    """
    body = json.dumps(payload).encode()
    req = urllib.request.Request(url.rstrip("/") + path, data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
    except urllib.error.HTTPError as ex:
        try:
            detail = json.loads(ex.read().decode(errors="replace")).get("error", "")
        except Exception:
            detail = ""
        err = LocalModelError("HTTP %d from %s%s" % (ex.code, url, path)
                              + (": %s" % detail if detail else ""))
        # 499 is the server's own "the client went away" status: the
        # request was ABANDONED mid-flight, which is not a fault and is
        # retryable for the same reason a timeout is.
        err.retryable = ex.code >= 500 or ex.code == 499
        raise err
    except urllib.error.URLError as ex:
        err = LocalModelError("cannot reach %s: %s" % (url, ex.reason))
        err.retryable = True
        raise err
    except TimeoutError as ex:
        err = LocalModelError("timed out after %ss talking to %s" % (timeout, url))
        err.retryable = True
        raise err
    except (http.client.RemoteDisconnected,
            ConnectionResetError) as ex:
        # The SERVER went away mid-request.  MEASURED 2026-12-12: the
        # ollama container segfaulted in its own scheduler
        # (`panic: runtime error: invalid memory address` in
        # server.(*Scheduler).load) and the client saw this.  It MUST
        # be caught: an uncaught RemoteDisconnected takes the whole
        # caller down, so a benchmark run lost every prompt it had not
        # yet written.  It is retryable -- the server may come back.
        err = LocalModelError(
            "the server closed the connection mid-request (%s: %s); the "
            "endpoint may have crashed -- check the server's log"
            % (type(ex).__name__, ex))
        err.retryable = True
        raise err
    try:
        return json.loads(raw.decode())
    except ValueError as ex:
        err = LocalModelError("endpoint returned non-JSON: %s" % ex)
        err.retryable = False
        raise err


def _get(url, path, timeout):
    """GET url+path, return parsed JSON (same error contract as _request)."""
    req = urllib.request.Request(url.rstrip("/") + path)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
    except urllib.error.HTTPError as ex:
        err = LocalModelError("HTTP %d from %s%s" % (ex.code, url, path))
        # 499 is the server's own "the client went away" status, which
        # is NOT a fault: the request was abandoned mid-flight.  It is
        # retryable for the same reason a timeout is.
        err.retryable = ex.code >= 500 or ex.code == 499
        raise err
    except urllib.error.URLError as ex:
        err = LocalModelError("cannot reach %s: %s" % (url, ex.reason))
        err.retryable = True
        raise err
    except TimeoutError:
        err = LocalModelError("timed out after %ss talking to %s" % (timeout, url))
        err.retryable = True
        raise err
    except (http.client.RemoteDisconnected,
            ConnectionResetError) as ex:
        # The SERVER went away mid-request.  MEASURED 2026-12-12: the
        # ollama container segfaulted in its own scheduler
        # (`panic: runtime error: invalid memory address` in
        # server.(*Scheduler).load) and the client saw this.  It is
        # retryable in principle -- the server may come back -- so it
        # is a distinct error with a distinct message, not a silent
        # "cannot reach".
        err = LocalModelError(
            "the server closed the connection mid-request (%s: %s); the "
            "endpoint may have crashed -- check the server's log"
            % (type(ex).__name__, ex))
        err.retryable = True
        raise err
    try:
        return json.loads(raw.decode())
    except ValueError as ex:
        err = LocalModelError("endpoint returned non-JSON: %s" % ex)
        err.retryable = False
        raise err


def health(url, timeout=5):
    """Return (ok, models_or_error).  ok is True only if /api/tags answers."""
    try:
        d = _get(url, "/api/tags", timeout)
    except LocalModelError as ex:
        return False, str(ex)
    models = [m.get("name", "") for m in d.get("models", [])]
    return True, models


def list_models(url, timeout=10):
    """Return the list of model names on the endpoint (raises LocalModelError)."""
    d = _get(url, "/api/tags", timeout)
    return [m.get("name", "") for m in d.get("models", [])]


def _timeout_arg(value):
    """The --timeout argument: an integer number of seconds, or "auto".

    argparse's `type=int` cannot express "auto", so the type is a
    function: a digit string becomes an int (so the timeout is a NUMBER
    and not the string "1"), and the literal "auto" becomes the AUTO
    sentinel.
    """
    text = str(value).strip()
    if text == AUTO:
        return AUTO
    try:
        return int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "the timeout must be a number of seconds or 'auto', got %r"
            % (value,))


def chat(url, model, messages, num_predict=200, temperature=0.7,
         timeout=DEFAULT_TIMEOUT, retries=DEFAULT_RETRIES):
    """One non-streaming /api/chat call.

    Returns (text, meta) where meta has seconds, eval_count, tok_per_s
    and attempts.  Raises LocalModelError after ``retries`` retries.
    """
    payload = {
        "model": model,
        "messages": messages,
        "stream": False,
        "options": {"num_predict": num_predict, "temperature": temperature},
    }
    if timeout == AUTO:
        # DERIVE the timeout from the measured rate, so the client does
        # not give up before the server has finished.  The measured
        # timeout is recorded in the meta, so a reader can see what
        # was waited for.
        timeout = derive_timeout(url, model, num_predict)
    attempts = 0
    backoff = 2.0
    while True:
        attempts += 1
        t0 = time.time()
        try:
            d = _request(url, "/api/chat", payload, timeout)
            break
        except LocalModelError as ex:
            if not getattr(ex, "retryable", False) or attempts > retries:
                raise
            time.sleep(backoff)
            backoff *= 2.0
    dt = time.time() - t0
    text = d.get("message", {}).get("content", "")
    n = d.get("eval_count", 0)
    meta = {"seconds": round(dt, 1), "eval_count": n,
            "tok_per_s": round(n / dt, 1) if dt else 0,
            "attempts": attempts, "timeout": timeout}
    return text, meta


def ask(url, model, prompt, **kw):
    """Single-turn convenience wrapper around chat()."""
    return chat(url, model, [{"role": "user", "content": prompt}], **kw)


def measure_rate(url, model, timeout=600, tokens=AUTO_MEASURE_TOKENS):
    """Measure the endpoint's per-token rate.  Returns seconds/token.

    A short generation against the SAME endpoint, so the rate is the
    rate this host delivers for this model right now.
    """
    t = time.time()
    _text, meta = chat(url, model,
                        [{"role": "user", "content": "Say hello."}],
                        num_predict=tokens, timeout=timeout, retries=0)
    dt = time.time() - t
    n = meta.get("eval_count", 0) or 1
    return dt / n


def derive_timeout_from_rate(seconds_per_token, requested_tokens,
                             safety=AUTO_SAFETY, floor=AUTO_FLOOR):
    """The timeout to use, from a MEASURED per-token rate.

    The timeout must be ABOVE the runtime the measurement implies, with
    room to spare -- so the rule is: the rate x the length x a safety
    factor, and never below the floor.

    A timeout BELOW the runtime it bounds is not a verdict, it is a
    self-inflicted failure -- so the bound comes from the measurement,
    not from a constant that happens to be there.
    """
    if seconds_per_token <= 0:
        return floor
    return max(floor, seconds_per_token * requested_tokens * safety)


def derive_timeout(url, model, num_predict, safety=AUTO_SAFETY,
                   floor=AUTO_FLOOR):
    """Measure the endpoint, then derive the timeout from the rate."""
    try:
        per_token = measure_rate(url, model)
    except LocalModelError:
        return floor
    return derive_timeout_from_rate(per_token, num_predict, safety, floor)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--url", default=os.environ.get("HEX_LOCAL_MODEL_URL",
                                                    DEFAULT_URL),
                    help="Ollama base URL (or HEX_LOCAL_MODEL_URL)")
    ap.add_argument("--model", default=None, help="Ollama model name")
    ap.add_argument("--ask", default=None, help="single-turn prompt")
    ap.add_argument("--health", action="store_true",
                    help="check /api/tags and list models")
    ap.add_argument("--models", action="store_true", help="list model names")
    ap.add_argument("--num-predict", type=int, default=200)
    ap.add_argument("--temperature", type=float, default=0.7)
    ap.add_argument("--timeout", default=DEFAULT_TIMEOUT,
                    type=_timeout_arg,
                    help="the client timeout in seconds, or 'auto' to "
                         "derive it from the measured endpoint rate")
    ap.add_argument("--retries", type=int, default=DEFAULT_RETRIES)
    ap.add_argument("--json", action="store_true",
                    help="print the full result record as JSON")
    args = ap.parse_args()

    try:
        if args.health or args.models:
            ok, models = health(args.url, timeout=10)
            if not ok:
                print("ERROR: %s" % models)
                return 1
            print("OK %s models: %s" % (args.url, ", ".join(models)))
            return 0
        if args.ask is None or args.model is None:
            ap.error("--ask and --model are required (or use --health/--models)")
        text, meta = ask(args.url, args.model, args.ask,
                         num_predict=args.num_predict,
                         temperature=args.temperature,
                         timeout=args.timeout, retries=args.retries)
    except LocalModelError as ex:
        print("ERROR: %s" % ex)
        return 1
    if args.json:
        print(json.dumps({"model": args.model, "prompt": args.ask,
                          "response": text, "meta": meta},
                         ensure_ascii=False))
    else:
        print(text)
        print("--- %ss, %s tok, %s tok/s, %d attempt(s)"
              % (meta["seconds"], meta["eval_count"],
                 meta["tok_per_s"], meta["attempts"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
