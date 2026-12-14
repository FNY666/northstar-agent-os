"""Drive one tool end-to-end through the LIVE authenticated API.

This is Window 10's own harness.  It is used by the round-10
verification (and by the guard that verifies the guard).

It talks to the LIVE API on :8899 with the token from the 0600 file --
it never prints the token, and it never writes the token to a log, an
artifact or a report.

The shape of a run:

  1. POST /api/cases    with the target
  2. POST /api/jobs     with the tool id, the case id and a request id
  3. poll GET /api/jobs/<id> until the job reaches a terminal state
  4. return the job record

Every step answers with the HTTP status, so a caller can tell "the
tool failed" from "the API refused to accept the job" -- two very
different facts, and the difference is the whole point of this file.
"""

import json
import os
import time
import urllib.error
import urllib.request

BASE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TOKEN_PATH = os.path.join(BASE, "work", "hex", "api-token")

TERMINAL = ("succeeded", "failed", "cancelled")


class ApiError(Exception):
    """An HTTP status the caller has to look at."""


def read_token(path=TOKEN_PATH):
    """The token, read from the 0600 file.  Never logged, never printed."""
    with open(path, encoding="utf-8") as fh:
        return fh.read().strip()


def _request(url, method="GET", body=None, token=None, timeout=30):
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=headers, method=method, data=data)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as ex:
        return ex.code, ex.read().decode("utf-8", "replace")


def _json_request(url, method="GET", body=None, token=None, timeout=30):
    status, text = _request(url, method=method, body=body, token=token,
                            timeout=timeout)
    try:
        parsed = json.loads(text)
    except Exception:
        parsed = {"_raw": text}
    return status, parsed


def create_case(api_base, title, target_path, token, timeout=30):
    """POST /api/cases.  Returns (status, case_id)."""
    target = {}
    if target_path:
        target["path"] = os.path.abspath(target_path)
        target["name"] = os.path.basename(target_path)
    status, body = _json_request(api_base + "/api/cases", method="POST",
                                  body={"title": title, "target": target,
                                        "notes": "round-10 verification"},
                                  token=token, timeout=timeout)
    if status != 201:
        raise ApiError("POST /api/cases -> %s: %s" % (status, body))
    return status, (body.get("case") or {}).get("id")


def submit_job(api_base, tool_id, case_id, request_id, params=None, token=None,
               timeout=30):
    """POST /api/jobs.  Returns (status, job_id, body)."""
    status, body = _json_request(api_base + "/api/jobs", method="POST",
                                  body={"tool_id": tool_id, "case_id": case_id,
                                        "request_id": request_id,
                                        "params": params or {}},
                                  token=token, timeout=timeout)
    job = body.get("job") or {}
    return status, job.get("id"), body


def get_job(api_base, job_id, token=None, timeout=30):
    status, body = _json_request(api_base + "/api/jobs/" + job_id,
                                  token=token, timeout=timeout)
    return status, (body.get("job") or body)


def wait_for_job(api_base, job_id, token=None, timeout=600, poll=2.0):
    """Poll until the job reaches a terminal state.  Returns (job, elapsed)."""
    started = time.time()
    while True:
        status, job = get_job(api_base, job_id, token=token)
        if status != 200:
            raise ApiError("GET /api/jobs/%s -> %s: %s" % (job_id, status, job))
        state = job.get("state")
        if state in TERMINAL:
            return job, round(time.time() - started, 2)
        if time.time() - started > timeout:
            raise ApiError("job %s did not finish within %ss (last state %r)"
                           % (job_id, timeout, state))
        time.sleep(poll)


def run_tool(api_base, tool_id, target_path, request_id, params=None,
             token=None, timeout=600, poll=2.0, title=None):
    """The whole flow.  Returns a result dict.

    The result dict always says which STAGE failed, because "the tool
    failed" and "the API would not accept the job" are different
    failures and a caller that cannot tell them apart will report the
    wrong thing.
    """
    if token is None:
        token = read_token()
    out = {"tool_id": tool_id, "stage": None, "ok": False}
    try:
        out["case_id"] = create_case(api_base, title or
                                     ("round10 " + tool_id), target_path, token)[1]
    except ApiError as ex:
        out["stage"] = "create_case"
        out["error"] = str(ex)
        return out
    out["stage"] = "submit_job"
    try:
        status, job_id, body = submit_job(api_base, tool_id, out["case_id"],
                                           request_id, params, token)
    except ApiError as ex:
        out["stage"] = "submit_job"
        out["error"] = str(ex)
        return out
    out["job_id"] = job_id
    out["submit_status"] = status
    # The API answers 201 for a CREATED job and 200 for a job that
    # already existed for this request id.  Both are accepted; a 400 is
    # not (that is the API refusing the tool id or the parameters).
    if status not in (200, 201) or not job_id:
        out["stage"] = "submit_job"
        out["error"] = "POST /api/jobs -> %s: %s" % (status, body)
        out["body"] = body
        return out
    out["stage"] = "run"
    try:
        job, elapsed = wait_for_job(api_base, job_id, token=token,
                                     timeout=timeout, poll=poll)
    except ApiError as ex:
        out["stage"] = "run"
        out["error"] = str(ex)
        return out
    out["elapsed_s"] = elapsed
    out["state"] = job.get("state")
    result = job.get("result") or {}
    out["result"] = result
    out["summary"] = result.get("summary") or result.get("error") or ""
    out["exit_code"] = result.get("exit_code")
    out["verdict"] = result.get("verdict")
    out["ok"] = (out["state"] == "succeeded")
    return out
