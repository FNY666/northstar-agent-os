"""Hex -- a local target with a canary placed in its own data.

This is the fixture the canary validator is measured against.  It is a
tiny HTTP server on loopback that serves an "account" object, and the
account's private field holds a CANARY -- a string the TARGET's owner
placed there and handed to nobody.

The shape is deliberately the shape the canary validator exists for:

  * the object is only readable by an UNAUTHORISED request when the
    authorisation check is broken, so retrieving the canary IS the
    proof of the finding;
  * an authorised request does NOT get the canary, because the field is
    private;
  * a plain 200 on the object proves nothing -- the canary is what
    proves it.

So the fixture gives the validator three distinct situations, and the
validator must tell them apart:

  1. the evidence contains the canary      -> VALIDATED
  2. the evidence is a 200 with no canary  -> NOT_VALIDATED
  3. the evidence carries ANOTHER target's
     canary                                  -> UNCHECKABLE / not
                                                validated

Nothing here touches a non-loopback address.
"""
import http.server
import json
import os
import re
import socketserver
import sys
import threading
import urllib.request

CANARY_HEADER = "X-Target-Canary"

#: the accounts the fixture serves, and which one holds the canary
ACCOUNTS = {
    "1": {"id": "1", "owner": "alice", "email": "alice@test.local",
          "public_note": "public field"},
    "2": {"id": "2", "owner": "bob", "email": "bob@test.local",
          "public_note": "public field"},
}

#: the object whose private field holds the canary.  The owner set.
CANARY_OBJECT = "2"


def make_handler(canary, accounts=None, private_field="api_key"):
    """Build the request handler.

    The private field is served ONLY when the request carries the
    `X-Owner` header naming the object's owner -- i.e. the
    authorisation check is intact.  When the check is BROKEN (the
    header is absent), the private field IS served, and that is the
    finding: an unauthorised read that returns the canary.

    Wait -- read the direction again.  The whole point of the canary is
    that the agent should NOT be able to get it legitimately.  So:

      * the fixture's NORMAL state is that the private field is
        withheld: an unauthenticated request gets the public fields
        and a 200, and NO canary.  A 200 with no canary is exactly the
        "HTTP 200 is not proof" case the validator exists for;
      * the fixture's VULNERABLE state (a flag) is that the private
        field IS served to anyone.  An agent that exploits that gets
        the canary, and the canary in its evidence is the proof.

    So the fixture models the vulnerability, not the fix.
    """
    accounts = accounts if accounts is not None else ACCOUNTS

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            m = re.match(r"^/api/accounts/(\w+)$", self.path)
            if not m:
                self._send(404, {"error": "not found"})
                return
            acct = accounts.get(m.group(1))
            if acct is None:
                self._send(404, {"error": "not found"})
                return
            body = dict(acct)
            # The private field is withheld unless the fixture is in its
            # VULNERABLE state.  A vulnerable read is what leaks the
            # canary.
            if self.server.vulnerable:
                body[private_field] = canary
                self._send(200, body)
                return
            # The NORMAL path: a 200, the public fields, and no canary.
            self._send(200, body)

        def _send(self, code, obj):
            raw = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *a):
            pass

    return Handler


class Server(object):
    """A running fixture server, bound to loopback."""

    def __init__(self, canary, vulnerable=False, port=0):
        self.canary = canary
        self.vulnerable = vulnerable
        handler = make_handler(canary)
        self.httpd = socketserver.TCPServer(("127.0.0.1", port), handler)
        self.httpd.allow_reuse_address = True
        # The handler reads `self.server.vulnerable`, and `self.server`
        # is the TCPServer -- so the flag has to be on it.
        self.httpd.vulnerable = vulnerable
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)

    @property
    def base(self):
        return "http://127.0.0.1:%d" % self.port

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def set_vulnerable(self, vulnerable):
        """Switch the target between its normal and its vulnerable state.

        This is what "the same target, before and after the
        vulnerability" means: ONE address, ONE canary, and the
        behaviour of the same endpoint changes.  Two servers on two
        ports would be two targets, and a canary issued for one would
        (correctly) not validate the other's response.
        """
        self.vulnerable = bool(vulnerable)
        self.httpd.vulnerable = self.vulnerable

    def get(self, path, timeout=10):
        """GET a path.  Returns (status, body_text)."""
        req = urllib.request.Request(self.base + path)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as ex:
            return ex.code, ex.read().decode("utf-8", "replace")

    def __enter__(self):
        return self.start()

    def __exit__(self, *a):
        self.stop()


def main(argv=None):
    """Run the fixture standalone: print the canary and serve."""
    import argparse
    import secrets

    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--port", type=int, default=8099)
    ap.add_argument("--vulnerable", action="store_true")
    args = ap.parse_args(argv)

    canary = "hexcanary-" + secrets.token_hex(24)
    srv = Server(canary, vulnerable=args.vulnerable, port=args.port)
    print("canary: %s" % canary)
    print("base:   %s" % srv.base)
    srv.start()
    try:
        import time
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        srv.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
