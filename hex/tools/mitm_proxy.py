#!/usr/bin/env python3
"""HEX -- MITM PROXY core: HTTP forwarding proxy that records flows.

Fusion slice 11 (2026-12-16): ARTEX records traffic through a proxy;
Hex had only the recorder.  This is the proxy body for plain HTTP:
requests are forwarded to the origin, responses returned unchanged,
and every flow lands in TrafficRecorder (credential-redacted before
hashing).  HTTPS CONNECT is tunnelled without decryption and recorded
as metadata only -- no TLS interception, no CA installation, nothing
that weakens the client's security to observe it.
"""
import http.client
import os
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import traffic_recorder as tr  # noqa: E402


def make_handler(recorder):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def _forward(self):
            parsed = urlparse(self.path)
            if parsed.scheme != "http" or not parsed.hostname:
                self.send_error(400, "absolute http URI required")
                return
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            headers = {k: v for k, v in self.headers.items()
                       if k.lower() not in ("proxy-connection", "host")}
            conn = http.client.HTTPConnection(
                parsed.hostname, parsed.port or 80, timeout=10)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            try:
                conn.request(self.command, path, body=body, headers=headers)
                resp = conn.getresponse()
                data = resp.read()
            except Exception as exc:
                self.send_error(502, "origin error: %s" % exc)
                return
            finally:
                conn.close()
            recorder.record(
                self.command, self.path, resp.status,
                req_headers=dict(self.headers),
                req_body=body.decode("utf-8", "replace"),
                resp_headers=dict(resp.getheaders()),
                resp_body=data.decode("utf-8", "replace"))
            self.send_response(resp.status)
            for k, v in resp.getheaders():
                if k.lower() not in ("transfer-encoding", "connection",
                                     "content-length"):
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = _forward
        do_POST = _forward
        do_PUT = _forward
        do_DELETE = _forward

        def do_CONNECT(self):
            host, _, port = self.path.partition(":")
            recorder.record("CONNECT", self.path, 200,
                            resp_body="[tunnel, not decrypted]")
            try:
                upstream = socket.create_connection(
                    (host, int(port or 443)), timeout=10)
            except Exception as exc:
                self.send_error(502, "connect error: %s" % exc)
                return
            self.send_response(200, "Connection Established")
            self.end_headers()

            def pump(src, dst):
                try:
                    while True:
                        chunk = src.recv(65536)
                        if not chunk:
                            break
                        dst.sendall(chunk)
                except Exception:
                    pass
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except Exception:
                        pass

            threading.Thread(target=pump, args=(self.connection, upstream),
                             daemon=True).start()
            pump(upstream, self.connection)
            upstream.close()

    return Handler


def serve(port=0, recorder=None):
    recorder = recorder or tr.TrafficRecorder()
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(recorder))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, recorder


if __name__ == "__main__":
    srv, _ = serve(int(sys.argv[1]) if len(sys.argv) > 1 else 18080)
    print("hex mitm proxy on 127.0.0.1:%d" % srv.server_address[1])
    threading.Event().wait()
