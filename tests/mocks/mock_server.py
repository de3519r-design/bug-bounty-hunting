#!/usr/bin/env python3
"""Local mock HTTP server for tests: fixed routes, request log in memory.
Binds 127.0.0.1 only. Used by integration/acceptance tests."""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

REQUESTS = []

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        REQUESTS.append(self.path)
        if self.path == "/health":
            body, code = b'{"ok": true}', 200
        elif self.path.startswith("/api/users/"):
            body, code = b'{"id": 1, "name": "fixture"}', 200
        else:
            body, code = b'not found', 404
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Fixture", "bbh-mock")
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

def serve(port=0):
    srv = HTTPServer(("127.0.0.1", port), Handler)
    return srv

if __name__ == "__main__":
    s = serve(8765)
    print("mock on 127.0.0.1:8765")
    s.serve_forever()
