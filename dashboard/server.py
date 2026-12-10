#!/usr/bin/env python3
"""Local research dashboard for the bug-bounty-hunting framework.

Read-only, single-user, localhost-only. Serves a small HTML page and JSON
endpoints built from the XEIRAN research database and the adapter health
report. See README.md in this directory for the security model and its
limits — read it before running this anywhere.

Usage:
    BBH_DASH_TOKEN=<a long random value> python3 dashboard/server.py

Environment:
    BBH_DASH_TOKEN   required, at least 12 characters; the server refuses
                     to start without it
    BBH_DASH_PORT    default 8770 (binds 127.0.0.1 only, always)
    BBH_XEIRAN_DB    default ~/workspace/xeiran/database/xeiran.db
    BBH_HEALTH_JSON  default <repo>/tools/health_checks/health.json
"""
import hashlib
import hmac
import html
import json
import os
import sqlite3
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOKEN = os.environ.get("BBH_DASH_TOKEN", "")
PORT = int(os.environ.get("BBH_DASH_PORT", "8770"))
DB_PATH = os.environ.get(
    "BBH_XEIRAN_DB",
    os.path.expanduser("~/workspace/xeiran/database/xeiran.db"))
HEALTH_JSON = os.environ.get(
    "BBH_HEALTH_JSON", os.path.join(REPO, "tools", "health_checks",
                                    "health.json"))

# Columns the dashboard may render. Anything not listed here — notes,
# evidence paths, checkpoints, credentials of any kind — never leaves the
# database through this server.
WHITELIST = {
    "tasks": ["id", "objective", "division", "state", "updated_at"],
    "findings": ["id", "program", "asset", "title", "state",
                 "severity_claimed", "updated_at"],
    "coverage": ["program", "category", "status", "updated_at"],
    "permissions": ["program", "technique", "status", "checked_at"],
    "incidents": ["incident_id", "category", "signature",
                  "recurrence_count", "verification_status"],
}


def _rows(table, order=None, limit=200):
    cols = WHITELIST[table]
    sql = "SELECT %s FROM %s" % (", ".join(cols), table)
    if order:
        sql += " ORDER BY %s" % order
    sql += " LIMIT %d" % limit
    try:
        db = sqlite3.connect("file:%s?mode=ro" % DB_PATH, uri=True)
        db.row_factory = sqlite3.Row
        out = [dict(r) for r in db.execute(sql)]
        db.close()
        return out
    except Exception as e:
        return {"unavailable": "%s: %s" % (table, e)}


def _tools():
    try:
        with open(HEALTH_JSON) as f:
            data = json.load(f)
        return data.get("results", []), data.get("summary", {})
    except Exception as e:
        return [], {"unavailable": str(e)}


def summary():
    tasks = _rows("tasks")
    findings = _rows("findings")
    tools, tool_summary = _tools()
    def count(rows, key, value):
        if isinstance(rows, dict):
            return 0
        return sum(1 for r in rows if r.get(key) == value)
    return {
        "tasks_total": len(tasks) if isinstance(tasks, list) else 0,
        "tasks_by_state": _by(tasks, "state"),
        "findings_total": len(findings) if isinstance(findings, list) else 0,
        "findings_by_state": _by(findings, "state"),
        "report_ready": count(findings, "state", "REPORT_READY"),
        "validation_queue": count(findings, "state", "UNVERIFIED")
        + count(findings, "state", "POTENTIAL"),
        "tools": tool_summary,
    }


def _by(rows, key):
    if isinstance(rows, dict):
        return rows
    out = {}
    for r in rows:
        out[r.get(key)] = out.get(r.get(key), 0) + 1
    return out


def _cookie_value():
    return hmac.new(TOKEN.encode(), b"bbh-dash-cookie",
                    hashlib.sha256).hexdigest()


def _authed(handler):
    header = handler.headers.get("X-Dash-Token", "")
    if header and hmac.compare_digest(header, TOKEN):
        return True
    auth = handler.headers.get("Authorization", "")
    if auth.startswith("Bearer ") and \
            hmac.compare_digest(auth[len("Bearer "):], TOKEN):
        return True
    cookie = handler.headers.get("Cookie", "")
    for part in cookie.split(";"):
        part = part.strip()
        if part.startswith("dash=") and \
                hmac.compare_digest(part[len("dash="):], _cookie_value()):
            return True
    return False


def _table(title, rows, columns):
    if isinstance(rows, dict):
        return "<h2>%s</h2><p>Unavailable: %s</p>" % (
            html.escape(title), html.escape(str(rows.get("unavailable"))))
    out = ["<h2>%s (%d)</h2>" % (html.escape(title), len(rows)),
           "<table><tr>"]
    out += ["<th>%s</th>" % html.escape(c) for c in columns]
    out.append("</tr>")
    for r in rows:
        out.append("<tr>" + "".join(
            "<td>%s</td>" % html.escape(str(r.get(c, ""))) for c in columns)
            + "</tr>")
    out.append("</table>")
    return "".join(out)


def render_page():
    s = summary()
    tools, _ = _tools()
    tool_rows = [{"tool": t.get("tool"), "status": t.get("status")}
                 for t in tools]
    parts = ["<!DOCTYPE html><html><head><meta charset='utf-8'>",
             "<title>Bug Bounty Research Dashboard</title>",
             "<style>body{font-family:system-ui;margin:2rem}"
             "table{border-collapse:collapse;margin-bottom:1.5rem}"
             "td,th{border:1px solid #888;padding:.25rem .5rem}"
             "</style></head><body>",
             "<h1>Research dashboard</h1>",
             "<p>Tasks: %d · Findings: %d · Report-ready: %d · "
             "Validation queue: %d</p>" % (
                 s["tasks_total"], s["findings_total"], s["report_ready"],
                 s["validation_queue"]),
             _table("Programs & coverage", _rows("coverage"),
                    WHITELIST["coverage"]),
             _table("Tasks", _rows("tasks", order="updated_at DESC"),
                    WHITELIST["tasks"]),
             _table("Findings", _rows("findings", order="updated_at DESC"),
                    WHITELIST["findings"]),
             _table("Permissions", _rows("permissions"),
                    WHITELIST["permissions"]),
             _table("Tool health", tool_rows, ["tool", "status"]),
             _table("Incidents", _rows("incidents",
                                       order="recurrence_count DESC"),
                    WHITELIST["incidents"]),
             "</body></html>"]
    return "".join(parts)


LOGIN_PAGE = """<!DOCTYPE html><html><body>
<form method="post" action="/login">
<label>Dashboard token <input type="password" name="token"></label>
<button type="submit">Open dashboard</button></form>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="application/json", headers=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/login":
            return self._send(200, LOGIN_PAGE, "text/html")
        if not _authed(self):
            return self._send(401, json.dumps(
                {"error": "unauthorized; see dashboard/README.md"}))
        if path == "/":
            return self._send(200, render_page(), "text/html")
        if path == "/api/summary":
            return self._send(200, json.dumps(summary(), indent=2))
        if path == "/api/tools":
            tools, summ = _tools()
            return self._send(200, json.dumps(
                {"results": tools, "summary": summ}, indent=2))
        if path == "/api/tasks":
            return self._send(200, json.dumps(_rows(
                "tasks", order="updated_at DESC"), indent=2))
        if path == "/api/findings":
            return self._send(200, json.dumps(_rows(
                "findings", order="updated_at DESC"), indent=2))
        if path == "/api/coverage":
            return self._send(200, json.dumps(_rows("coverage"), indent=2))
        return self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        if self.path.split("?")[0] != "/login":
            return self._send(404, json.dumps({"error": "not found"}))
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        token = ""
        for pair in body.split("&"):
            if pair.startswith("token="):
                from urllib.parse import unquote_plus
                token = unquote_plus(pair[len("token="):])
        if token and hmac.compare_digest(token, TOKEN):
            return self._send(303, "", "text/plain", {
                "Location": "/",
                "Set-Cookie": "dash=%s; HttpOnly; SameSite=Strict; Path=/"
                              % _cookie_value()})
        return self._send(403, json.dumps({"error": "bad token"}))


def main():
    if len(TOKEN) < 12:
        print("refusing to start: BBH_DASH_TOKEN must be set to at least "
              "12 characters", file=sys.stderr)
        return 2
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print("dashboard on http://127.0.0.1:%d (read-only, token-gated)"
          % PORT)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
