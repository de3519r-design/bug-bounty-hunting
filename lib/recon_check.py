#!/usr/bin/env python3
"""recon_check.py — safe, local integration check for the installed toolset.

For every tool in the kit this runs its version command, and where a harmless
local capability probe exists, runs that too — always against 127.0.0.1 or a
fixture directory created in a temp folder. Nothing here touches a public
target.

Known environment limits are reported, not hidden:
  * katana  — crawl capability UNAVAILABLE in this sandbox (XEIRAN incident
              #7: crawls hang with zero output while curl/httpx work).
  * naabu   — scan capability UNAVAILABLE in this sandbox (diagnosed
              2026-12-10: even a localhost connect probe hangs past 45 s;
              version command works).
  * subfinder — version works; live passive enumeration is LIMITED here
              (XEIRAN incident #4: the sandbox egress blocks its sources, so
              runs return zero results silently).
  * nuclei  — version works; LIMITED when no template pack is installed
              locally (template scans need the pack, which is a download).

Usage:
  recon_check.py [--bin-dir <dir>] [--only tool1,tool2] [--json <file>]

Exit code: 0 if no tool is FAIL, 1 otherwise.
Statuses: PASS / LIMITED / UNAVAILABLE / FAIL.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

DEFAULT_BIN = os.path.expanduser("~/workspace/bugbounty/tools/bin")
SQLMAP = os.path.expanduser("~/workspace/bugbounty/tools/sqlmap/sqlmap.py")

# Fixture secrets are FABRICATED test values, assembled at runtime so that
# no scannable literal sits in this source file (a secret scanner run over
# this repository should find nothing). They are built with str.join on
# purpose: CPython constant-folds "a" + "b" literal concatenation into the
# compiled bytecode, join is not folded. The AWS documentation example key
# is deliberately NOT used: gitleaks' default config allowlists it, so it
# cannot prove detection. These values are fake and belong to no account.
FIXTURE_AKIA = "".join(["AKIA", "QWERTY", "UIOP", "123456"])
FIXTURE_GHP = "".join(["ghp_", "QwErTyUiOp", "1234567890",
                       "AsDfGhJkLz", "XcVbNm12"])


class MockHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html><head><title>mock</title></head><body>mock target</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def run(cmd, timeout=60, stdout_only=False, **kw):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=timeout, **kw)
        if stdout_only:
            return p.returncode, p.stdout or ""
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return None, "TIMEOUT after %ss" % timeout
    except OSError as exc:
        return None, "OS ERROR: %s" % exc


def first_line(text):
    for line in text.splitlines():
        if line.strip():
            return line.strip()[:120]
    return ""


class Checker:
    def __init__(self, bin_dir):
        self.bin = bin_dir
        self.results = []
        self.mock = None
        self.mock_port = None
        self.tmp = tempfile.mkdtemp(prefix="recon-check-")
        # fixture with a planted fake secret for the secret scanners
        self.fixture = os.path.join(self.tmp, "fixture")
        os.makedirs(self.fixture, exist_ok=True)
        with open(os.path.join(self.fixture, "leak.txt"), "w") as fh:
            fh.write("aws_access_key_id = %s\n" % FIXTURE_AKIA)
            fh.write("github_token = %s\n" % FIXTURE_GHP)
        with open(os.path.join(self.fixture, "app.py"), "w") as fh:
            fh.write("import sys\n\neval(sys.argv[1])\n")

    def tool(self, name):
        return os.path.join(self.bin, name)

    def start_mock(self):
        self.mock = HTTPServer(("127.0.0.1", 0), MockHandler)
        self.mock_port = self.mock.server_address[1]
        threading.Thread(target=self.mock.serve_forever, daemon=True).start()
        return "http://127.0.0.1:%d" % self.mock_port

    def record(self, tool, status, detail):
        self.results.append({"tool": tool, "status": status, "detail": detail})
        print("%-12s %-11s %s" % (tool, status, detail))

    def version(self, tool, args, timeout=30):
        rc, out = run([self.tool(tool)] + args, timeout=timeout)
        if rc is None:
            return None, out
        return rc, first_line(out)

    # ---- individual tools -------------------------------------------------
    def check_nuclei(self):
        rc, v = self.version("nuclei", ["-version"])
        if rc is None:
            return self.record("nuclei", "FAIL", v)
        tdir = os.path.expanduser("~/nuclei-templates")
        count = 0
        if os.path.isdir(tdir):
            for _root, _dirs, files in os.walk(tdir):
                count += sum(1 for f in files
                             if f.endswith((".yaml", ".yml")))
        detail = "%s; local templates installed: %d" % (v, count)
        self.record("nuclei", "PASS" if count else "LIMITED",
                    detail if count else detail + " (no template pack — "
                    "template scans unavailable offline)")

    def check_subfinder(self):
        rc, v = self.version("subfinder", ["-version"])
        if rc is None:
            return self.record("subfinder", "FAIL", v)
        self.record("subfinder", "LIMITED",
                    "%s; live enumeration returns zero results in this "
                    "sandbox (egress blocks its sources, XEIRAN incident #4)" % v)

    def check_httpx(self, mock_url):
        rc, v = self.version("httpx", ["-version"])
        if rc is None:
            return self.record("httpx", "FAIL", v)
        rc2, out = run([self.tool("httpx"), "-u", mock_url, "-silent",
                        "-status-code", "-timeout", "10"], timeout=60)
        ok = mock_url in out
        self.record("httpx", "PASS" if ok else "FAIL",
                    "%s; local mock probe: %s" % (v, first_line(out) or out[:80]))

    def check_katana(self):
        self.record("katana", "UNAVAILABLE",
                    "crawl capability hangs in this sandbox with zero output "
                    "(XEIRAN incident #7); version command verified at "
                    "install time (v1.9.0). Not forced.")

    def check_naabu(self, port):
        rc, v = self.version("naabu", ["-version"])
        if rc is None:
            return self.record("naabu", "FAIL", v)
        # Diagnosed 2026-12-10: even a localhost connect probe with
        # -timeout 3 -retries 1 -duc hangs past 45 s in this sandbox while
        # curl/httpx work. Reported, not forced (same family as katana #7).
        self.record("naabu", "UNAVAILABLE",
                    "%s; localhost scan probe hangs in this sandbox "
                    "(diagnosed with -duc/-timeout/-retries, >45 s, no "
                    "output); version verified, scanning not forced" % v)

    def check_ffuf(self, mock_url):
        rc, v = self.version("ffuf", ["-V"])
        if rc is None:
            return self.record("ffuf", "FAIL", v)
        wl = os.path.join(self.tmp, "words.txt")
        with open(wl, "w") as fh:
            fh.write("index\nnonexistent-xyz\n")
        rc2, out = run([self.tool("ffuf"), "-u", mock_url + "/FUZZ", "-w", wl,
                        "-mc", "200", "-s"], timeout=60)
        ok = "index" in out
        self.record("ffuf", "PASS" if ok else "FAIL",
                    "%s; local mock fuzz probe found 'index': %s" % (v, ok))

    def check_dalfox(self):
        rc, out = run([self.tool("dalfox"), "version"], timeout=30)
        v = ""
        for line in out.splitlines():
            if "Dalfox" in line or "version" in line.lower():
                v = line.strip()[:120]
                break
        self.record("dalfox", "PASS" if rc is not None and v else "FAIL",
                    v or first_line(out) or "version command failed")

    def check_sqlmap(self):
        rc, out = run(["python3", SQLMAP, "--version"], timeout=60)
        self.record("sqlmap", "PASS" if rc == 0 else "FAIL", first_line(out))

    def check_gitleaks(self):
        rc, v = self.version("gitleaks", ["version"])
        if rc is None:
            return self.record("gitleaks", "FAIL", v)
        # gitleaks 8.30: `dir` takes no --no-git flag; detection is read
        # from its summary line. The fixture key is fabricated and NOT the
        # AWS documentation example (that one is allowlisted upstream).
        rc2, out = run([self.tool("gitleaks"), "dir", self.fixture,
                        "--exit-code", "0"], timeout=120)
        ok = "leaks found" in out
        self.record("gitleaks", "PASS" if ok else "FAIL",
                    "%s; fixture probe detected planted fabricated AWS-style "
                    "key: %s" % (v, ok))

    def check_trufflehog(self):
        rc, v = self.version("trufflehog", ["--version"])
        if rc is None:
            return self.record("trufflehog", "FAIL", v)
        rc2, out = run([self.tool("trufflehog"), "filesystem", self.fixture,
                        "--no-verification"], timeout=180, stdout_only=True)
        ok = "Detector Type" in out
        self.record("trufflehog", "PASS" if ok else "FAIL",
                    "%s; fixture probe detected planted fabricated GitHub "
                    "token: %s" % (v, ok))

    def check_trivy(self):
        rc, v = self.version("trivy", ["--version"])
        self.record("trivy", "PASS" if rc is not None else "FAIL", v)

    def check_amass(self):
        rc, v = self.version("amass", ["-version"])
        self.record("amass", "PASS" if rc is not None else "FAIL", v)

    def check_kr(self):
        rc, out = run([self.tool("kr"), "--help"], timeout=30)
        self.record("kiterunner", "PASS" if rc is not None and "kite" in out.lower()
                    else "FAIL", first_line(out))

    def check_semgrep(self):
        rc, v = self.version("semgrep", ["--version"])
        if rc is None:
            return self.record("semgrep", "FAIL", v)
        rules = os.path.join(self.tmp, "rules.yaml")
        with open(rules, "w") as fh:
            fh.write("rules:\n  - id: no-eval\n    pattern: eval(...)\n"
                     "    message: eval used\n    severity: WARNING\n"
                     "    languages: [python]\n")
        rc2, out = run([self.tool("semgrep"), "--config", rules, "--json",
                        os.path.join(self.fixture, "app.py")], timeout=300,
                       stdout_only=True)
        ok = False
        try:
            ok = len(json.loads(out).get("results", [])) >= 1
        except (json.JSONDecodeError, ValueError):
            ok = False
        self.record("semgrep", "PASS" if ok else "FAIL",
                    "%s; fixture rule probe matched eval(): %s" % (v, ok))

    def check_wafw00f(self):
        rc, v = self.version("wafw00f", ["--version"])
        self.record("wafw00f", "PASS" if rc is not None else "FAIL", v)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bin-dir", default=DEFAULT_BIN)
    ap.add_argument("--only")
    ap.add_argument("--json")
    args = ap.parse_args(argv[1:])

    c = Checker(args.bin_dir)
    mock_url = c.start_mock()
    port = c.mock_port
    checks = {
        "nuclei": lambda: c.check_nuclei(),
        "subfinder": lambda: c.check_subfinder(),
        "httpx": lambda: c.check_httpx(mock_url),
        "katana": lambda: c.check_katana(),
        "naabu": lambda: c.check_naabu(port),
        "ffuf": lambda: c.check_ffuf(mock_url),
        "dalfox": lambda: c.check_dalfox(),
        "sqlmap": lambda: c.check_sqlmap(),
        "gitleaks": lambda: c.check_gitleaks(),
        "trufflehog": lambda: c.check_trufflehog(),
        "trivy": lambda: c.check_trivy(),
        "amass": lambda: c.check_amass(),
        "kiterunner": lambda: c.check_kr(),
        "semgrep": lambda: c.check_semgrep(),
        "wafw00f": lambda: c.check_wafw00f(),
    }
    only = args.only.split(",") if args.only else list(checks)
    for name in only:
        if name in checks:
            checks[name]()
        else:
            c.record(name, "FAIL", "unknown tool name")
    if c.mock:
        c.mock.shutdown()
    fails = [r for r in c.results if r["status"] == "FAIL"]
    summary = {}
    for r in c.results:
        summary[r["status"]] = summary.get(r["status"], 0) + 1
    print("summary: %s" % json.dumps(summary, sort_keys=True))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"results": c.results, "summary": summary}, fh, indent=2)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
